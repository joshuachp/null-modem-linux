//! Modem state machine: runs AT command lines, applies simulated events and
//! queues unsolicited result codes (URCs).
//!
//! Known simplifications: `RING` is sent once rather than repeated, EF_ECC
//! is read as a transparent (2G SIM style) file, and there is no `+CMGS` or
//! `+CMGW`.

use std::collections::BTreeMap;
use std::fmt::Write;
use std::ops::RangeInclusive;

use tracing::{debug, warn};

use crate::at::{
    self, Answer, AtError, Cmd, CmeError, CmeeMode, CmsError, Command, Kind, arg, arg_num, arg_str,
    done, line, lines, max_args, urc,
};
use crate::clock;
use crate::event::{self, Event};
use crate::identity::*;
use crate::sms::{self, Sms, SmsStatus, SmsStore};

/// Network registration state (`<stat>` of +CREG and friends).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegStat {
    NotRegistered = 0,
    Home = 1,
    Searching = 2,
    Roaming = 5,
}

impl RegStat {
    fn registered(self) -> bool {
        matches!(self, Self::Home | Self::Roaming)
    }
}

/// The four registration commands, which share one implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RegType {
    Creg = 0,
    Cgreg = 1,
    Cereg = 2,
    C5greg = 3,
}

impl RegType {
    const ALL: [Self; 4] = [Self::Creg, Self::Cgreg, Self::Cereg, Self::C5greg];

    fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|rt| rt.name() == name)
    }

    fn name(self) -> &'static str {
        match self {
            Self::Creg => "+CREG",
            Self::Cgreg => "+CGREG",
            Self::Cereg => "+CEREG",
            Self::C5greg => "+C5GREG",
        }
    }

    /// Highest URC mode `n`: 2 adds location info, 3 adds the cause.
    fn max_n(self) -> u8 {
        match self {
            Self::Creg | Self::Cgreg => 2,
            Self::Cereg | Self::C5greg => 3,
        }
    }

    /// Tracking area, cell ID and access technology.
    fn cell(self) -> (&'static str, &'static str, u8) {
        match self {
            Self::C5greg => (NR_TAC, NR_CI, ACT_NR_5GCN),
            _ => (TAC, EUTRA_CI, ACT_EUTRAN),
        }
    }
}

/// Operator format set with `AT+COPS=3,<format>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CopsFormat {
    Long = 0,
    Short = 1,
    Numeric = 2,
}

impl CopsFormat {
    fn from_value(value: u8) -> Self {
        match value {
            0 => Self::Long,
            1 => Self::Short,
            _ => Self::Numeric,
        }
    }

    fn operator(self) -> &'static str {
        match self {
            Self::Long => OPERATOR_LONG,
            Self::Short => OPERATOR_SHORT,
            Self::Numeric => PLMN,
        }
    }
}

/// SMS storage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mem {
    Sm,
    Me,
}

impl Mem {
    fn name(self) -> &'static str {
        match self {
            Self::Sm => "SM",
            Self::Me => "ME",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "SM" => Some(Self::Sm),
            "ME" => Some(Self::Me),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CallState {
    Active = 0,
    Incoming = 4,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Call {
    number: String,
    incoming: bool,
    state: CallState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PdpContext {
    pdp_type: &'static str,
    apn: String,
}

/// Indicator indexes, in the order of the `AT+CIND=?` answer.
mod ind {
    pub const SIGNAL: u8 = 2;
    pub const SERVICE: u8 = 3;
    pub const MESSAGE: u8 = 5;
    pub const CALL: u8 = 6;
    pub const ROAM: u8 = 7;
    pub const SMSFULL: u8 = 8;
}

/// RSSI for `AT+CSQ` per signal level 0–5.
const CSQ_RSSI: [u8; 6] = [0, 6, 12, 17, 22, 28];
/// RSRQ and RSRP for `AT+CESQ` per signal level 0–5.
const CESQ_RSRQ: [u8; 6] = [0, 5, 10, 15, 20, 25];
const CESQ_RSRP: [u8; 6] = [0, 20, 35, 50, 62, 75];

/// TE character sets for `+CSCS`. Strings are passed through unchanged, so
/// only sets that agree with ASCII text are offered.
const CHARSETS: [&str; 3] = ["IRA", "GSM", "UTF-8"];
/// Facilities for `+CLCK`.
const CLCK_FACILITIES: [&str; 10] = ["SC", "AO", "OI", "OX", "AI", "IR", "AB", "AG", "AC", "FD"];
const PDP_TYPES: [&str; 3] = ["IP", "IPV6", "IPV4V6"];

/// SIM files readable with `AT+CRSM=176` (READ BINARY), as hex.
fn sim_file(fileid: u32) -> Option<String> {
    match fileid {
        // EF_ICCID: BCD with nibbles swapped
        0x2FE2 => Some(bcd_swapped(ICCID)),
        // EF_AD: administrative data, last byte = MNC length
        0x6FAD => Some(ef_ad()),
        // EF_SPN: service provider name
        0x6F46 => Some(spn_hex(OPERATOR_LONG)),
        // EF_ECC: emergency call codes
        0x6FB7 => Some(EF_ECC.to_string()),
        // Everything else, e.g. EF_GID1 (0x6F3E) and EF_GID2 (0x6F3F), is
        // absent
        _ => None,
    }
}

/// Everything the host can configure. `ATZ` and `AT&F` restore these
/// defaults, the values of a modem fresh after power-on.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Settings {
    echo: bool,
    cmee: CmeeMode,
    cops_format: CopsFormat,
    /// URC mode `n`, indexed by `RegType`.
    reg_n: [u8; 4],
    clip: u8,
    crc: u8,
    ccwa: u8,
    cusd: u8,
    /// mode, keyp, disp, ind, bfr
    cmer: [u8; 5],
    /// mode, bfr
    cgerep: [u8; 2],
    cmgf: u8,
    /// mode, mt, bm, ds, bfr
    cnmi: [u8; 5],
    cscs: &'static str,
    ctzu: u8,
    /// DCE by DTE, DTE by DCE
    ifc: [u8; 2],
    cemode: u8,
    cpls: u8,
    cpol_format: u8,
    cscb_mode: u8,
    cscb_mids: String,
    cscb_dcss: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            echo: true,
            cmee: CmeeMode::Off,
            cops_format: CopsFormat::Long,
            reg_n: [0; 4],
            clip: 0,
            crc: 0,
            ccwa: 0,
            cusd: 0,
            cmer: [0; 5],
            cgerep: [0; 2],
            cmgf: 0,
            cnmi: [0; 5],
            cscs: "IRA",
            ctzu: 0,
            ifc: [2, 2],
            cemode: 2,
            cpls: 0,
            cpol_format: 2,
            cscb_mode: 0,
            cscb_mids: String::new(),
            cscb_dcss: String::new(),
        }
    }
}

#[derive(Debug)]
pub struct Modem {
    settings: Settings,
    cfun: u8,
    cops_mode: u8,
    ws46: u8,
    attached: bool,
    pdp_active: bool,
    contexts: BTreeMap<u8, PdpContext>,
    reg: RegStat,
    signal: u8,
    /// Storage for reading/deleting, writing/sending and receiving.
    cpms: [Mem; 3],
    sm: SmsStore,
    me: SmsStore,
    call: Option<Call>,
    outbox: Vec<String>,
}

impl Default for Modem {
    fn default() -> Self {
        Self {
            settings: Settings::default(),
            cfun: 1,
            cops_mode: 0,
            ws46: 28,
            attached: true,
            pdp_active: true,
            contexts: BTreeMap::from([(
                1,
                PdpContext {
                    pdp_type: "IP",
                    apn: APN.to_string(),
                },
            )]),
            reg: RegStat::Home,
            signal: 4,
            cpms: [Mem::Sm; 3],
            sm: SmsStore::new(SMS_SM_CAPACITY),
            me: SmsStore::new(SMS_ME_CAPACITY),
            call: None,
            outbox: Vec::new(),
        }
    }
}

/// A one-value setting: `=<n>` stores, `?` reads back, `=?` lists the range.
fn simple_setting(
    field: &mut u8,
    name: &str,
    allowed: &[RangeInclusive<u8>],
    test: &str,
    read_suffix: &str,
    max: usize,
    kind: &Kind,
) -> Answer {
    match kind {
        Kind::Set(a) => {
            max_args(a, max)?;
            *field = arg(a, 0, allowed, Some(0))?;
            debug!(setting = name, value = *field, "setting changed");
            done()
        }
        Kind::Read => line(format!("{name}: {field}{read_suffix}")),
        Kind::Test => line(format!("{name}: {test}")),
        Kind::Exec => Err(AtError::Unknown),
    }
}

/// A setting with several values. Arguments that are left out keep their
/// current value.
fn multi_setting(
    fields: &mut [u8],
    name: &str,
    allowed: &[&[RangeInclusive<u8>]],
    test: &str,
    kind: &Kind,
) -> Answer {
    match kind {
        Kind::Set(a) => {
            max_args(a, fields.len())?;
            let new = allowed
                .iter()
                .enumerate()
                .map(|(i, ranges)| arg(a, i, ranges, Some(fields[i])))
                .collect::<Result<Vec<_>, _>>()?;
            fields.copy_from_slice(&new);
            debug!(setting = name, value = ?fields, "setting changed");
            done()
        }
        Kind::Read => {
            let values: Vec<String> = fields.iter().map(u8::to_string).collect();
            line(format!("{name}: {}", values.join(",")))
        }
        Kind::Test => line(format!("{name}: {test}")),
        Kind::Exec => Err(AtError::Unknown),
    }
}

/// An identification command: exec answers `value`, test answers OK.
fn identification(value: &str, kind: &Kind) -> Answer {
    match kind {
        Kind::Exec => line(value),
        Kind::Test => done(),
        _ => Err(AtError::Unknown),
    }
}

/// TS 27.005 commands report syntax and parameter errors as plain `ERROR`
/// (§3.2.5); `+CMS ERROR` is kept for ME and network errors.
fn sms_errors(answer: Answer) -> Answer {
    answer.map_err(|err| match err {
        AtError::Cme(CmeError::IncorrectParameters) => AtError::Error,
        other => other,
    })
}

impl Modem {
    pub fn echo(&self) -> bool {
        self.settings.echo
    }

    /// Takes the URCs queued since the last call.
    pub fn take_urcs(&mut self) -> Vec<String> {
        std::mem::take(&mut self.outbox)
    }

    /// Runs one command line (without its terminator) and returns the full
    /// response: the information lines of each command, then `OK`, or the
    /// final result code of the first command that failed.
    pub fn respond(&mut self, raw: &[u8]) -> String {
        let text = at::normalize(&String::from_utf8_lossy(raw));
        let Some(cmds) = at::split_line(&text) else {
            warn!(line = %raw.escape_ascii(), "malformed command line");
            return AtError::Error.render(self.settings.cmee);
        };

        let mut out = String::new();
        for cmd in &cmds {
            match self.execute(cmd) {
                Ok(info) => {
                    for l in &info {
                        out.push_str(&urc(l));
                    }
                }
                Err(err) => {
                    if err == AtError::Unknown {
                        warn!(?cmd, "unhandled command");
                    } else {
                        debug!(?cmd, ?err, "command failed");
                    }
                    out.push_str(&err.render(self.settings.cmee));
                    return out;
                }
            }
        }
        out.push_str(&at::ok());

        out
    }

    fn execute(&mut self, cmd: &Cmd) -> Answer {
        match cmd {
            Cmd::Basic { name, value } => self.basic(name, *value),
            Cmd::Dial { number, voice } => self.dial(number, *voice),
            Cmd::Extended(c) => self.extended(c),
        }
    }

    // -----------------------------------------------------------------------
    // State helpers
    // -----------------------------------------------------------------------

    fn push_urc(&mut self, line: impl AsRef<str>) {
        self.outbox.push(urc(line.as_ref()));
    }

    fn indicators_on(&self) -> bool {
        self.settings.cmer[0] == 3 && self.settings.cmer[3] >= 1
    }

    fn ciev(&mut self, idx: u8, value: u8) {
        if self.indicators_on() {
            self.push_urc(format!("+CIEV: {idx},{value}"));
        }
    }

    fn registered(&self) -> bool {
        self.cfun == 1 && self.reg.registered()
    }

    fn attached_up(&self) -> bool {
        self.registered() && self.attached
    }

    fn pdp_up(&self) -> bool {
        self.attached_up() && self.pdp_active && self.contexts.contains_key(&1)
    }

    fn store(&mut self, mem: Mem) -> &mut SmsStore {
        match mem {
            Mem::Sm => &mut self.sm,
            Mem::Me => &mut self.me,
        }
    }

    fn store_ref(&self, mem: Mem) -> &SmsStore {
        match mem {
            Mem::Sm => &self.sm,
            Mem::Me => &self.me,
        }
    }

    /// Registration status line. The read form starts with `n`; the URC form
    /// does not.
    fn reg_line(&self, rt: RegType, with_n: bool) -> String {
        let n = self.settings.reg_n[rt as usize];
        let mut line = format!("{}: ", rt.name());
        if with_n {
            let _ = write!(line, "{n},");
        }
        let _ = write!(line, "{}", self.reg as u8);
        if n >= 2 && self.reg.registered() {
            let (tac, ci, act) = rt.cell();
            let _ = write!(line, ",\"{tac}\",\"{ci}\",{act}");
        }

        line
    }

    /// Changes the registration state and sends the enabled URCs.
    fn set_reg(&mut self, new: RegStat) {
        let old = self.reg;
        if old == new {
            return;
        }
        self.reg = new;
        tracing::info!(?old, ?new, "registration changed");

        for rt in RegType::ALL {
            if self.settings.reg_n[rt as usize] >= 1 {
                let line = self.reg_line(rt, false);
                self.push_urc(line);
            }
        }
        if old.registered() != new.registered() {
            self.ciev(ind::SERVICE, u8::from(new.registered()));
        }
        if (old == RegStat::Roaming) != (new == RegStat::Roaming) {
            self.ciev(ind::ROAM, u8::from(new == RegStat::Roaming));
        }
    }

    /// Ends the current call. `notify` sends `NO CARRIER` to the host, for
    /// calls that end without the host asking.
    fn end_call(&mut self, notify: bool) -> bool {
        let Some(call) = self.call.take() else {
            return false;
        };
        tracing::info!(number = call.number, "call ended");
        if notify {
            self.push_urc("NO CARRIER");
        }
        if call.state == CallState::Active {
            self.ciev(ind::CALL, 0);
        }

        true
    }

    // -----------------------------------------------------------------------
    // Simulated events
    // -----------------------------------------------------------------------

    pub fn handle_event(&mut self, event: Event) {
        match event {
            Event::Sms { from, text } => self.receive_sms(&from, &text),
            Event::Call { number } => self.incoming_call(number),
            Event::Hangup => {
                if !self.end_call(true) {
                    warn!("no call to hang up");
                }
            }
            Event::Signal(level) => {
                self.signal = level;
                tracing::info!(level, "signal changed");
                self.ciev(ind::SIGNAL, level);
            }
            Event::Register(stat) => {
                if stat.registered() && self.cfun != 1 {
                    warn!(cfun = self.cfun, "radio is off, registration ignored");
                    return;
                }
                self.set_reg(stat);
            }
            Event::Ussd(text) => {
                if self.settings.cusd == 1 {
                    self.push_urc(format!("+CUSD: 0,\"{text}\",15"));
                } else {
                    warn!("USSD reporting is off (AT+CUSD=1 not set), message dropped");
                }
            }
            Event::Help => tracing::info!(events = event::HELP, "available events"),
        }
    }

    fn receive_sms(&mut self, from: &str, text: &str) {
        if !self.registered() {
            warn!("not registered, SMS dropped");
            return;
        }

        let sms = Sms::deliver(from, text, clock::now_utc());
        let [mode, mt, ..] = self.settings.cnmi;
        // mode ≥ 1 forwards indications to the TE (mode 0 would buffer them)
        let forward = mode >= 1;

        // mt = 2: route the SMS-DELIVER to the TE with +CMT, without storing
        if forward && mt == 2 {
            tracing::info!(from, "SMS routed to the TE");
            let urc = if self.settings.cmgf == 0 {
                format!("+CMT: ,{}\r\n{}", sms.tpdu_len(), sms.pdu)
            } else {
                format!(
                    "+CMT: \"{from}\",,\"{}\"\r\n{}",
                    clock::cclk(&sms.scts),
                    sms.text
                )
            };
            self.push_urc(urc);
            return;
        }

        let mem = self.cpms[2];
        let store = self.store(mem);
        let Some(index) = store.insert(sms) else {
            warn!(mem = mem.name(), "message storage full, SMS dropped");
            self.ciev(ind::SMSFULL, 1);
            return;
        };
        let full = store.is_full();
        tracing::info!(index, mem = mem.name(), from, "SMS received");

        // mt = 1 or 3 indicates the stored message with +CMTI
        if forward && matches!(mt, 1 | 3) {
            self.push_urc(format!("+CMTI: \"{}\",{index}", mem.name()));
        }
        self.ciev(ind::MESSAGE, 1);
        if full {
            self.ciev(ind::SMSFULL, 1);
        }
    }

    fn incoming_call(&mut self, number: String) {
        if !self.registered() {
            warn!("not registered, call dropped");
            return;
        }
        if self.call.is_some() {
            warn!("a call is already in progress");
            return;
        }

        tracing::info!(number, "incoming call");
        self.push_urc(if self.settings.crc == 1 {
            "+CRING: VOICE"
        } else {
            "RING"
        });
        if self.settings.clip == 1 {
            let line = format!("+CLIP: \"{number}\",{},,,,0", sms::toa(&number));
            self.push_urc(line);
        }
        self.call = Some(Call {
            number,
            incoming: true,
            state: CallState::Incoming,
        });
    }

    // -----------------------------------------------------------------------
    // Basic commands (V.250)
    // -----------------------------------------------------------------------

    fn basic(&mut self, name: &str, value: Option<u32>) -> Answer {
        let v = value.unwrap_or(0);
        match (name, v) {
            // Echo off / on
            ("E", 0 | 1) => {
                self.settings.echo = v == 1;
                debug!(echo = self.settings.echo, "echo mode changed");
                done()
            }
            // Verbose result codes, the only form supported
            ("V", 1) => done(),
            // Result codes are sent
            ("Q", 0) => done(),
            // Result code selection and call progress monitoring
            ("X", 0..=4) => done(),
            // &C: DCD behaviour, &D: DTR behaviour
            ("&C", 0 | 1) | ("&D", 0..=2) => done(),
            // Reset to the saved profile / factory defaults
            ("Z", 0) | ("&F", 0) => {
                self.settings = Settings::default();
                debug!("settings reset to defaults");
                done()
            }
            // Product identification
            ("I", 0) => lines(&[MANUFACTURER, MODEL, &format!("Revision: {REVISION}")]),
            // Answer an incoming call
            ("A", 0) => match &mut self.call {
                Some(call) if call.state == CallState::Incoming => {
                    call.state = CallState::Active;
                    tracing::info!(number = call.number, "call answered");
                    self.ciev(ind::CALL, 1);
                    done()
                }
                _ => Err(AtError::NoCarrier),
            },
            // Hook control: hang up
            ("H", 0) => {
                self.end_call(false);
                done()
            }
            _ => Err(AtError::Unknown),
        }
    }

    /// `ATD<number>;` starts a voice call that connects at once. Data calls
    /// are not supported.
    fn dial(&mut self, number: &str, voice: bool) -> Answer {
        if !voice || !self.registered() {
            return Err(AtError::NoCarrier);
        }
        if self.call.is_some() {
            return Err(CmeError::OperationNotAllowed.into());
        }

        tracing::info!(number, "outgoing call");
        self.call = Some(Call {
            number: number.to_string(),
            incoming: false,
            state: CallState::Active,
        });
        self.ciev(ind::CALL, 1);

        done()
    }

    // -----------------------------------------------------------------------
    // Extended commands
    // -----------------------------------------------------------------------

    fn extended(&mut self, cmd: &Command) -> Answer {
        let (name, k) = (cmd.name, &cmd.kind);
        let s = &mut self.settings;
        match name {
            // General (V.250 and TS 27.007 §5)
            "+GCAP" => identification("+GCAP: +CGSM", k),
            "+CGMI" => identification(MANUFACTURER, k),
            "+CGMM" => identification(MODEL, k),
            "+CGMR" => identification(REVISION, k),
            "+CGSN" => identification(IMEI, k),
            "+CIMI" => identification(IMSI, k),
            "+CNUM" => identification(
                &format!("+CNUM: \"{OPERATOR_SHORT}\",\"{OWN_NUMBER}\",145"),
                k,
            ),
            // DTE-DCE local flow control: 0 none, 1 XON/XOFF, 2 RTS/CTS
            "+IFC" => multi_setting(&mut s.ifc, name, &[&[0..=2], &[0..=2]], "(0-2),(0-2)", k),
            "+CMEE" => self.cmd_cmee(k),
            "+CSCS" => self.cmd_cscs(k),
            "+CFUN" => self.cmd_cfun(k),
            // EPS mode of operation: 2 = data centric
            "+CEMODE" => simple_setting(&mut s.cemode, name, &[0..=3], "(0-3)", "", 1, k),
            // Automatic time zone update
            "+CTZU" => simple_setting(&mut s.ctzu, name, &[0..=1], "(0,1)", "", 1, k),
            "+CCLK" => match k {
                Kind::Read => line(format!("+CCLK: \"{}\"", clock::cclk(&clock::now_utc()))),
                Kind::Set(_) => Err(CmeError::OperationNotSupported.into()),
                Kind::Test => done(),
                Kind::Exec => Err(AtError::Unknown),
            },
            "+WS46" => self.cmd_ws46(k),

            // Vendor-specific
            // Proprietary system query: not supported, but answer OK
            "%IPSYS" if *k == Kind::Read => done(),
            // Network technology: 0 current, 1 available, 2 supported
            "*CNTI" => match k {
                Kind::Set(a) => {
                    max_args(a, 1)?;
                    line(format!("*CNTI: {},LTE", arg(a, 0, &[0..=2], None)?))
                }
                _ => Err(AtError::Unknown),
            },

            // SIM
            "+CPIN" => match k {
                Kind::Read => line("+CPIN: READY"),
                // No PIN is pending
                Kind::Set(_) => Err(CmeError::OperationNotAllowed.into()),
                Kind::Test => done(),
                Kind::Exec => Err(AtError::Unknown),
            },
            "+CLCK" => self.cmd_clck(k),
            "+CSIM" => self.cmd_csim(k),
            "+CRSM" => self.cmd_crsm(k),
            // Preferred PLMN list selection: 0 user, 1 operator, 2 HPLMN access technology
            "+CPLS" => simple_setting(&mut s.cpls, name, &[0..=2], "(0-2)", "", 1, k),
            "+CPOL" => self.cmd_cpol(k),

            // Network
            "+COPS" => self.cmd_cops(k),
            "+CSQ" => self.cmd_csq(k),
            "+CESQ" => self.cmd_cesq(k),
            "+CIND" => self.cmd_cind(k),
            "+CMER" => multi_setting(
                &mut s.cmer,
                name,
                &[&[0..=3], &[0..=1], &[0..=0], &[0..=2], &[0..=1]],
                "(0-3),(0-1),(0),(0-2),(0-1)",
                k,
            ),

            // Calls and supplementary services
            "+CLIP" => simple_setting(&mut s.clip, name, &[0..=1], "(0,1)", ",1", 1, k),
            "+CRC" => simple_setting(&mut s.crc, name, &[0..=1], "(0,1)", "", 1, k),
            "+CCWA" => simple_setting(&mut s.ccwa, name, &[0..=1], "(0,1)", "", 3, k),
            "+CUSD" => self.cmd_cusd(k),
            "+CLCC" => self.cmd_clcc(k),
            "+CHUP" => match k {
                Kind::Exec => {
                    self.end_call(false);
                    done()
                }
                Kind::Test => done(),
                _ => Err(AtError::Unknown),
            },

            // Packet domain
            "+CGEREP" => {
                multi_setting(&mut s.cgerep, name, &[&[0..=2], &[0..=1]], "(0-2),(0-1)", k)
            }
            "+CGDCONT" => self.cmd_cgdcont(k),
            "+CGATT" => self.cmd_cgatt(k),
            "+CGACT" => self.cmd_cgact(k),
            "+CGPADDR" => self.cmd_cgpaddr(k),
            "+CGCONTRDP" => self.cmd_cgcontrdp(k),

            // SMS (TS 27.005)
            "+CMGF" => sms_errors(simple_setting(
                &mut s.cmgf,
                name,
                &[0..=1],
                "(0,1)",
                "",
                1,
                k,
            )),
            "+CNMI" => sms_errors(multi_setting(
                &mut s.cnmi,
                name,
                &[&[0..=2], &[0..=3], &[0..=3], &[0..=2], &[0..=1]],
                "(0-2),(0-3),(0-3),(0-2),(0,1)",
                k,
            )),
            "+CSCB" => sms_errors(self.cmd_cscb(k)),
            "+CPMS" => sms_errors(self.cmd_cpms(k)),
            "+CMGR" => sms_errors(self.cmd_cmgr(k)),
            "+CMGL" => sms_errors(self.cmd_cmgl(k)),
            "+CMGD" => sms_errors(self.cmd_cmgd(k)),

            name => match RegType::from_name(name) {
                Some(rt) => self.cmd_reg(rt, k),
                None => Err(AtError::Unknown),
            },
        }
    }

    // -- General -------------------------------------------------------------

    /// Error reporting: 0 ERROR, 1 numeric, 2 verbose.
    fn cmd_cmee(&mut self, k: &Kind) -> Answer {
        let mut value = self.settings.cmee as u8;
        let answer = simple_setting(&mut value, "+CMEE", &[0..=2], "(0-2)", "", 1, k)?;
        self.settings.cmee = CmeeMode::from_value(value);
        Ok(answer)
    }

    /// TE character set.
    fn cmd_cscs(&mut self, k: &Kind) -> Answer {
        match k {
            Kind::Set(a) => {
                max_args(a, 1)?;
                let requested = arg_str(a, 0).ok_or(CmeError::IncorrectParameters)?;
                self.settings.cscs = CHARSETS
                    .into_iter()
                    .find(|c| *c == requested)
                    .ok_or(CmeError::IncorrectParameters)?;
                debug!(charset = self.settings.cscs, "character set changed");
                done()
            }
            Kind::Read => line(format!("+CSCS: \"{}\"", self.settings.cscs)),
            Kind::Test => {
                let list: Vec<String> = CHARSETS.iter().map(|c| format!("\"{c}\"")).collect();
                line(format!("+CSCS: ({})", list.join(",")))
            }
            Kind::Exec => Err(AtError::Unknown),
        }
    }

    /// Phone functionality: 0 minimum, 1 full, 4 radio off.
    fn cmd_cfun(&mut self, k: &Kind) -> Answer {
        match k {
            Kind::Set(a) => {
                max_args(a, 2)?;
                let fun = arg(a, 0, &[0..=1, 4..=4], None)?;
                arg(a, 1, &[0..=1], Some(0))?;
                self.cfun = fun;
                tracing::info!(cfun = fun, "phone functionality changed");
                if fun == 1 {
                    if self.cops_mode != 2 {
                        self.set_reg(RegStat::Home);
                    }
                } else {
                    self.end_call(true);
                    self.set_reg(RegStat::NotRegistered);
                }
                done()
            }
            Kind::Read => line(format!("+CFUN: {}", self.cfun)),
            Kind::Test => line("+CFUN: (0,1,4),(0-1)"),
            Kind::Exec => Err(AtError::Unknown),
        }
    }

    /// Wireless data service: 12 GSM, 22 UTRAN, 25 3GPP, 28 E-UTRAN,
    /// 29 GERAN+UTRAN. 27.007 §5.9 answers without a prefix.
    fn cmd_ws46(&mut self, k: &Kind) -> Answer {
        match k {
            Kind::Set(a) => {
                max_args(a, 1)?;
                self.ws46 = arg(a, 0, &[12..=12, 22..=22, 25..=25, 28..=29], None)?;
                debug!(ws46 = self.ws46, "access technology selection changed");
                done()
            }
            Kind::Read => line(self.ws46.to_string()),
            Kind::Test => line("(12,22,25,28,29)"),
            Kind::Exec => Err(AtError::Unknown),
        }
    }

    // -- SIM -----------------------------------------------------------------

    /// Facility lock: nothing is locked, and locking is not supported.
    fn cmd_clck(&mut self, k: &Kind) -> Answer {
        match k {
            Kind::Set(a) => {
                max_args(a, 4)?;
                let fac = arg_str(a, 0).ok_or(CmeError::IncorrectParameters)?;
                if !CLCK_FACILITIES.contains(&fac) {
                    return Err(CmeError::IncorrectParameters.into());
                }
                match arg(a, 1, &[0..=2], None)? {
                    // Query: not active
                    2 => line("+CLCK: 0"),
                    // Unlock: already unlocked
                    0 => done(),
                    _ => Err(CmeError::OperationNotSupported.into()),
                }
            }
            Kind::Test => {
                let list: Vec<String> =
                    CLCK_FACILITIES.iter().map(|f| format!("\"{f}\"")).collect();
                line(format!("+CLCK: ({})", list.join(",")))
            }
            _ => Err(AtError::Unknown),
        }
    }

    /// Generic SIM access: the SIM answers with status words only.
    fn cmd_csim(&mut self, k: &Kind) -> Answer {
        match k {
            Kind::Set(a) => {
                max_args(a, 2)?;
                let len = arg_num(a, 0)?.ok_or(CmeError::IncorrectParameters)?;
                let apdu = arg_str(a, 1).ok_or(CmeError::IncorrectParameters)?;
                if len as usize != apdu.len() {
                    return Err(CmeError::IncorrectParameters.into());
                }
                let sw = match apdu.to_ascii_uppercase().as_str() {
                    // VERIFY PIN1 / PIN2 with no data: 63Cx = x tries left
                    "0020000100" | "0020008100" => "63C3",
                    // UNBLOCK PIN1 / PIN2 (PUK) with no data
                    "002C000100" | "002C008100" => "63CA",
                    // INS not supported
                    _ => "6D00",
                };
                line(format!("+CSIM: 4,\"{sw}\""))
            }
            Kind::Test => done(),
            _ => Err(AtError::Unknown),
        }
    }

    /// Restricted SIM access. Only READ BINARY (176) is supported.
    /// SW 144,0 = success, 106,130 = file not found, 107,0 = wrong offset,
    /// 109,0 = instruction not supported.
    fn cmd_crsm(&mut self, k: &Kind) -> Answer {
        match k {
            Kind::Set(a) => {
                max_args(a, 7)?;
                let command = arg_num(a, 0)?.ok_or(CmeError::IncorrectParameters)?;
                if command != 176 {
                    return line("+CRSM: 109,0");
                }
                let fileid = arg_num(a, 1)?.ok_or(CmeError::IncorrectParameters)?;
                let Some(data) = sim_file(fileid) else {
                    return line("+CRSM: 106,130");
                };

                let offset =
                    (arg_num(a, 2)?.unwrap_or(0) << 8 | arg_num(a, 3)?.unwrap_or(0)) as usize * 2;
                let len = arg_num(a, 4)?.unwrap_or(0) as usize * 2;
                let Some(rest) = data.get(offset..) else {
                    return line("+CRSM: 107,0");
                };
                // P3 = 0 reads to the end of the file
                let data = match len {
                    0 => rest,
                    _ => &rest[..len.min(rest.len())],
                };
                line(format!("+CRSM: 144,0,\"{data}\""))
            }
            Kind::Test => done(),
            _ => Err(AtError::Unknown),
        }
    }

    /// Preferred PLMN list: one entry, which can be read in any format but
    /// not changed. Entries: index,format,oper,GSM,GSM compact,UTRAN,E-UTRAN.
    fn cmd_cpol(&mut self, k: &Kind) -> Answer {
        match k {
            Kind::Set(a) => {
                max_args(a, 7)?;
                if arg_str(a, 0).is_some() || arg_str(a, 2).is_some() {
                    return Err(CmeError::OperationNotSupported.into());
                }
                self.settings.cpol_format = arg(a, 1, &[0..=2], Some(self.settings.cpol_format))?;
                done()
            }
            Kind::Read => {
                let format = self.settings.cpol_format;
                let oper = CopsFormat::from_value(format).operator();
                line(format!("+CPOL: 1,{format},\"{oper}\",1,0,0,1"))
            }
            Kind::Test => line("+CPOL: (1-8),(0-2)"),
            Kind::Exec => Err(AtError::Unknown),
        }
    }

    // -- Network -------------------------------------------------------------

    /// Network registration: `n` 0 off, 1 status URCs, 2 with location.
    fn cmd_reg(&mut self, rt: RegType, k: &Kind) -> Answer {
        match k {
            Kind::Set(a) => {
                max_args(a, 1)?;
                let n = arg(a, 0, &[0..=rt.max_n()], Some(0))?;
                let old = std::mem::replace(&mut self.settings.reg_n[rt as usize], n);
                debug!(setting = rt.name(), value = n, "setting changed");
                // Report the current state once when URCs are turned on
                if old == 0 && n >= 1 {
                    let line = self.reg_line(rt, false);
                    self.push_urc(line);
                }
                done()
            }
            Kind::Read => line(self.reg_line(rt, true)),
            Kind::Test => line(format!("{}: (0-{})", rt.name(), rt.max_n())),
            Kind::Exec => Err(AtError::Unknown),
        }
    }

    /// Operator selection: mode 0 automatic, 1 manual, 2 deregister,
    /// 3 set format, 4 manual then automatic.
    fn cmd_cops(&mut self, k: &Kind) -> Answer {
        match k {
            Kind::Set(a) => {
                max_args(a, 4)?;
                let mode = arg(a, 0, &[0..=4], None)?;
                if arg_str(a, 1).is_some() {
                    self.settings.cops_format = CopsFormat::from_value(arg(a, 1, &[0..=2], None)?);
                } else if mode == 3 {
                    return Err(CmeError::IncorrectParameters.into());
                }

                match mode {
                    0 | 1 | 4 => {
                        if mode != 0 {
                            let oper = arg_str(a, 2).ok_or(CmeError::IncorrectParameters)?;
                            let known = [OPERATOR_LONG, OPERATOR_SHORT, PLMN]
                                .iter()
                                .any(|o| o.eq_ignore_ascii_case(oper));
                            if !known && mode == 1 {
                                return Err(CmeError::NoNetworkService.into());
                            }
                        }
                        self.cops_mode = mode;
                        if self.cfun == 1 {
                            self.set_reg(RegStat::Home);
                        }
                    }
                    2 => {
                        self.cops_mode = 2;
                        self.set_reg(RegStat::NotRegistered);
                    }
                    _ => {}
                }
                debug!(mode, format = ?self.settings.cops_format, "operator selection changed");
                done()
            }
            Kind::Read => {
                if !self.registered() {
                    return line(format!("+COPS: {}", self.cops_mode));
                }
                let format = self.settings.cops_format;
                line(format!(
                    "+COPS: {},{},\"{}\",{ACT_EUTRAN}",
                    self.cops_mode,
                    format as u8,
                    format.operator()
                ))
            }
            Kind::Test => line(format!(
                "+COPS: (2,\"{OPERATOR_LONG}\",\"{OPERATOR_SHORT}\",\"{PLMN}\",{ACT_EUTRAN}),,(0-4),(0-2)"
            )),
            Kind::Exec => Err(AtError::Unknown),
        }
    }

    /// Signal quality: rssi from the signal level, ber unknown.
    fn cmd_csq(&mut self, k: &Kind) -> Answer {
        match k {
            Kind::Exec if self.registered() => {
                line(format!("+CSQ: {},99", CSQ_RSSI[usize::from(self.signal)]))
            }
            Kind::Exec => line("+CSQ: 99,99"),
            Kind::Test => line("+CSQ: (0-31,99),(0-7,99)"),
            _ => Err(AtError::Unknown),
        }
    }

    /// Extended signal quality: rxlev, ber, rscp, ecno, rsrq, rsrp. Only the
    /// E-UTRAN values are known; unknown is 99 for rxlev and ber, 255 for the
    /// rest.
    fn cmd_cesq(&mut self, k: &Kind) -> Answer {
        match k {
            Kind::Exec if self.registered() => {
                let level = usize::from(self.signal);
                line(format!(
                    "+CESQ: 99,99,255,255,{},{}",
                    CESQ_RSRQ[level], CESQ_RSRP[level]
                ))
            }
            Kind::Exec => line("+CESQ: 99,99,255,255,255,255"),
            Kind::Test => {
                line("+CESQ: (0-63,99),(0-7,99),(0-96,255),(0-49,255),(0-34,255),(0-97,255)")
            }
            _ => Err(AtError::Unknown),
        }
    }

    /// Indicators: battchg, signal, service, sound, message, call, roam,
    /// smsfull.
    fn cmd_cind(&mut self, k: &Kind) -> Answer {
        match k {
            Kind::Read => {
                let registered = self.registered();
                let signal = if registered { self.signal } else { 0 };
                let message = u8::from(self.sm.unread() + self.me.unread() > 0);
                let call = u8::from(
                    self.call
                        .as_ref()
                        .is_some_and(|c| c.state == CallState::Active),
                );
                let roam = u8::from(self.reg == RegStat::Roaming);
                let smsfull = u8::from(self.store_ref(self.cpms[2]).is_full());
                line(format!(
                    "+CIND: 5,{signal},{},0,{message},{call},{roam},{smsfull}",
                    u8::from(registered)
                ))
            }
            Kind::Test => line(
                "+CIND: (\"battchg\",(0-5)),(\"signal\",(0-5)),(\"service\",(0,1)),(\"sound\",(0,1)),(\"message\",(0,1)),(\"call\",(0,1)),(\"roam\",(0,1)),(\"smsfull\",(0,1))",
            ),
            _ => Err(AtError::Unknown),
        }
    }

    // -- Calls and supplementary services ------------------------------------

    /// USSD: 0 disable, 1 enable, 2 cancel the session. A request string
    /// gets a canned network answer, shown only when presentation is on.
    fn cmd_cusd(&mut self, k: &Kind) -> Answer {
        match k {
            Kind::Set(a) => {
                max_args(a, 3)?;
                let n = arg(a, 0, &[0..=2], Some(0))?;
                if n != 2 {
                    self.settings.cusd = n;
                }
                if let Some(request) = arg_str(a, 1) {
                    if !self.registered() {
                        return Err(CmeError::NoNetworkService.into());
                    }
                    if self.settings.cusd == 1 {
                        let line = format!("+CUSD: 0,\"{OPERATOR_SHORT}: received {request}\",15");
                        self.push_urc(line);
                    }
                }
                done()
            }
            Kind::Read => line(format!("+CUSD: {}", self.settings.cusd)),
            Kind::Test => line("+CUSD: (0-2)"),
            Kind::Exec => Err(AtError::Unknown),
        }
    }

    /// Current calls: id, dir (0 MO, 1 MT), stat, mode (0 voice), mpty,
    /// number, type.
    fn cmd_clcc(&mut self, k: &Kind) -> Answer {
        match k {
            Kind::Exec => match &self.call {
                Some(c) => line(format!(
                    "+CLCC: 1,{},{},0,0,\"{}\",{}",
                    u8::from(c.incoming),
                    c.state as u8,
                    c.number,
                    sms::toa(&c.number)
                )),
                None => done(),
            },
            Kind::Test => done(),
            _ => Err(AtError::Unknown),
        }
    }

    // -- Packet domain -------------------------------------------------------

    /// PDP context definitions: cid, type, APN, address, d_comp, h_comp.
    /// A bare `<cid>` undefines the context.
    fn cmd_cgdcont(&mut self, k: &Kind) -> Answer {
        match k {
            Kind::Set(a) => {
                max_args(a, 6)?;
                let cid = arg(a, 0, &[1..=16], None)?;
                match arg_str(a, 1) {
                    None if a.len() == 1 => {
                        self.contexts.remove(&cid);
                    }
                    None => return Err(CmeError::IncorrectParameters.into()),
                    Some(requested) => {
                        let pdp_type = PDP_TYPES
                            .into_iter()
                            .find(|t| *t == requested)
                            .ok_or(CmeError::IncorrectParameters)?;
                        arg(a, 4, &[0..=1], Some(0))?;
                        arg(a, 5, &[0..=1], Some(0))?;
                        let apn = arg_str(a, 2).unwrap_or_default().to_string();
                        self.contexts.insert(cid, PdpContext { pdp_type, apn });
                    }
                }
                debug!(cid, context = ?self.contexts.get(&cid), "PDP context changed");
                done()
            }
            Kind::Read => Ok(self
                .contexts
                .iter()
                .map(|(cid, c)| {
                    format!("+CGDCONT: {cid},\"{}\",\"{}\",\"\",0,0", c.pdp_type, c.apn)
                })
                .collect()),
            Kind::Test => lines(&[
                "+CGDCONT: (1-16),\"IP\",,,(0,1),(0,1)",
                "+CGDCONT: (1-16),\"IPV6\",,,(0,1),(0,1)",
                "+CGDCONT: (1-16),\"IPV4V6\",,,(0,1),(0,1)",
            ]),
            Kind::Exec => Err(AtError::Unknown),
        }
    }

    /// Packet-domain attach.
    fn cmd_cgatt(&mut self, k: &Kind) -> Answer {
        match k {
            Kind::Set(a) => {
                max_args(a, 1)?;
                let state = arg(a, 0, &[0..=1], None)?;
                if state == 1 && !self.registered() {
                    return Err(CmeError::NoNetworkService.into());
                }
                self.attached = state == 1;
                debug!(attached = self.attached, "attach state changed");
                done()
            }
            Kind::Read => line(format!("+CGATT: {}", u8::from(self.attached_up()))),
            Kind::Test => line("+CGATT: (0,1)"),
            Kind::Exec => Err(AtError::Unknown),
        }
    }

    /// PDP context activation; only context 1 can be activated.
    fn cmd_cgact(&mut self, k: &Kind) -> Answer {
        match k {
            Kind::Set(a) => {
                max_args(a, 2)?;
                let state = arg(a, 0, &[0..=1], None)?;
                arg(a, 1, &[1..=1], Some(1))?;
                if state == 1 {
                    if !self.contexts.contains_key(&1) {
                        return Err(CmeError::IncorrectParameters.into());
                    }
                    if !self.attached_up() {
                        return Err(CmeError::NoNetworkService.into());
                    }
                }
                self.pdp_active = state == 1;
                debug!(active = self.pdp_active, "PDP context state changed");
                done()
            }
            Kind::Read => line(format!("+CGACT: 1,{}", u8::from(self.pdp_up()))),
            Kind::Test => line("+CGACT: (0,1)"),
            Kind::Exec => Err(AtError::Unknown),
        }
    }

    /// PDP address of context 1.
    fn cmd_cgpaddr(&mut self, k: &Kind) -> Answer {
        match k {
            Kind::Set(a) if !is_cid1(a) => Err(CmeError::IncorrectParameters.into()),
            Kind::Exec | Kind::Set(_) if self.pdp_up() => {
                line(format!("+CGPADDR: 1,\"{IPV4_ADDR}\""))
            }
            Kind::Exec | Kind::Set(_) => line("+CGPADDR: 1"),
            Kind::Test => line("+CGPADDR: (1)"),
            Kind::Read => Err(AtError::Unknown),
        }
    }

    /// Dynamic parameters of context 1: cid, bearer id, APN, address and
    /// mask, gateway, primary and secondary DNS.
    fn cmd_cgcontrdp(&mut self, k: &Kind) -> Answer {
        match k {
            Kind::Set(a) if !is_cid1(a) => Err(CmeError::IncorrectParameters.into()),
            Kind::Exec | Kind::Set(_) => {
                if !self.registered() {
                    return Err(CmeError::NoNetworkService.into());
                }
                match self.contexts.get(&1) {
                    Some(ctx) if self.pdp_up() => line(format!(
                        "+CGCONTRDP: 1,5,\"{}\",\"{IPV4_ADDR_MASK}\",\"{IPV4_GW}\",\"{DNS1}\",\"{DNS2}\"",
                        ctx.apn
                    )),
                    _ => done(),
                }
            }
            Kind::Test => line("+CGCONTRDP: (1)"),
            Kind::Read => Err(AtError::Unknown),
        }
    }

    // -- SMS and cell broadcast (TS 27.005) ----------------------------------

    /// Cell broadcast message types: mode, message IDs, data coding schemes.
    fn cmd_cscb(&mut self, k: &Kind) -> Answer {
        let s = &mut self.settings;
        match k {
            Kind::Set(a) => {
                max_args(a, 3)?;
                s.cscb_mode = arg(a, 0, &[0..=1], Some(0))?;
                if let Some(mids) = arg_str(a, 1) {
                    s.cscb_mids = mids.to_string();
                }
                if let Some(dcss) = arg_str(a, 2) {
                    s.cscb_dcss = dcss.to_string();
                }
                done()
            }
            Kind::Read => line(format!(
                "+CSCB: {},\"{}\",\"{}\"",
                s.cscb_mode, s.cscb_mids, s.cscb_dcss
            )),
            Kind::Test => line("+CSCB: (0,1)"),
            Kind::Exec => Err(AtError::Unknown),
        }
    }

    fn cpms_counts(&self, with_names: bool) -> String {
        let parts = self.cpms.map(|mem| {
            let store = self.store_ref(mem);
            if with_names {
                format!("\"{}\",{},{}", mem.name(), store.used(), store.capacity())
            } else {
                format!("{},{}", store.used(), store.capacity())
            }
        });

        format!("+CPMS: {}", parts.join(","))
    }

    /// Preferred message storage: read/delete, write/send, receive.
    fn cmd_cpms(&mut self, k: &Kind) -> Answer {
        match k {
            Kind::Set(a) => {
                max_args(a, 3)?;
                if arg_str(a, 0).is_none() {
                    return Err(CmeError::IncorrectParameters.into());
                }
                let mut new = self.cpms;
                for (i, slot) in new.iter_mut().enumerate() {
                    if let Some(s) = arg_str(a, i) {
                        *slot = Mem::parse(s).ok_or(CmeError::IncorrectParameters)?;
                    }
                }
                self.cpms = new;
                debug!(storage = ?self.cpms, "message storage changed");
                line(self.cpms_counts(false))
            }
            Kind::Read => line(self.cpms_counts(true)),
            Kind::Test => line("+CPMS: (\"SM\",\"ME\"),(\"SM\",\"ME\"),(\"SM\",\"ME\")"),
            Kind::Exec => Err(AtError::Unknown),
        }
    }

    /// Reads one message.
    fn cmd_cmgr(&mut self, k: &Kind) -> Answer {
        match k {
            Kind::Set(a) => {
                max_args(a, 1)?;
                let index = arg_num(a, 0)?.ok_or(CmeError::IncorrectParameters)?;
                let (cmgf, mem) = (self.settings.cmgf, self.cpms[0]);
                let (status, sms) = self
                    .store(mem)
                    .read(index as usize)
                    .ok_or(CmsError::InvalidMemoryIndex)?;
                lines(&sms_lines(cmgf, status, sms, "+CMGR: "))
            }
            Kind::Test => done(),
            _ => Err(AtError::Unknown),
        }
    }

    /// Lists messages by status (PDU mode 0–4, or the text-mode names).
    fn cmd_cmgl(&mut self, k: &Kind) -> Answer {
        let cmgf = self.settings.cmgf;
        let filter = match k {
            Kind::Exec => 0,
            Kind::Set(a) => {
                max_args(a, 1)?;
                if cmgf == 0 {
                    arg(a, 0, &[0..=4], Some(0))?
                } else {
                    sms::list_filter_from_text(arg_str(a, 0).unwrap_or("REC UNREAD"))
                        .ok_or(CmeError::IncorrectParameters)?
                }
            }
            Kind::Test if cmgf == 0 => return line("+CMGL: (0-4)"),
            Kind::Test => {
                let names: Vec<String> = SmsStatus::ALL
                    .iter()
                    .map(|s| format!("\"{}\"", s.text()))
                    .collect();
                return line(format!("+CMGL: ({},\"ALL\")", names.join(",")));
            }
            Kind::Read => return Err(AtError::Unknown),
        };

        let mem = self.cpms[0];
        Ok(self
            .store(mem)
            .list(filter)
            .into_iter()
            .flat_map(|(index, status, sms)| {
                sms_lines(cmgf, status, sms, &format!("+CMGL: {index},"))
            })
            .collect())
    }

    /// Deletes a message, or several by flag (1 read, 2 read + sent,
    /// 3 read + sent + unsent, 4 all).
    fn cmd_cmgd(&mut self, k: &Kind) -> Answer {
        let mem = self.cpms[0];
        match k {
            Kind::Set(a) => {
                max_args(a, 2)?;
                let index = arg_num(a, 0)?;
                let flag = arg(a, 1, &[0..=4], Some(0))?;
                let store = self.store(mem);
                if flag > 0 {
                    store.delete_by_flag(flag);
                } else {
                    let index = index.ok_or(CmeError::IncorrectParameters)?;
                    if !store.delete(index as usize) {
                        return Err(CmsError::InvalidMemoryIndex.into());
                    }
                }
                done()
            }
            Kind::Test => {
                let used: Vec<String> = self
                    .store(mem)
                    .used_indexes()
                    .iter()
                    .map(usize::to_string)
                    .collect();
                line(format!("+CMGD: ({}),(0-4)", used.join(",")))
            }
            _ => Err(AtError::Unknown),
        }
    }
}

/// Header and body lines for one message: PDU mode (`cmgf` 0) or text mode.
/// `status` is the message status from before it was read.
fn sms_lines(cmgf: u8, status: SmsStatus, sms: &Sms, prefix: &str) -> [String; 2] {
    if cmgf == 0 {
        [
            format!("{prefix}{},,{}", status as u8, sms.tpdu_len()),
            sms.pdu.clone(),
        ]
    } else {
        [
            format!(
                "{prefix}\"{}\",\"{}\",,\"{}\"",
                status.text(),
                sms.from,
                clock::cclk(&sms.scts)
            ),
            sms.text.clone(),
        ]
    }
}

/// True if the arguments are absent or name context 1.
fn is_cid1(args: &[Option<&str>]) -> bool {
    args.len() <= 1 && matches!(arg_num(args, 0), Ok(None | Some(1)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::at::{info, info_line, ok};

    /// True if `resp` is `OK` alone or one or more `\r\n<line>\r\n` frames
    /// followed by `\r\nOK\r\n`.
    fn well_framed(resp: &str) -> bool {
        let Some(mut rest) = resp.strip_suffix("\r\nOK\r\n") else {
            return false;
        };

        while !rest.is_empty() {
            let Some(after) = rest.strip_prefix("\r\n") else {
                return false;
            };
            let Some(end) = after.find("\r\n") else {
                return false;
            };
            let line = &after[..end];
            if line.is_empty() || line.contains(['\r', '\n']) {
                return false;
            }
            rest = &after[end + 2..];
        }

        true
    }

    fn numeric_errors() -> Modem {
        let mut modem = Modem::default();
        modem.settings.cmee = CmeeMode::Numeric;
        modem
    }

    const ALL_COMMANDS: &[&str] = &[
        "AT",
        "ATV1",
        "ATQ0",
        "ATE0",
        "ATE1",
        "ATX4",
        "AT&C1",
        "AT&D2",
        "ATH",
        "ATZ",
        "AT&F",
        "ATI",
        "AT+GCAP",
        "AT+IFC=?",
        "AT+IFC=2,2",
        "AT+IFC?",
        "AT%IPSYS?",
        "AT*CNTI=2",
        "AT+CGMI",
        "AT+CGMM",
        "AT+CGMR",
        "AT+CGSN",
        "AT+CGSN=?",
        "AT+CMEE=0",
        "AT+CMEE=1",
        "AT+CMEE=2",
        "AT+CMEE?",
        "AT+CSCS=?",
        "AT+CSCS=\"UTF-8\"",
        "AT+CSCS=\"GSM\"",
        "AT+CSCS?",
        "AT+WS46=?",
        "AT+WS46?",
        "AT+WS46=28",
        "AT+CFUN?",
        "AT+CFUN=?",
        "AT+CFUN=1",
        "AT+CEMODE?",
        "AT+CEMODE=2",
        "AT+CCLK?",
        "AT+CTZU=1",
        "AT+CTZU?",
        "AT+CPIN?",
        "AT+CPIN=?",
        "AT+CIMI",
        "AT+CLCK=?",
        "AT+CLCK=\"SC\",2",
        "AT+CLCK=\"FD\",2",
        "AT+CLCK=\"SC\",0",
        "AT+CSIM=10,\"0020000100\"",
        "AT+CSIM=10,\"002C000100\"",
        "AT+CSIM=10,\"0020008100\"",
        "AT+CSIM=10,\"002C008100\"",
        "AT+CSIM=10,\"00A4000400\"",
        "AT+CRSM=176,12258,0,0,10",
        "AT+CRSM=176,28589,0,0,4",
        "AT+CRSM=176,28486,0,0,17",
        "AT+CRSM=176,28599,0,0,15",
        "AT+CRSM=176,28478,0,0,0",
        "AT+CRSM=176,28479,0,0,0",
        "AT+CRSM=192,28486,0,0,15",
        "AT+CNUM",
        "AT+CPLS=0",
        "AT+CPLS?",
        "AT+CPOL=,2",
        "AT+CPOL?",
        "AT+CPOL=?",
        "AT+CSQ",
        "AT+CSQ=?",
        "AT+CESQ",
        "AT+CESQ=?",
        "AT+CREG=?",
        "AT+CGREG=?",
        "AT+CEREG=?",
        "AT+C5GREG=?",
        "AT+CGEREP=2",
        "AT+CREG=2",
        "AT+CGREG=2",
        "AT+CEREG=2",
        "AT+C5GREG=2",
        "AT+CREG?",
        "AT+CGREG?",
        "AT+CEREG?",
        "AT+C5GREG?",
        "AT+COPS=3,0",
        "AT+COPS=3,1",
        "AT+COPS=3,2",
        "AT+COPS=0",
        "AT+COPS?",
        "AT+COPS=?",
        "AT+CIND=?",
        "AT+CIND?",
        "AT+CMER=?",
        "AT+CMER=3,0,0,1,0",
        "AT+CMER=3,0,0,1",
        "AT+CMER?",
        "AT+CGATT?",
        "AT+CGATT=1",
        "AT+CGACT?",
        "AT+CGACT=1,1",
        "AT+CGPADDR=1",
        "AT+CGPADDR",
        "AT+CGEREP=?",
        "AT+CGEREP?",
        "AT+CGDCONT=?",
        "AT+CGDCONT?",
        "AT+CGDCONT=1,\"IP\",\"internet\"",
        "AT+CGCONTRDP=1",
        "AT+CLCC=?",
        "AT+CLCC",
        "AT+CHUP",
        "AT+CUSD=?",
        "AT+CUSD=1",
        "AT+CUSD?",
        "AT+CLIP=1",
        "AT+CLIP?",
        "AT+CRC=1",
        "AT+CCWA=1",
        "AT+CMGF=?",
        "AT+CMGF=0",
        "AT+CNMI=?",
        "AT+CNMI=2,1,2,1,0",
        "AT+CNMI?",
        "AT+CPMS=?",
        "AT+CPMS?",
        "AT+CPMS=\"SM\",\"SM\",\"SM\"",
        "AT+CPMS=\"SM\"",
        "AT+CPMS=\"ME\"",
        "AT+CMGL=4",
        "AT+CMGL",
        "AT+CMGD=1",
        "AT+CMGD=?",
        "AT+CSCB=?",
        "AT+CSCB?",
        "AT+CSCB=0",
        // ModemManager's disable sequence
        "AT+CLIP=0",
        "AT+CRC=0",
        "AT+CCWA=0",
        "AT+CUSD=0",
        "AT+CREG=0",
        "AT+CGREG=0",
        "AT+CEREG=0",
        "AT+CMER=0",
        "AT+CGEREP=0",
    ];

    #[test]
    fn every_command_is_handled_and_well_framed() {
        let mut modem = numeric_errors();

        for cmd in ALL_COMMANDS {
            let resp = modem.respond(cmd.as_bytes());
            assert!(!resp.contains("ERROR"), "{cmd}: error {resp:?}");
            assert!(well_framed(&resp), "{cmd}: bad framing {resp:?}");
        }
    }

    #[test]
    fn several_commands_per_line() {
        let mut modem = Modem::default();
        assert_eq!(modem.respond(b"ATE0V1"), ok());
        assert!(!modem.echo());

        assert_eq!(
            modem.respond(b"AT+CMEE=1;+CREG=2;+CREG?"),
            info_line("+CREG: 2,1,\"1A2B\",\"0003C401\",7")
        );

        // Stops at the first error; the rest of the line is not run
        assert_eq!(modem.respond(b"AT+CREG=0;+BOGUS;+CREG=1"), "\r\nERROR\r\n");
        assert_eq!(modem.respond(b"AT+CREG?"), info_line("+CREG: 0,1"));
        assert_eq!(
            modem.respond(b"AT+CREG=0;+CREG=9"),
            "\r\n+CME ERROR: 50\r\n"
        );
    }

    #[test]
    fn defaults_and_reset() {
        let mut modem = Modem::default();
        assert!(modem.echo());

        modem.respond(b"ATE0;+CMEE=2;+CREG=2");
        modem.take_urcs();
        assert_eq!(modem.respond(b"ATZ"), ok());
        assert!(modem.echo());
        assert_eq!(modem.respond(b"AT+CMEE?"), info_line("+CMEE: 0"));
        assert_eq!(modem.respond(b"AT+CREG?"), info_line("+CREG: 0,1"));
    }

    #[test]
    fn keeps_case_of_strings() {
        let mut modem = Modem::default();
        assert_eq!(modem.respond(b"at+cusd=1,\"abc\""), ok());
        assert_eq!(
            modem.take_urcs(),
            vec![urc("+CUSD: 0,\"Nullwave: received abc\",15")]
        );
        // String constants are compared as sent
        assert_eq!(modem.respond(b"AT+CSCS=\"utf-8\""), "\r\nERROR\r\n");
    }

    #[test]
    fn cops_follows_format() {
        let mut modem = Modem::default();
        assert!(modem.respond(b"AT+COPS?").contains(OPERATOR_LONG));
        modem.respond(b"AT+COPS=3,2");
        assert!(modem.respond(b"AT+COPS?").contains("\"00101\""));
        modem.respond(b"AT+COPS=3,1");
        assert!(
            modem
                .respond(b"AT+COPS?")
                .contains("+COPS: 0,1,\"Nullwave\"")
        );
    }

    #[test]
    fn errors_follow_cmee() {
        let mut modem = Modem::default();
        assert_eq!(modem.respond(b"AT+BOGUS"), "\r\nERROR\r\n");
        assert_eq!(modem.respond(b"AT+CREG=7"), "\r\nERROR\r\n");
        modem.respond(b"AT+CMEE=1");
        // Unknown commands are always ERROR (V.250)
        assert_eq!(modem.respond(b"AT+BOGUS"), "\r\nERROR\r\n");
        assert_eq!(modem.respond(b"AT+CSQ?"), "\r\nERROR\r\n");
        assert_eq!(modem.respond(b"AT+CREG=7"), "\r\n+CME ERROR: 50\r\n");
        assert_eq!(modem.respond(b"AT+CMER=3,0,1"), "\r\n+CME ERROR: 50\r\n");
        assert_eq!(modem.respond(b"AT+CLCK=\"SC\",1"), "\r\n+CME ERROR: 4\r\n");
        modem.respond(b"AT+CMEE=2");
        assert_eq!(
            modem.respond(b"AT+CREG=7"),
            "\r\n+CME ERROR: incorrect parameters\r\n"
        );
    }

    #[test]
    fn basic_command_values() {
        let mut modem = Modem::default();
        assert_eq!(modem.respond(b"ATH1"), "\r\nERROR\r\n");
        assert_eq!(modem.respond(b"ATV0"), "\r\nERROR\r\n");
        assert_eq!(modem.respond(b"ATE2"), "\r\nERROR\r\n");
        assert_eq!(modem.respond(b"AT#"), "\r\nERROR\r\n");
        assert_eq!(modem.respond(b"ATD*99#"), "\r\nNO CARRIER\r\n");
    }

    #[test]
    fn registration_read_follows_n() {
        let mut modem = Modem::default();
        modem.respond(b"AT+CREG=2");
        assert!(
            modem
                .respond(b"AT+CREG?")
                .contains("+CREG: 2,1,\"1A2B\",\"0003C401\",7")
        );
        modem.respond(b"AT+CREG=0");
        assert_eq!(modem.respond(b"AT+CREG?"), info_line("+CREG: 0,1"));

        modem.respond(b"AT+C5GREG=2");
        assert_eq!(
            modem.respond(b"AT+C5GREG?"),
            info_line("+C5GREG: 2,1,\"001A2B\",\"00003C401\",11")
        );
    }

    #[test]
    fn enabling_registration_urcs_reports_state() {
        let mut modem = Modem::default();
        modem.respond(b"AT+CEREG=1");
        assert_eq!(modem.take_urcs(), vec![urc("+CEREG: 1")]);
        modem.respond(b"AT+CEREG=1");
        assert!(modem.take_urcs().is_empty());
    }

    #[test]
    fn cfun_changes_registration() {
        let mut modem = Modem::default();
        modem.respond(b"AT+CEREG=2");
        modem.take_urcs();

        modem.respond(b"AT+CFUN=4");
        assert_eq!(modem.take_urcs(), vec![urc("+CEREG: 0")]);
        assert_eq!(modem.respond(b"AT+CEREG?"), info_line("+CEREG: 2,0"));
        assert_eq!(modem.respond(b"AT+COPS?"), info_line("+COPS: 0"));
        assert_eq!(modem.respond(b"AT+CSQ"), info_line("+CSQ: 99,99"));

        modem.respond(b"AT+CFUN=1");
        assert_eq!(
            modem.take_urcs(),
            vec![urc("+CEREG: 1,\"1A2B\",\"0003C401\",7")]
        );
    }

    #[test]
    fn registration_events() {
        let mut modem = Modem::default();
        modem.respond(b"AT+CREG=1");
        modem.respond(b"AT+CMER=3,0,0,1");
        modem.take_urcs();

        modem.handle_event(Event::Register(RegStat::Roaming));
        assert_eq!(modem.take_urcs(), vec![urc("+CREG: 5"), urc("+CIEV: 7,1")]);
        modem.handle_event(Event::Register(RegStat::NotRegistered));
        assert_eq!(
            modem.take_urcs(),
            vec![urc("+CREG: 0"), urc("+CIEV: 3,0"), urc("+CIEV: 7,0")]
        );
    }

    #[test]
    fn signal_event_sends_ciev() {
        let mut modem = Modem::default();
        modem.handle_event(Event::Signal(2));
        assert!(modem.take_urcs().is_empty());
        assert_eq!(modem.respond(b"AT+CSQ"), info_line("+CSQ: 12,99"));

        modem.respond(b"AT+CMER=3,0,0,1");
        modem.handle_event(Event::Signal(5));
        assert_eq!(modem.take_urcs(), vec![urc("+CIEV: 2,5")]);
        assert!(modem.respond(b"AT+CIND?").contains("+CIND: 5,5,1,"));
    }

    #[test]
    fn spec_formats() {
        let mut modem = Modem::default();
        assert_eq!(
            modem.respond(b"AT+CESQ=?"),
            info_line("+CESQ: (0-63,99),(0-7,99),(0-96,255),(0-49,255),(0-34,255),(0-97,255)")
        );
        assert_eq!(modem.respond(b"AT+WS46?"), info_line("28"));
        assert_eq!(modem.respond(b"AT+WS46=?"), info_line("(12,22,25,28,29)"));

        assert_eq!(
            modem.respond(b"AT+CSCS=?"),
            info_line("+CSCS: (\"IRA\",\"GSM\",\"UTF-8\")")
        );
        modem.respond(b"AT+CSCS=\"GSM\"");
        assert_eq!(modem.respond(b"AT+CSCS?"), info_line("+CSCS: \"GSM\""));
        assert_eq!(modem.respond(b"AT+CSCS=\"HEX\""), "\r\nERROR\r\n");
    }

    #[test]
    fn sim_access() {
        let mut modem = Modem::default();
        assert_eq!(
            modem.respond(b"AT+CSIM=10,\"00A4000400\""),
            info_line("+CSIM: 4,\"6D00\"")
        );
        modem.respond(b"AT+CMEE=1");
        assert_eq!(
            modem.respond(b"AT+CSIM=8,\"0020000100\""),
            "\r\n+CME ERROR: 50\r\n"
        );

        // EF_SPN: first 3 bytes, then from offset 1
        assert_eq!(
            modem.respond(b"AT+CRSM=176,28486,0,0,3"),
            info_line("+CRSM: 144,0,\"004E75\"")
        );
        assert_eq!(
            modem.respond(b"AT+CRSM=176,28486,0,1,2"),
            info_line("+CRSM: 144,0,\"4E75\"")
        );
        assert_eq!(
            modem.respond(b"AT+CRSM=176,28486,1,0,2"),
            info_line("+CRSM: 107,0")
        );
        assert_eq!(
            modem.respond(b"AT+CRSM=176,28478,0,0,0"),
            info_line("+CRSM: 106,130")
        );
        assert_eq!(
            modem.respond(b"AT+CRSM=192,28486,0,0,15"),
            info_line("+CRSM: 109,0")
        );
    }

    #[test]
    fn pdp_contexts() {
        let mut modem = numeric_errors();
        assert_eq!(
            modem.respond(b"AT+CGDCONT=2,\"IPV4V6\",\"Other.Apn\""),
            ok()
        );
        assert_eq!(
            modem.respond(b"AT+CGDCONT?"),
            info(&[
                "+CGDCONT: 1,\"IP\",\"internet\",\"\",0,0",
                "+CGDCONT: 2,\"IPV4V6\",\"Other.Apn\",\"\",0,0",
            ])
        );
        assert_eq!(
            modem.respond(b"AT+CGDCONT=3,\"PPP\""),
            "\r\n+CME ERROR: 50\r\n"
        );

        modem.respond(b"AT+CGDCONT=1,\"IP\",\"custom\"");
        assert!(modem.respond(b"AT+CGCONTRDP=1").contains("\"custom\""));

        // Undefining context 1 takes the bearer down
        modem.respond(b"AT+CGDCONT=1");
        assert_eq!(modem.respond(b"AT+CGPADDR=1"), info_line("+CGPADDR: 1"));
        assert_eq!(modem.respond(b"AT+CGACT=1,1"), "\r\n+CME ERROR: 50\r\n");
    }

    #[test]
    fn sms_flow() {
        let mut modem = numeric_errors();
        modem.respond(b"AT+CNMI=2,1,2,1,0");
        modem.handle_event(Event::Sms {
            from: "+15555550123".into(),
            text: "hellohello".into(),
        });
        assert_eq!(modem.take_urcs(), vec![urc("+CMTI: \"SM\",1")]);
        assert!(modem.respond(b"AT+CPMS?").contains("\"SM\",1,30"));

        let read = modem.respond(b"AT+CMGR=1");
        assert!(read.starts_with("\r\n+CMGR: 0,,"), "{read:?}");
        assert!(read.contains("E8329BFD4697D9EC37"), "{read:?}");
        assert!(modem.respond(b"AT+CMGR=1").starts_with("\r\n+CMGR: 1,,"));
        assert!(modem.respond(b"AT+CMGL=4").contains("+CMGL: 1,1,,"));
        assert_eq!(modem.respond(b"AT+CMGD=?"), info_line("+CMGD: (1),(0-4)"));

        assert_eq!(modem.respond(b"AT+CMGD=1"), ok());
        assert_eq!(modem.respond(b"AT+CMGR=1"), "\r\n+CMS ERROR: 321\r\n");
    }

    #[test]
    fn sms_errors_follow_27_005() {
        let mut modem = numeric_errors();
        // Parameter errors are plain ERROR
        assert_eq!(modem.respond(b"AT+CMGF=5"), "\r\nERROR\r\n");
        assert_eq!(modem.respond(b"AT+CPMS=\"XX\""), "\r\nERROR\r\n");
        // +CMS ERROR is reported even with CMEE=0
        modem.respond(b"AT+CMEE=0");
        assert_eq!(modem.respond(b"AT+CMGR=1"), "\r\n+CMS ERROR: 321\r\n");
    }

    #[test]
    fn sms_routed_with_cmt() {
        let mut modem = Modem::default();
        modem.respond(b"AT+CNMI=2,2,0,0,0");
        modem.handle_event(Event::Sms {
            from: "+15555550123".into(),
            text: "hellohello".into(),
        });

        let urcs = modem.take_urcs();
        assert_eq!(urcs.len(), 1);
        assert!(urcs[0].starts_with("\r\n+CMT: ,"), "{urcs:?}");
        assert!(urcs[0].ends_with("E8329BFD4697D9EC37\r\n"), "{urcs:?}");
        assert!(modem.respond(b"AT+CPMS?").contains("\"SM\",0,30"));
    }

    #[test]
    fn sms_text_mode() {
        let mut modem = Modem::default();
        modem.respond(b"AT+CMGF=1");
        modem.handle_event(Event::Sms {
            from: "+15555550123".into(),
            text: "see you".into(),
        });
        // No +CNMI: stored without an indication
        assert!(modem.take_urcs().is_empty());

        let list = modem.respond(b"AT+CMGL=\"ALL\"");
        assert!(
            list.contains("+CMGL: 1,\"REC UNREAD\",\"+15555550123\",,\""),
            "{list:?}"
        );
        assert!(list.contains("\r\nsee you\r\n"), "{list:?}");
    }

    #[test]
    fn call_flow() {
        let mut modem = Modem::default();
        modem.respond(b"AT+CLIP=1");
        modem.handle_event(Event::Call {
            number: "+15555550123".into(),
        });
        assert_eq!(
            modem.take_urcs(),
            vec![urc("RING"), urc("+CLIP: \"+15555550123\",145,,,,0")]
        );
        assert!(
            modem
                .respond(b"AT+CLCC")
                .contains("+CLCC: 1,1,4,0,0,\"+15555550123\",145")
        );

        assert_eq!(modem.respond(b"ATA"), ok());
        assert!(modem.respond(b"AT+CLCC").contains("+CLCC: 1,1,0,"));

        assert_eq!(modem.respond(b"ATH"), ok());
        assert_eq!(modem.respond(b"AT+CLCC"), ok());
        assert_eq!(modem.respond(b"ATA"), urc("NO CARRIER"));
    }

    #[test]
    fn remote_hangup_and_dial() {
        let mut modem = numeric_errors();
        modem.respond(b"AT+CRC=1");
        modem.handle_event(Event::Call {
            number: "5550100".into(),
        });
        assert_eq!(modem.take_urcs(), vec![urc("+CRING: VOICE")]);
        modem.handle_event(Event::Hangup);
        assert_eq!(modem.take_urcs(), vec![urc("NO CARRIER")]);

        assert_eq!(modem.respond(b"ATD+15555550123;"), ok());
        assert!(modem.respond(b"AT+CLCC").contains("+CLCC: 1,0,0,"));
        assert_eq!(modem.respond(b"ATD5550100;"), "\r\n+CME ERROR: 3\r\n");
    }

    #[test]
    fn ussd() {
        let mut modem = Modem::default();
        modem.handle_event(Event::Ussd("hi".into()));
        assert!(modem.take_urcs().is_empty());

        modem.respond(b"AT+CUSD=1");
        modem.handle_event(Event::Ussd("hi".into()));
        assert_eq!(modem.take_urcs(), vec![urc("+CUSD: 0,\"hi\",15")]);

        modem.respond(b"AT+CUSD=1,\"*100#\",15");
        assert_eq!(
            modem.take_urcs(),
            vec![urc("+CUSD: 0,\"Nullwave: received *100#\",15")]
        );

        // n = 0 turns presentation off: no answer is shown
        modem.respond(b"AT+CUSD=0,\"*100#\",15");
        assert!(modem.take_urcs().is_empty());
    }
}
