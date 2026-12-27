use color_eyre::Section;
use eyre::WrapErr;
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Write};
use tracing::{debug, info_span, trace, warn};
use tracing_error::ErrorLayer;
use tracing_subscriber::{EnvFilter, fmt, prelude::*};

/// Port opened by the mock; ModemManager talks to the other end of the pair.
const MOCK_PORT: &str = "/dev/smd1";
const HOST_PORT: &str = "/dev/smd0";

// ---------------------------------------------------------------------------
// Modem identity and network data.
//
// Every name and identifier is made up. The PLMN is the ITU/3GPP test
// network 001/01, which no operator owns.
// ---------------------------------------------------------------------------

const MANUFACTURER: &str = "Nullwave Labs";
const MODEL: &str = "NW-2000";
const REVISION: &str = concat!("NW2000_FW_", env!("CARGO_PKG_VERSION"));
/// 15 digits: test TAC prefix "00" plus a Luhn check digit.
const IMEI: &str = "001234567890128";

const MCC: &str = "001";
const MNC: &str = "01";
const MSIN: &str = "0123456789";
/// 19 digits: "89" (telecom) + "001" + issuer/account + Luhn check digit.
const ICCID: &str = "8900101000000000001";

/// Long operator name; also stored as the SIM Service Provider Name.
const OPERATOR_LONG: &str = "Nullwave Mobile";
const OPERATOR_SHORT: &str = "Nullwave";
/// Fictional number from the 555-01xx range.
const OWN_NUMBER: &str = "+15555550100";

/// Tracking Area Code (16 bits).
const TAC: &str = "1A2B";
/// E-UTRAN cell ID (28 bits).
const EUTRA_CI: &str = "0003C401";
/// NR cell ID (36 bits).
const NR_CI: &str = "00003C401";
/// Access technology for +CREG/+CGREG/+CEREG/+COPS: 7 = E-UTRAN.
const ACT_EUTRAN: u8 = 7;
/// Access technology for +C5GREG: 11 = NR connected to 5GCN.
const ACT_NR_5GCN: u8 = 11;

const APN: &str = "internet";
/// Local address and subnet mask, in the +CGCONTRDP dotted form.
const IPV4_ADDR_MASK: &str = "10.123.45.67.255.255.255.0";
const IPV4_GW: &str = "10.123.45.1";
const DNS1: &str = "10.123.45.2";
const DNS2: &str = "10.123.45.3";

const SMS_SM_CAPACITY: u32 = 30;
const SMS_ME_CAPACITY: u32 = 100;

/// EF_SPN size in bytes: 1 display-condition byte + 16 name bytes.
const EF_SPN_LEN: usize = 17;
/// EF_ECC as 5 entries of 3 BCD bytes: 112, 911, 999, then 2 empty entries.
const EF_ECC: &str = "11F2FF91F1FF99F9FFFFFFFFFFFFFF";

// ---------------------------------------------------------------------------
// Derived values
// ---------------------------------------------------------------------------

/// Numeric PLMN code, MCC followed by MNC.
fn plmn() -> String {
    format!("{MCC}{MNC}")
}

fn imsi() -> String {
    format!("{MCC}{MNC}{MSIN}")
}

/// Encodes a digit string as SIM BCD: padded with `F` to whole bytes, with
/// the two nibbles of each byte swapped.
fn bcd_swapped(digits: &str) -> String {
    let mut padded: Vec<char> = digits.chars().collect();
    if padded.len() % 2 == 1 {
        padded.push('F');
    }

    padded
        .chunks(2)
        .flat_map(|pair| [pair[1], pair[0]])
        .collect()
}

/// Hex payload of EF_SPN: display condition `00`, then the ASCII name,
/// padded with `FF` to `len` bytes.
fn spn_hex(name: &str, len: usize) -> String {
    assert!(name.len() < len, "SPN does not fit into EF_SPN");

    let mut hex = String::from("00");
    for b in name.bytes() {
        hex.push_str(&format!("{b:02X}"));
    }
    for _ in name.len() + 1..len {
        hex.push_str("FF");
    }

    hex
}

/// EF_AD: normal operation, no extra settings, then the MNC length.
fn ef_ad() -> String {
    format!("000000{:02X}", MNC.len())
}

// ---------------------------------------------------------------------------
// Response framing (V.250 verbose mode)
// ---------------------------------------------------------------------------

fn ok() -> String {
    "\r\nOK\r\n".to_string()
}

/// Information response: each line framed as `\r\n<line>\r\n`, then `OK`.
fn info(lines: &[&str]) -> String {
    let mut out = String::new();
    for line in lines {
        out.push_str("\r\n");
        out.push_str(line);
        out.push_str("\r\n");
    }
    out.push_str(&ok());

    out
}

/// Answer to `AT+CRSM`: status words and response data, then `OK`.
fn crsm(sw1: u8, sw2: u8, data: &str) -> String {
    info(&[&format!("+CRSM: {sw1},{sw2},\"{data}\"")])
}

/// Result-code mode set with `AT+CMEE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CmeeMode {
    /// `+CMEE=0`: plain `ERROR` (the V.250 default).
    Off,
    /// `+CMEE=1`: numeric `+CME ERROR: <n>`.
    Numeric,
    /// `+CMEE=2`: verbose `+CME ERROR: <text>`.
    Verbose,
}

/// Error for an unsupported command (+CME error 4, "operation not supported").
fn error(mode: CmeeMode) -> String {
    match mode {
        CmeeMode::Off => "\r\nERROR\r\n",
        CmeeMode::Numeric => "\r\n+CME ERROR: 4\r\n",
        CmeeMode::Verbose => "\r\n+CME ERROR: operation not supported\r\n",
    }
    .to_string()
}

/// Operator format set with `AT+COPS=3,<format>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CopsFormat {
    Long,
    Short,
    Numeric,
}

#[derive(Debug)]
struct Modem {
    echo: bool,
    cmee: CmeeMode,
    cops_format: CopsFormat,
}

impl Default for Modem {
    fn default() -> Self {
        Self {
            echo: false,
            cmee: CmeeMode::Off,
            cops_format: CopsFormat::Numeric,
        }
    }
}

impl Modem {
    /// Answers one command line. The line has no terminator and is already in
    /// upper case.
    fn respond(&mut self, cmd: &[u8]) -> String {
        match cmd {
            // -------------------------------------------------------------
            // V.250 basic commands
            // -------------------------------------------------------------
            b"AT" => ok(),
            // Verbose result codes (the only mode the mock supports)
            b"ATV1" => ok(),
            // Echo off / on
            b"ATE0" => {
                self.echo = false;
                debug!(echo = self.echo, "echo mode changed");
                ok()
            }
            b"ATE1" => {
                self.echo = true;
                debug!(echo = self.echo, "echo mode changed");
                ok()
            }
            // ATX4: extended result codes (busy and dial-tone detection)
            // AT&C1: DCD follows the carrier state
            b"ATX4" | b"AT&C1" => ok(),
            // Hook control (hang up)
            b"ATH" => ok(),
            // Reset to the saved profile
            b"ATZ" => ok(),
            // Product identification
            b"ATI" => info(&[MANUFACTURER, MODEL, &format!("Revision: {REVISION}")]),
            // Capabilities list
            b"AT+GCAP" => info(&["+GCAP: +CGSM"]),
            // DTE-DCE local flow control: 0 none, 1 XON/XOFF, 2 RTS/CTS
            b"AT+IFC=?" => info(&["+IFC: (0-2),(0-2)"]),
            b"AT+IFC=2,2" => ok(),

            // -------------------------------------------------------------
            // Vendor-specific
            // -------------------------------------------------------------
            // Proprietary system query: not supported, but answer OK
            b"AT%IPSYS?" => ok(),
            // Current network technology
            b"AT*CNTI=2" => info(&["*CNTI: 2,LTE"]),

            // -------------------------------------------------------------
            // TS 27.007 general: identification, errors, character set
            // -------------------------------------------------------------
            // Manufacturer / model / revision / serial number (IMEI)
            b"AT+CGMI" => info(&[MANUFACTURER]),
            b"AT+CGMM" => info(&[MODEL]),
            b"AT+CGMR" => info(&[REVISION]),
            b"AT+CGSN" => info(&[IMEI]),
            // Error reporting: 0 ERROR, 1 numeric, 2 verbose
            b"AT+CMEE=0" => {
                self.cmee = CmeeMode::Off;
                debug!(cmee = ?self.cmee, "error reporting mode changed");
                ok()
            }
            b"AT+CMEE=1" => {
                self.cmee = CmeeMode::Numeric;
                debug!(cmee = ?self.cmee, "error reporting mode changed");
                ok()
            }
            b"AT+CMEE=2" => {
                self.cmee = CmeeMode::Verbose;
                debug!(cmee = ?self.cmee, "error reporting mode changed");
                ok()
            }
            // TE character set
            b"AT+CSCS=?" => info(&["+CSCS: (\"UTF-8\",\"GSM\",\"IRA\",\"HEX\")"]),
            b"AT+CSCS=\"UTF-8\"" => ok(),
            b"AT+CSCS?" => info(&["+CSCS: \"UTF-8\""]),
            // Supported access technologies: 12 GSM, 22 UTRAN, 25 3GPP,
            // 28 E-UTRAN, 29 GERAN+UTRAN
            b"AT+WS46=?" => info(&["+WS46: (12,22,25,28,29)"]),
            // Phone functionality: 1 = full
            b"AT+CFUN?" => info(&["+CFUN: 1"]),
            // EPS mode of operation: 2 = data centric
            b"AT+CEMODE?" => info(&["+CEMODE: 2"]),
            // Clock: "yy/MM/dd,hh:mm:ss±zz", zz in quarter hours
            // TODO update time
            b"AT+CCLK?" => info(&["+CCLK: \"26/08/03,14:30:27+08\""]),
            // Automatic time zone update
            b"AT+CTZU=1" => ok(),

            // -------------------------------------------------------------
            // SIM
            // -------------------------------------------------------------
            // PIN state
            b"AT+CPIN?" => info(&["+CPIN: READY"]),
            // IMSI
            b"AT+CIMI" => info(&[&imsi()]),
            // Facility lock test: supported facilities
            b"AT+CLCK=?" => info(&[
                "+CLCK: (\"SC\",\"AO\",\"OI\",\"OX\",\"AI\",\"IR\",\"AB\",\"AG\",\"AC\",\"FD\")",
            ]),
            // SIM PIN lock and fixed dialling: 0 = not active
            b"AT+CLCK=\"SC\",2" | b"AT+CLCK=\"FD\",2" => info(&["+CLCK: 0"]),
            // Generic SIM access (APDU) with empty data, to read retry
            // counters. SW 63Cx = x tries left.
            // 0020 00 01: VERIFY PIN1, 0020 00 81: VERIFY PIN2
            b"AT+CSIM=10,\"0020000100\"" | b"AT+CSIM=10,\"0020008100\"" => {
                info(&["+CSIM: 4,\"63C3\""])
            }
            // 002C 00 01: UNBLOCK PIN1 (PUK1), 002C 00 81: UNBLOCK PIN2 (PUK2)
            b"AT+CSIM=10,\"002C000100\"" | b"AT+CSIM=10,\"002C008100\"" => {
                info(&["+CSIM: 4,\"63CA\""])
            }
            // Restricted SIM access, READ BINARY (176).
            // SW 144,0 (0x9000) = success, 106,130 (0x6A82) = file not found.
            // EF_ICCID (0x2FE2)
            b"AT+CRSM=176,12258,0,0,10" => crsm(144, 0, &bcd_swapped(ICCID)),
            // EF_AD (0x6FAD): administrative data, last byte = MNC length
            b"AT+CRSM=176,28589,0,0,4" => crsm(144, 0, &ef_ad()),
            // EF_SPN (0x6F46): service provider name
            b"AT+CRSM=176,28486,0,0,17" => crsm(144, 0, &spn_hex(OPERATOR_LONG, EF_SPN_LEN)),
            // EF_ECC (0x6FB7): emergency call codes
            b"AT+CRSM=176,28599,0,0,15" => crsm(144, 0, EF_ECC),
            // EF_GID1 (0x6F3E) / EF_GID2 (0x6F3F): group identifiers, absent
            b"AT+CRSM=176,28478,0,0,0" | b"AT+CRSM=176,28479,0,0,0" => crsm(106, 130, ""),
            // Subscriber number: type 145 = international
            b"AT+CNUM" => info(&[&format!("+CNUM: \"{OPERATOR_SHORT}\",\"{OWN_NUMBER}\",145")]),
            // Preferred PLMN list: select the user-controlled list
            b"AT+CPLS=0" => ok(),
            // Preferred PLMN list: numeric format; entries are
            // index,format,oper,GSM,GSM compact,UTRAN,E-UTRAN
            b"AT+CPOL=,2" => ok(),
            b"AT+CPOL?" => info(&[&format!("+CPOL: 1,2,\"{}\",1,0,0,1", plmn())]),

            // -------------------------------------------------------------
            // Network registration and operator
            // -------------------------------------------------------------
            // Signal quality: rssi 22 (about -69 dBm), ber unknown
            b"AT+CSQ" => info(&["+CSQ: 22,99"]),
            b"AT+CESQ=?" => {
                info(&["+CESQ: (0-63,99),(0-7,99),(0-91,99),(0-92,99),(0-34,99),(0-97,99)"])
            }
            // Registration test commands
            b"AT+CEREG=?" => info(&["+CEREG: (0-3)"]),
            b"AT+C5GREG=?" => info(&["+C5GREG: (0-3)"]),
            // Enable unsolicited codes for packet-domain events and for CS,
            // GPRS and EPS registration
            b"AT+CGEREP=2" | b"AT+CREG=2" | b"AT+CGREG=2" | b"AT+CEREG=2" => ok(),
            // Registration status: n=2, stat=1 (registered, home), TAC, CI, AcT
            b"AT+CREG?" => info(&[&format!("+CREG: 2,1,\"{TAC}\",\"{EUTRA_CI}\",{ACT_EUTRAN}")]),
            b"AT+CGREG?" => info(&[&format!(
                "+CGREG: 2,1,\"{TAC}\",\"{EUTRA_CI}\",{ACT_EUTRAN}"
            )]),
            b"AT+CEREG?" => info(&[&format!(
                "+CEREG: 2,1,\"{TAC}\",\"{EUTRA_CI}\",{ACT_EUTRAN}"
            )]),
            b"AT+C5GREG?" => info(&[&format!("+C5GREG: 2,1,\"{TAC}\",\"{NR_CI}\",{ACT_NR_5GCN}")]),
            // Operator format: 0 long name, 1 short name, 2 numeric PLMN
            b"AT+COPS=3,0" => {
                self.cops_format = CopsFormat::Long;
                debug!(cops_format = ?self.cops_format, "operator format changed");
                ok()
            }
            b"AT+COPS=3,1" => {
                self.cops_format = CopsFormat::Short;
                debug!(cops_format = ?self.cops_format, "operator format changed");
                ok()
            }
            b"AT+COPS=3,2" => {
                self.cops_format = CopsFormat::Numeric;
                debug!(cops_format = ?self.cops_format, "operator format changed");
                ok()
            }
            // Current operator: mode 0 (automatic), format, name, AcT
            b"AT+COPS?" => {
                let (format, name) = match self.cops_format {
                    CopsFormat::Long => (0, OPERATOR_LONG.to_string()),
                    CopsFormat::Short => (1, OPERATOR_SHORT.to_string()),
                    CopsFormat::Numeric => (2, plmn()),
                };
                info(&[&format!("+COPS: 0,{format},\"{name}\",{ACT_EUTRAN}")])
            }
            // Indicator control: battchg, signal, service, sound, message,
            // call, roam, smsfull
            b"AT+CIND=?" => info(&[
                "+CIND: (\"battchg\",(0-5)),(\"signal\",(0-5)),(\"service\",(0,1)),(\"sound\",(0,1)),(\"message\",(0,1)),(\"call\",(0,1)),(\"roam\",(0,1)),(\"smsfull\",(0,1))",
            ]),
            b"AT+CIND?" => info(&["+CIND: 5,5,1,0,0,0,0,0"]),
            // Mobile termination event reporting: mode, keyp, disp, ind, bfr
            b"AT+CMER=?" => info(&["+CMER: (0-3),(0-1),(0),(0-2),(0-1)"]),
            b"AT+CMER=3,0,0,1,0" | b"AT+CMER=3,0,0,1" => ok(),

            // -------------------------------------------------------------
            // Packet domain
            // -------------------------------------------------------------
            // GPRS attach state: 1 = attached
            b"AT+CGATT?" => info(&["+CGATT: 1"]),
            b"AT+CGEREP=?" => info(&["+CGEREP: (0-2),(0-1)"]),
            // PDP context ranges: cid, type, APN, address, d_comp, h_comp
            b"AT+CGDCONT=?" => info(&[
                "+CGDCONT: (1-16),\"IP\",,,(0,1),(0,1)",
                "+CGDCONT: (1-16),\"IPV6\",,,(0,1),(0,1)",
                "+CGDCONT: (1-16),\"IPV4V6\",,,(0,1),(0,1)",
            ]),
            // Defined PDP contexts: one IPv4 context, address not yet assigned
            b"AT+CGDCONT?" => info(&[&format!("+CGDCONT: 1,\"IP\",\"{APN}\",\"\",0,0")]),
            // Dynamic parameters of context 1: cid, bearer id, APN,
            // address + mask, gateway, primary and secondary DNS
            b"AT+CGCONTRDP=1" => info(&[&format!(
                "+CGCONTRDP: 1,5,\"{APN}\",\"{IPV4_ADDR_MASK}\",\"{IPV4_GW}\",\"{DNS1}\",\"{DNS2}\""
            )]),

            // -------------------------------------------------------------
            // Calls and supplementary services
            // -------------------------------------------------------------
            // List current calls: none
            b"AT+CLCC=?" | b"AT+CLCC" => ok(),
            // USSD: 0 disable, 1 enable, 2 cancel session
            b"AT+CUSD=?" => info(&["+CUSD: (0-2)"]),
            b"AT+CUSD=1" => ok(),
            // Calling line identification presentation
            b"AT+CLIP=1" => ok(),
            // Extended format for incoming-call indication
            b"AT+CRC=1" => ok(),
            // Call waiting notifications
            b"AT+CCWA=1" => ok(),

            // -------------------------------------------------------------
            // SMS (TS 27.005) and cell broadcast
            // -------------------------------------------------------------
            // Message format: 0 PDU, 1 text
            b"AT+CMGF=?" => info(&["+CMGF: (0,1)"]),
            b"AT+CMGF=0" => ok(),
            // New message indications to TE
            b"AT+CNMI=?" => info(&["+CNMI: (0-2),(0-3),(0-3),(0-2),(0,1)"]),
            b"AT+CNMI=2,1,2,1,0" => ok(),
            // Preferred message storage: SM = SIM, ME = modem
            b"AT+CPMS=?" => info(&["+CPMS: (\"SM\",\"ME\"),(\"SM\",\"ME\"),(\"SM\",\"ME\")"]),
            b"AT+CPMS?" => info(&[&format!(
                "+CPMS: \"SM\",0,{c},\"SM\",0,{c},\"SM\",0,{c}",
                c = SMS_SM_CAPACITY
            )]),
            b"AT+CPMS=\"SM\",\"SM\",\"SM\"" | b"AT+CPMS=\"SM\"" => {
                info(&[&format!("+CPMS: 0,{c},0,{c},0,{c}", c = SMS_SM_CAPACITY)])
            }
            b"AT+CPMS=\"ME\"" => info(&[&format!("+CPMS: 0,{c},0,{c},0,{c}", c = SMS_ME_CAPACITY)]),
            // List messages: 4 = all (PDU mode); storage is empty
            b"AT+CMGL=4" => ok(),
            // Cell broadcast message types
            b"AT+CSCB=?" => info(&["+CSCB: (0,1)"]),
            b"AT+CSCB?" => info(&["+CSCB: 0,\"\",\"\""]),

            unhandled => {
                warn!(cmd = %unhandled.escape_ascii(), "unhandled command");

                error(self.cmee)
            }
        }
    }
}

fn main() -> eyre::Result<()> {
    tracing_subscriber::registry()
        .with(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .with(fmt::layer().with_writer(std::io::stderr))
        .with(ErrorLayer::default())
        .init();
    color_eyre::install()?;

    tracing::info!(
        manufacturer = MANUFACTURER,
        model = MODEL,
        revision = REVISION,
        port = MOCK_PORT,
        host_port = HOST_PORT,
        "mock modem started"
    );

    // Open our end of the null-modem pair
    let port = OpenOptions::new()
        .read(true)
        .write(true)
        .open(MOCK_PORT)
        .wrap_err_with(|| format!("failed to open {MOCK_PORT}"))
        .suggestion(format!(
            "Is the null-modem pair set up? ModemManager should use {HOST_PORT}"
        ))?;

    let mut reader = BufReader::new(port);
    let mut buf = Vec::new();
    let mut modem = Modem::default();

    loop {
        buf.clear();

        let bytes = reader
            .read_until(b'\r', &mut buf)
            .wrap_err("failed to read from port")?;
        if bytes == 0 {
            tracing::info!("port closed");
            break;
        }

        trace!(bytes, raw = %buf.escape_ascii(), "read from port");

        // Drop the terminator, and the "\n" left over from a "\r\n" line end
        let line = buf.strip_suffix(b"\r").unwrap_or(&buf).trim_ascii();
        if line.is_empty() {
            trace!("empty line ignored");
            continue;
        }

        let _span = info_span!("at", cmd = %line.escape_ascii()).entered();
        tracing::info!("<- command");

        let response = modem.respond(&line.to_ascii_uppercase());

        let writer = reader.get_mut();
        let mut reply = Vec::with_capacity(line.len() + 1 + response.len());
        if modem.echo {
            reply.extend_from_slice(line);
            reply.push(b'\r');
        }
        reply.extend_from_slice(response.as_bytes());
        writer
            .write_all(&reply)
            .wrap_err("failed to write reply to port")?;

        tracing::info!(response = ?response.trim(), "-> response");
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn luhn_valid(digits: &str) -> bool {
        let sum: u32 = digits
            .chars()
            .rev()
            .enumerate()
            .map(|(i, c)| {
                let d = c.to_digit(10).expect("not a digit");
                if i % 2 == 1 {
                    let d = d * 2;
                    if d > 9 { d - 9 } else { d }
                } else {
                    d
                }
            })
            .sum();

        sum % 10 == 0
    }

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

    const ALL_COMMANDS: &[&str] = &[
        "AT",
        "ATV1",
        "ATE0",
        "ATE1",
        "ATX4",
        "AT&C1",
        "ATH",
        "ATZ",
        "ATI",
        "AT+GCAP",
        "AT+IFC=?",
        "AT+IFC=2,2",
        "AT%IPSYS?",
        "AT*CNTI=2",
        "AT+CGMI",
        "AT+CGMM",
        "AT+CGMR",
        "AT+CGSN",
        "AT+CMEE=0",
        "AT+CMEE=1",
        "AT+CMEE=2",
        "AT+CSCS=?",
        "AT+CSCS=\"UTF-8\"",
        "AT+CSCS?",
        "AT+WS46=?",
        "AT+CFUN?",
        "AT+CEMODE?",
        "AT+CCLK?",
        "AT+CTZU=1",
        "AT+CPIN?",
        "AT+CIMI",
        "AT+CLCK=?",
        "AT+CLCK=\"SC\",2",
        "AT+CLCK=\"FD\",2",
        "AT+CSIM=10,\"0020000100\"",
        "AT+CSIM=10,\"002C000100\"",
        "AT+CSIM=10,\"0020008100\"",
        "AT+CSIM=10,\"002C008100\"",
        "AT+CRSM=176,12258,0,0,10",
        "AT+CRSM=176,28589,0,0,4",
        "AT+CRSM=176,28486,0,0,17",
        "AT+CRSM=176,28599,0,0,15",
        "AT+CRSM=176,28478,0,0,0",
        "AT+CRSM=176,28479,0,0,0",
        "AT+CNUM",
        "AT+CPLS=0",
        "AT+CPOL=,2",
        "AT+CPOL?",
        "AT+CSQ",
        "AT+CESQ=?",
        "AT+CEREG=?",
        "AT+C5GREG=?",
        "AT+CGEREP=2",
        "AT+CREG=2",
        "AT+CGREG=2",
        "AT+CEREG=2",
        "AT+CREG?",
        "AT+CGREG?",
        "AT+CEREG?",
        "AT+C5GREG?",
        "AT+COPS=3,0",
        "AT+COPS=3,1",
        "AT+COPS=3,2",
        "AT+COPS?",
        "AT+CIND=?",
        "AT+CIND?",
        "AT+CMER=?",
        "AT+CMER=3,0,0,1,0",
        "AT+CMER=3,0,0,1",
        "AT+CGATT?",
        "AT+CGEREP=?",
        "AT+CGDCONT=?",
        "AT+CGDCONT?",
        "AT+CGCONTRDP=1",
        "AT+CLCC=?",
        "AT+CLCC",
        "AT+CUSD=?",
        "AT+CUSD=1",
        "AT+CLIP=1",
        "AT+CRC=1",
        "AT+CCWA=1",
        "AT+CMGF=?",
        "AT+CMGF=0",
        "AT+CNMI=?",
        "AT+CNMI=2,1,2,1,0",
        "AT+CPMS=?",
        "AT+CPMS?",
        "AT+CPMS=\"SM\",\"SM\",\"SM\"",
        "AT+CPMS=\"SM\"",
        "AT+CPMS=\"ME\"",
        "AT+CMGL=4",
        "AT+CSCB=?",
        "AT+CSCB?",
    ];

    #[test]
    fn every_command_is_handled_and_well_framed() {
        let mut modem = Modem {
            cmee: CmeeMode::Numeric,
            ..Modem::default()
        };

        for cmd in ALL_COMMANDS {
            let resp = modem.respond(cmd.as_bytes());
            assert!(well_framed(&resp), "{cmd}: bad framing {resp:?}");
        }
    }

    #[test]
    fn identifiers_are_valid() {
        assert_eq!(IMEI.len(), 15);
        assert!(luhn_valid(IMEI));
        assert_eq!(ICCID.len(), 19);
        assert!(luhn_valid(ICCID));
        assert_eq!(imsi(), "001010123456789");
        assert_eq!(NR_CI.len(), 9);
    }

    #[test]
    fn sim_payloads_match_constants() {
        assert_eq!(bcd_swapped(ICCID), "980001010000000000F1");
        assert_eq!(spn_hex(OPERATOR_LONG, EF_SPN_LEN).len(), EF_SPN_LEN * 2);
        assert_eq!(ef_ad(), "00000002");
        assert_eq!(EF_ECC.len(), 15 * 2);
    }

    #[test]
    fn cops_follows_format() {
        let mut modem = Modem::default();
        assert!(modem.respond(b"AT+COPS?").contains("\"00101\""));
        modem.respond(b"AT+COPS=3,0");
        assert!(modem.respond(b"AT+COPS?").contains(OPERATOR_LONG));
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
        modem.respond(b"AT+CMEE=1");
        assert_eq!(modem.respond(b"AT+BOGUS"), "\r\n+CME ERROR: 4\r\n");
        modem.respond(b"AT+CMEE=2");
        assert_eq!(
            modem.respond(b"AT+BOGUS"),
            "\r\n+CME ERROR: operation not supported\r\n"
        );
    }
}
