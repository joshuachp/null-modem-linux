//! SMS storage and SMS-DELIVER PDU encoding (TS 23.040, TS 23.038).

use jiff::civil::DateTime;

use crate::clock;
use crate::identity::{bcd_swapped, hex};

/// Message status (TS 27.005 `<stat>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmsStatus {
    RecUnread = 0,
    RecRead = 1,
    StoUnsent = 2,
    StoSent = 3,
}

impl SmsStatus {
    pub const ALL: [Self; 4] = [
        Self::RecUnread,
        Self::RecRead,
        Self::StoUnsent,
        Self::StoSent,
    ];

    pub fn text(self) -> &'static str {
        match self {
            Self::RecUnread => "REC UNREAD",
            Self::RecRead => "REC READ",
            Self::StoUnsent => "STO UNSENT",
            Self::StoSent => "STO SENT",
        }
    }
}

/// `AT+CMGL` text-mode filter to its PDU-mode number (4 = all).
pub fn list_filter_from_text(text: &str) -> Option<u8> {
    if text == "ALL" {
        return Some(4);
    }

    SmsStatus::ALL
        .into_iter()
        .find(|s| s.text() == text)
        .map(|s| s as u8)
}

/// Type of address: 145 international, 129 national/unknown.
pub fn toa(number: &str) -> u8 {
    if number.starts_with('+') { 145 } else { 129 }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sms {
    pub status: SmsStatus,
    pub from: String,
    pub text: String,
    pub scts: DateTime,
    /// Full PDU in hex, starting with an empty SMSC address.
    pub pdu: String,
}

impl Sms {
    /// A received, unread message.
    pub fn deliver(from: &str, text: &str, scts: DateTime) -> Self {
        let pdu = encode_deliver(from, text, &scts);

        Self {
            status: SmsStatus::RecUnread,
            from: from.to_string(),
            text: text.to_string(),
            scts,
            pdu,
        }
    }

    /// TPDU length in octets: the PDU without its one-octet empty SMSC
    /// address.
    pub fn tpdu_len(&self) -> usize {
        self.pdu.len() / 2 - 1
    }

    fn mark_read(&mut self) {
        if self.status == SmsStatus::RecUnread {
            self.status = SmsStatus::RecRead;
        }
    }
}

/// Maps text to the GSM 7-bit default alphabet, at most 160 septets.
/// Characters that need the extension table or are missing become `?`.
fn gsm7_septets(text: &str) -> Vec<u8> {
    text.chars()
        .take(160)
        .map(|c| match c {
            '@' => 0x00,
            '$' => 0x02,
            '_' => 0x11,
            '\n' | '\r' => c as u8,
            '[' | '\\' | ']' | '^' | '`' | '{' | '|' | '}' | '~' => b'?',
            ' '..='~' => c as u8,
            _ => b'?',
        })
        .collect()
}

/// Packs 7-bit septets into octets, least significant bit first.
fn pack_7bit(septets: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(septets.len() * 7 / 8 + 1);
    let mut acc: u32 = 0;
    let mut bits = 0;

    for &s in septets {
        acc |= u32::from(s & 0x7F) << bits;
        bits += 7;
        while bits >= 8 {
            out.push((acc & 0xFF) as u8);
            acc >>= 8;
            bits -= 8;
        }
    }
    if bits > 0 {
        out.push((acc & 0xFF) as u8);
    }

    out
}

/// Builds an SMS-DELIVER PDU (hex).
pub fn encode_deliver(from: &str, text: &str, scts: &DateTime) -> String {
    let digits: String = from.chars().filter(char::is_ascii_digit).collect();
    let septets = gsm7_septets(text);

    // TP-MTI = SMS-DELIVER, TP-MMS = no more messages
    let mut tpdu = String::from("04");
    // TP-OA: number of digits, type of address, BCD digits
    tpdu.push_str(&format!("{:02X}{:02X}", digits.len(), toa(from)));
    tpdu.push_str(&bcd_swapped(&digits));
    // TP-PID: plain SMS, TP-DCS: GSM 7-bit default alphabet
    tpdu.push_str("0000");
    tpdu.push_str(&clock::scts_hex(scts));
    // TP-UDL in septets, then TP-UD
    tpdu.push_str(&format!("{:02X}", septets.len()));
    tpdu.push_str(&hex(&pack_7bit(&septets)));

    // Empty SMSC address: use the default service centre
    format!("00{tpdu}")
}

/// One message storage (`"SM"` or `"ME"`), with 1-based indexes.
#[derive(Debug, Clone)]
pub struct SmsStore {
    slots: Vec<Option<Sms>>,
}

impl SmsStore {
    pub fn new(capacity: usize) -> Self {
        Self {
            slots: vec![None; capacity],
        }
    }

    pub fn capacity(&self) -> usize {
        self.slots.len()
    }

    pub fn used(&self) -> usize {
        self.slots.iter().flatten().count()
    }

    pub fn unread(&self) -> usize {
        self.slots
            .iter()
            .flatten()
            .filter(|s| s.status == SmsStatus::RecUnread)
            .count()
    }

    pub fn is_full(&self) -> bool {
        self.used() == self.capacity()
    }

    pub fn used_indexes(&self) -> Vec<usize> {
        self.slots
            .iter()
            .enumerate()
            .filter(|(_, s)| s.is_some())
            .map(|(i, _)| i + 1)
            .collect()
    }

    /// Stores a message in the first free slot and returns its index.
    pub fn insert(&mut self, sms: Sms) -> Option<usize> {
        let i = self.slots.iter().position(Option::is_none)?;
        self.slots[i] = Some(sms);

        Some(i + 1)
    }

    fn slot_mut(&mut self, index: usize) -> Option<&mut Option<Sms>> {
        index.checked_sub(1).and_then(|i| self.slots.get_mut(i))
    }

    /// Marks the message read, and returns it with its status from before.
    pub fn read(&mut self, index: usize) -> Option<(SmsStatus, &Sms)> {
        let sms = self.slot_mut(index)?.as_mut()?;
        let before = sms.status;
        sms.mark_read();

        Some((before, sms))
    }

    /// Messages matching `filter` (a `<stat>`, or 4 for all), with their
    /// index and status from before listing. Listed unread messages become
    /// read.
    pub fn list(&mut self, filter: u8) -> Vec<(usize, SmsStatus, &Sms)> {
        let mut out = Vec::new();
        for (i, slot) in self.slots.iter_mut().enumerate() {
            if let Some(sms) = slot
                && (filter == 4 || sms.status as u8 == filter)
            {
                let before = sms.status;
                sms.mark_read();
                out.push((i + 1, before, &*sms));
            }
        }

        out
    }

    /// Deletes the message at `index`. An empty slot is fine; an index
    /// outside the storage is not.
    pub fn delete(&mut self, index: usize) -> bool {
        match self.slot_mut(index) {
            Some(slot) => {
                *slot = None;
                true
            }
            None => false,
        }
    }

    /// `AT+CMGD` delete flag: 1 read, 2 read + sent, 3 read + sent + unsent,
    /// 4 all.
    pub fn delete_by_flag(&mut self, flag: u8) {
        for slot in &mut self.slots {
            let remove = slot.as_ref().is_some_and(|s| match flag {
                1 => s.status == SmsStatus::RecRead,
                2 => matches!(s.status, SmsStatus::RecRead | SmsStatus::StoSent),
                3 => s.status != SmsStatus::RecUnread,
                _ => true,
            });
            if remove {
                *slot = None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packs_7bit() {
        assert_eq!(
            hex(&pack_7bit(&gsm7_septets("hellohello"))),
            "E8329BFD4697D9EC37"
        );
    }

    #[test]
    fn maps_gsm_alphabet() {
        assert_eq!(gsm7_septets("@$_A{"), vec![0x00, 0x02, 0x11, b'A', b'?']);
        assert_eq!(gsm7_septets(&"x".repeat(200)).len(), 160);
    }

    #[test]
    fn encodes_deliver_pdu() {
        let scts = jiff::civil::date(2024, 2, 29).at(13, 45, 7, 0);
        let pdu = encode_deliver("+15555550123", "hellohello", &scts);

        assert_eq!(
            pdu,
            "00040B915155550521F30000422092315470000AE8329BFD4697D9EC37"
        );
    }

    #[test]
    fn stores_reads_and_deletes() {
        let scts = jiff::civil::date(1970, 1, 1).at(0, 0, 0, 0);
        let mut store = SmsStore::new(2);

        assert_eq!(store.insert(Sms::deliver("+1555", "a", scts)), Some(1));
        assert_eq!(store.insert(Sms::deliver("+1555", "b", scts)), Some(2));
        assert_eq!(store.insert(Sms::deliver("+1555", "c", scts)), None);
        assert!(store.is_full());
        assert_eq!(store.unread(), 2);

        assert_eq!(store.read(1).unwrap().0, SmsStatus::RecUnread);
        assert_eq!(store.read(1).unwrap().0, SmsStatus::RecRead);
        assert_eq!(store.list(0).len(), 1);

        store.delete_by_flag(1);
        assert_eq!(store.used(), 0);
        assert!(store.delete(2));
        assert!(!store.delete(3));
        assert!(store.read(1).is_none());
    }
}
