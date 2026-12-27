//! Modem identity and network data.
//!
//! Every name and identifier is made up. The PLMN is the ITU/3GPP test
//! network 001/01, which no operator owns.

pub const MANUFACTURER: &str = "Nullwave Labs";
pub const MODEL: &str = "NW-2000";
pub const REVISION: &str = concat!("NW2000_FW_", env!("CARGO_PKG_VERSION"));
/// 15 digits: test TAC prefix "00" plus a Luhn check digit.
pub const IMEI: &str = "001234567890128";

/// 19 digits: "89" (telecom) + "001" + issuer/account + Luhn check digit.
pub const ICCID: &str = "8900101000000000001";

/// Long operator name; also stored as the SIM Service Provider Name.
pub const OPERATOR_LONG: &str = "Nullwave Mobile";
pub const OPERATOR_SHORT: &str = "Nullwave";
/// Fictional number from the 555-01xx range.
pub const OWN_NUMBER: &str = "+15555550100";

/// E-UTRAN Tracking Area Code (2 octets).
pub const TAC: &str = "1A2B";
/// 5GS Tracking Area Code (3 octets), same area as [`TAC`].
pub const NR_TAC: &str = "001A2B";
/// E-UTRAN cell ID (28 bits).
pub const EUTRA_CI: &str = "0003C401";
/// NR cell ID (36 bits).
pub const NR_CI: &str = "00003C401";
/// Access technology for +CREG/+CGREG/+CEREG/+COPS: 7 = E-UTRAN.
pub const ACT_EUTRAN: u8 = 7;
/// Access technology for +C5GREG: 11 = NR connected to 5GCN.
pub const ACT_NR_5GCN: u8 = 11;

pub const APN: &str = "internet";
pub const IPV4_ADDR: &str = "10.123.45.67";
/// Local address and subnet mask, in the +CGCONTRDP dotted form.
pub const IPV4_ADDR_MASK: &str = "10.123.45.67.255.255.255.0";
pub const IPV4_GW: &str = "10.123.45.1";
pub const DNS1: &str = "10.123.45.2";
pub const DNS2: &str = "10.123.45.3";

pub const SMS_SM_CAPACITY: usize = 30;
pub const SMS_ME_CAPACITY: usize = 100;

/// EF_SPN size in bytes: 1 display-condition byte + 16 name bytes.
pub const EF_SPN_LEN: usize = 17;
/// EF_ECC as 5 entries of 3 BCD bytes: 112, 911, 999, then 2 empty entries.
pub const EF_ECC: &str = "11F2FF91F1FF99F9FFFFFFFFFFFFFF";

/// Numeric PLMN code: MCC 001 followed by MNC 01.
pub const PLMN: &str = "00101";
/// Number of MNC digits in [`PLMN`].
pub const MNC_LEN: usize = 2;
/// [`PLMN`] followed by the MSIN `0123456789`.
pub const IMSI: &str = "001010123456789";

/// Upper-case hex encoding.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

/// Encodes a digit string as SIM BCD: padded with `F` to whole bytes, with
/// the two nibbles of each byte swapped.
pub fn bcd_swapped(digits: &str) -> String {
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
/// padded with `FF` to [`EF_SPN_LEN`] bytes.
pub fn spn_hex(name: &str) -> String {
    assert!(name.len() < EF_SPN_LEN, "SPN does not fit into EF_SPN");

    format!(
        "00{}{}",
        hex(name.as_bytes()),
        "FF".repeat(EF_SPN_LEN - 1 - name.len())
    )
}

/// EF_AD: normal operation, no extra settings, then the MNC length.
pub fn ef_ad() -> String {
    format!("000000{MNC_LEN:02X}")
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

    #[test]
    fn identifiers_are_valid() {
        assert_eq!(IMEI.len(), 15);
        assert!(luhn_valid(IMEI));
        assert_eq!(ICCID.len(), 19);
        assert!(luhn_valid(ICCID));
        assert_eq!(PLMN.len(), 3 + MNC_LEN);
        assert_eq!(IMSI.len(), 15);
        assert!(IMSI.starts_with(PLMN));
        assert_eq!(NR_CI.len(), 9);
    }

    #[test]
    fn sim_payloads_match_constants() {
        assert_eq!(bcd_swapped(ICCID), "980001010000000000F1");
        assert_eq!(spn_hex(OPERATOR_LONG).len(), EF_SPN_LEN * 2);
        assert_eq!(ef_ad(), "00000002");
        assert_eq!(EF_ECC.len(), 15 * 2);
    }
}
