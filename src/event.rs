//! Simulated network events, typed on the mock's stdin.

use crate::modem::RegStat;

/// Default sender and caller: fictional number from the 555-01xx range.
pub const DEFAULT_PEER: &str = "+15555550123";
pub const DEFAULT_SMS_TEXT: &str = "Hello from Nullwave";

pub const HELP: &str = "sms [from] [text...] | call [number] | hangup | signal <0-5> | \
register | roam | search | deregister | ussd <text> | help";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// Incoming SMS.
    Sms {
        from: String,
        text: String,
    },
    /// Incoming voice call.
    Call {
        number: String,
    },
    /// The remote party ends the call.
    Hangup,
    /// Signal level 0–5.
    Signal(u8),
    /// Network registration change.
    Register(RegStat),
    /// Network-initiated USSD message.
    Ussd(String),
    Help,
}

fn is_number(s: &str) -> bool {
    let digits = s.strip_prefix('+').unwrap_or(s);
    digits.len() >= 3 && digits.chars().all(|c| c.is_ascii_digit())
}

/// Splits off the first word; the rest is trimmed.
fn split_word(s: &str) -> (&str, &str) {
    s.split_once(char::is_whitespace)
        .map(|(word, rest)| (word, rest.trim()))
        .unwrap_or((s, ""))
}

impl Event {
    pub fn parse(line: &str) -> Result<Self, String> {
        let (word, rest) = split_word(line.trim());

        match word.to_ascii_lowercase().as_str() {
            "sms" => {
                let (first, after) = split_word(rest);
                let (from, text) = if is_number(first) {
                    (first, after)
                } else {
                    (DEFAULT_PEER, rest)
                };
                let text = if text.is_empty() {
                    DEFAULT_SMS_TEXT
                } else {
                    text
                };

                Ok(Self::Sms {
                    from: from.to_string(),
                    text: text.to_string(),
                })
            }
            "call" => {
                let number = if rest.is_empty() { DEFAULT_PEER } else { rest };
                if !is_number(number) {
                    return Err(format!("invalid phone number {number:?}"));
                }

                Ok(Self::Call {
                    number: number.to_string(),
                })
            }
            "hangup" => Ok(Self::Hangup),
            "signal" => match rest.parse::<u8>() {
                Ok(level) if level <= 5 => Ok(Self::Signal(level)),
                _ => Err("signal level must be 0-5".to_string()),
            },
            "register" => Ok(Self::Register(RegStat::Home)),
            "roam" => Ok(Self::Register(RegStat::Roaming)),
            "search" => Ok(Self::Register(RegStat::Searching)),
            "deregister" => Ok(Self::Register(RegStat::NotRegistered)),
            "ussd" if !rest.is_empty() => Ok(Self::Ussd(rest.to_string())),
            "ussd" => Err("ussd needs a message text".to_string()),
            "help" => Ok(Self::Help),
            _ => Err(format!("unknown event {word:?}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_events() {
        assert_eq!(
            Event::parse("sms"),
            Ok(Event::Sms {
                from: DEFAULT_PEER.into(),
                text: DEFAULT_SMS_TEXT.into()
            })
        );
        assert_eq!(
            Event::parse("sms +15555550199 see you at 5"),
            Ok(Event::Sms {
                from: "+15555550199".into(),
                text: "see you at 5".into()
            })
        );
        assert_eq!(
            Event::parse("sms see you"),
            Ok(Event::Sms {
                from: DEFAULT_PEER.into(),
                text: "see you".into()
            })
        );
        assert_eq!(
            Event::parse("CALL 5550100"),
            Ok(Event::Call {
                number: "5550100".into()
            })
        );
        assert_eq!(Event::parse("signal 3"), Ok(Event::Signal(3)));
        assert!(Event::parse("signal 9").is_err());
        assert!(Event::parse("call bob").is_err());
        assert!(Event::parse("dance").is_err());
        assert_eq!(Event::parse("roam"), Ok(Event::Register(RegStat::Roaming)));
    }
}
