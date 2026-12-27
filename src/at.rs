//! AT command lines (V.250 §5): splitting, the extended-command parser,
//! response framing in verbose mode, and final result codes.

use std::ops::RangeInclusive;

const OK: &str = "\r\nOK\r\n";

/// The answer of one command: its information lines, then `OK`; or a final
/// result code that ends the command line.
pub type Answer = Result<Vec<String>, AtError>;

/// Success without information lines.
pub fn done() -> Answer {
    Ok(Vec::new())
}

/// Success with one information line.
pub fn line(text: impl Into<String>) -> Answer {
    Ok(vec![text.into()])
}

/// Success with several information lines.
pub fn lines<S: AsRef<str>>(texts: &[S]) -> Answer {
    Ok(texts.iter().map(|s| s.as_ref().to_string()).collect())
}

/// Final result code `OK`.
pub fn ok() -> String {
    OK.to_string()
}

/// An information line, an unsolicited result code, or a final result code
/// other than `OK`, framed as `\r\n<text>\r\n`.
pub fn urc(text: &str) -> String {
    format!("\r\n{text}\r\n")
}

/// Information lines followed by `OK`, as sent for a successful command.
#[cfg(test)]
pub fn info<S: AsRef<str>>(lines: &[S]) -> String {
    let mut out: String = lines.iter().map(|l| urc(l.as_ref())).collect();
    out.push_str(OK);
    out
}

/// One information line followed by `OK`.
#[cfg(test)]
pub fn info_line(line: impl AsRef<str>) -> String {
    info(&[line])
}

/// Result-code mode set with `AT+CMEE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmeeMode {
    /// `+CMEE=0`: plain `ERROR` (the default).
    Off = 0,
    /// `+CMEE=1`: numeric `+CME ERROR: <n>`.
    Numeric = 1,
    /// `+CMEE=2`: verbose `+CME ERROR: <text>`.
    Verbose = 2,
}

impl CmeeMode {
    pub fn from_value(value: u8) -> Self {
        match value {
            1 => Self::Numeric,
            2 => Self::Verbose,
            _ => Self::Off,
        }
    }
}

/// Mobile equipment errors (TS 27.007 §9.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmeError {
    OperationNotAllowed,
    OperationNotSupported,
    NoNetworkService,
    IncorrectParameters,
}

impl CmeError {
    fn code(self) -> u16 {
        match self {
            Self::OperationNotAllowed => 3,
            Self::OperationNotSupported => 4,
            Self::NoNetworkService => 30,
            Self::IncorrectParameters => 50,
        }
    }

    fn text(self) -> &'static str {
        match self {
            Self::OperationNotAllowed => "operation not allowed",
            Self::OperationNotSupported => "operation not supported",
            Self::NoNetworkService => "no network service",
            Self::IncorrectParameters => "incorrect parameters",
        }
    }
}

/// Message service errors (TS 27.005 §3.2.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmsError {
    InvalidMemoryIndex,
}

impl CmsError {
    fn code(self) -> u16 {
        match self {
            Self::InvalidMemoryIndex => 321,
        }
    }

    fn text(self) -> &'static str {
        match self {
            Self::InvalidMemoryIndex => "invalid memory index",
        }
    }
}

/// A final result code other than `OK`. It ends the command line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AtError {
    /// The command, or this form of it, is not recognised: `ERROR`
    /// (V.250 §5.4.2.1).
    Unknown,
    /// Syntax or parameter error of a TS 27.005 command: `ERROR`.
    Error,
    /// `NO CARRIER`.
    NoCarrier,
    Cme(CmeError),
    Cms(CmsError),
}

impl From<CmeError> for AtError {
    fn from(err: CmeError) -> Self {
        Self::Cme(err)
    }
}

impl From<CmsError> for AtError {
    fn from(err: CmsError) -> Self {
        Self::Cms(err)
    }
}

impl AtError {
    /// Renders the final result code. `+CME ERROR` follows the CMEE mode;
    /// `+CMS ERROR` is always reported (TS 27.005), verbosely with CMEE=2.
    pub fn render(self, mode: CmeeMode) -> String {
        let text = match (self, mode) {
            (Self::Unknown | Self::Error, _) | (Self::Cme(_), CmeeMode::Off) => "ERROR".to_string(),
            (Self::NoCarrier, _) => "NO CARRIER".to_string(),
            (Self::Cme(e), CmeeMode::Numeric) => format!("+CME ERROR: {}", e.code()),
            (Self::Cme(e), CmeeMode::Verbose) => format!("+CME ERROR: {}", e.text()),
            (Self::Cms(e), CmeeMode::Verbose) => format!("+CMS ERROR: {}", e.text()),
            (Self::Cms(e), _) => format!("+CMS ERROR: {}", e.code()),
        };

        urc(&text)
    }
}

/// Upper-cases a command line outside double quotes: command names are
/// case-insensitive, string constants keep their case (V.250 §5.1).
pub fn normalize(line: &str) -> String {
    let mut quoted = false;
    line.chars()
        .map(|c| {
            if c == '"' {
                quoted = !quoted;
            }
            if quoted { c } else { c.to_ascii_uppercase() }
        })
        .collect()
}

/// The form of an extended command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind<'a> {
    /// `AT+CMD`
    Exec,
    /// `AT+CMD?`
    Read,
    /// `AT+CMD=?`
    Test,
    /// `AT+CMD=<args>`: empty arguments are `None`, quotes are removed.
    Set(Vec<Option<&'a str>>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command<'a> {
    /// Name with its prefix character, e.g. `+CREG`.
    pub name: &'a str,
    pub kind: Kind<'a>,
}

/// One command of a command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cmd<'a> {
    /// Basic command: a letter, or `&` and a letter, with an optional
    /// number (`E0`, `&C1`, `Z`).
    Basic {
        name: &'a str,
        value: Option<u32>,
    },
    /// `D<dial string>`; a trailing `;` makes it a voice call.
    Dial {
        number: &'a str,
        voice: bool,
    },
    Extended(Command<'a>),
}

/// Byte index of the first `needle` outside double quotes.
fn find_unquoted(s: &str, needle: char) -> Option<usize> {
    let mut quoted = false;
    s.char_indices().find_map(|(i, c)| {
        if c == '"' {
            quoted = !quoted;
        }
        (c == needle && !quoted).then_some(i)
    })
}

/// Splits a normalized command line into its commands (V.250 §5.2.1).
/// Extended commands are separated by `;`. `None` means the line is
/// malformed.
pub fn split_line(line: &str) -> Option<Vec<Cmd<'_>>> {
    let mut rest = line.strip_prefix("AT")?;
    let mut cmds = Vec::new();

    while let Some(c) = rest.chars().next() {
        match c {
            '+' | '*' | '%' | '^' | '$' => {
                let end = find_unquoted(rest, ';').unwrap_or(rest.len());
                cmds.push(Cmd::Extended(parse_extended(&rest[..end])?));
                rest = rest.get(end + 1..).unwrap_or("");
            }
            'D' => {
                let body = &rest[1..];
                match body.find(';') {
                    Some(i) => {
                        cmds.push(Cmd::Dial {
                            number: body[..i].trim(),
                            voice: true,
                        });
                        rest = &body[i + 1..];
                    }
                    None => {
                        cmds.push(Cmd::Dial {
                            number: body.trim(),
                            voice: false,
                        });
                        rest = "";
                    }
                }
            }
            ' ' | ';' => rest = &rest[1..],
            '&' | 'A'..='Z' => {
                let name_len = if c == '&' { 2 } else { 1 };
                if !rest
                    .as_bytes()
                    .get(name_len - 1)
                    .is_some_and(u8::is_ascii_uppercase)
                {
                    return None;
                }
                let (name, after) = rest.split_at(name_len);
                let digits = after.bytes().take_while(u8::is_ascii_digit).count();
                let value = match digits {
                    0 => None,
                    _ => Some(after[..digits].parse().ok()?),
                };
                cmds.push(Cmd::Basic { name, value });
                rest = &after[digits..];
            }
            _ => return None,
        }
    }

    Some(cmds)
}

/// Parses one extended command, e.g. `+CREG=2`, `+CREG?` or `+CREG=?`.
pub fn parse_extended(cmd: &str) -> Option<Command<'_>> {
    let end = cmd.find(['=', '?']).unwrap_or(cmd.len());
    let (name, rest) = cmd.split_at(end);
    let kind = match rest {
        "" => Kind::Exec,
        "?" => Kind::Read,
        "=?" => Kind::Test,
        _ => Kind::Set(split_args(rest.strip_prefix('=')?)),
    };

    Some(Command { name, kind })
}

/// Splits arguments on commas outside quotes.
fn split_args(s: &str) -> Vec<Option<&str>> {
    let mut args = Vec::new();
    let mut rest = s;
    while let Some(i) = find_unquoted(rest, ',') {
        args.push(clean_arg(&rest[..i]));
        rest = &rest[i + 1..];
    }
    args.push(clean_arg(rest));

    args
}

fn clean_arg(arg: &str) -> Option<&str> {
    let arg = arg.trim();
    if arg.is_empty() {
        return None;
    }

    Some(
        arg.strip_prefix('"')
            .and_then(|a| a.strip_suffix('"'))
            .unwrap_or(arg),
    )
}

/// Fails if more than `max` arguments were given.
pub fn max_args(args: &[Option<&str>], max: usize) -> Result<(), CmeError> {
    if args.len() > max {
        Err(CmeError::IncorrectParameters)
    } else {
        Ok(())
    }
}

/// Text argument at `idx`, if present.
pub fn arg_str<'a>(args: &[Option<&'a str>], idx: usize) -> Option<&'a str> {
    args.get(idx).copied().flatten()
}

/// Numeric argument at `idx`, if present.
pub fn arg_num(args: &[Option<&str>], idx: usize) -> Result<Option<u32>, CmeError> {
    arg_str(args, idx)
        .map(|s| s.parse().map_err(|_| CmeError::IncorrectParameters))
        .transpose()
}

/// Numeric argument at `idx`, checked against the ranges listed in the
/// command's `=?` answer. A missing argument takes `default`, or is an error
/// if there is none.
pub fn arg(
    args: &[Option<&str>],
    idx: usize,
    allowed: &[RangeInclusive<u8>],
    default: Option<u8>,
) -> Result<u8, CmeError> {
    let value = match arg_num(args, idx)? {
        Some(v) => u8::try_from(v).map_err(|_| CmeError::IncorrectParameters)?,
        None => default.ok_or(CmeError::IncorrectParameters)?,
    };

    if allowed.iter().any(|r| r.contains(&value)) {
        Ok(value)
    } else {
        Err(CmeError::IncorrectParameters)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ext(cmd: &str) -> Command<'_> {
        parse_extended(cmd).unwrap()
    }

    #[test]
    fn parses_command_forms() {
        assert_eq!(
            ext("+CREG"),
            Command {
                name: "+CREG",
                kind: Kind::Exec
            }
        );
        assert_eq!(ext("+CREG?").kind, Kind::Read);
        assert_eq!(ext("+CREG=?").kind, Kind::Test);
        assert_eq!(ext("+CREG=2").kind, Kind::Set(vec![Some("2")]));
        assert_eq!(ext("%IPSYS?").name, "%IPSYS");
    }

    #[test]
    fn splits_arguments() {
        assert_eq!(ext("+CPOL=,2").kind, Kind::Set(vec![None, Some("2")]));
        assert_eq!(
            ext("+CUSD=1,\"*100,1#\",15").kind,
            Kind::Set(vec![Some("1"), Some("*100,1#"), Some("15")])
        );
        assert_eq!(
            ext("+CPMS=\"SM\", \"ME\"").kind,
            Kind::Set(vec![Some("SM"), Some("ME")])
        );
    }

    #[test]
    fn normalizes_outside_quotes() {
        assert_eq!(normalize("at+cusd=1,\"abc\""), "AT+CUSD=1,\"abc\"");
        assert_eq!(normalize("ate0"), "ATE0");
    }

    #[test]
    fn splits_command_lines() {
        let basic = |name, value| Cmd::Basic { name, value };

        assert_eq!(split_line("AT"), Some(vec![]));
        assert_eq!(
            split_line("ATE0V1"),
            Some(vec![basic("E", Some(0)), basic("V", Some(1))])
        );
        assert_eq!(
            split_line("AT&C1Z"),
            Some(vec![basic("&C", Some(1)), basic("Z", None)])
        );
        assert_eq!(
            split_line("AT+CMEE=1;+CREG=2"),
            Some(vec![
                Cmd::Extended(ext("+CMEE=1")),
                Cmd::Extended(ext("+CREG=2"))
            ])
        );
        assert_eq!(
            split_line("AT+CUSD=1,\"a;b\""),
            Some(vec![Cmd::Extended(ext("+CUSD=1,\"a;b\""))])
        );
        assert_eq!(
            split_line("ATD+1555;H"),
            Some(vec![
                Cmd::Dial {
                    number: "+1555",
                    voice: true
                },
                basic("H", None)
            ])
        );
        assert_eq!(
            split_line("ATD*99#"),
            Some(vec![Cmd::Dial {
                number: "*99#",
                voice: false
            }])
        );
        assert_eq!(split_line("XYZ"), None);
        assert_eq!(split_line("AT&"), None);
        assert_eq!(split_line("AT#"), None);
    }

    #[test]
    fn validates_arguments() {
        let args = [Some("3"), None, Some("x")];
        assert_eq!(arg(&args, 0, &[0..=3], None), Ok(3));
        assert_eq!(
            arg(&args, 0, &[0..=2], None),
            Err(CmeError::IncorrectParameters)
        );
        assert_eq!(arg(&args, 1, &[0..=2], Some(1)), Ok(1));
        assert_eq!(
            arg(&args, 1, &[0..=2], None),
            Err(CmeError::IncorrectParameters)
        );
        assert_eq!(
            arg(&args, 2, &[0..=2], None),
            Err(CmeError::IncorrectParameters)
        );
        assert_eq!(arg(&args, 5, &[0..=2], Some(0)), Ok(0));
        assert!(max_args(&args, 2).is_err());
    }

    #[test]
    fn renders_final_codes() {
        let cme = AtError::Cme(CmeError::IncorrectParameters);
        assert_eq!(cme.render(CmeeMode::Off), "\r\nERROR\r\n");
        assert_eq!(cme.render(CmeeMode::Numeric), "\r\n+CME ERROR: 50\r\n");

        let cms = AtError::Cms(CmsError::InvalidMemoryIndex);
        assert_eq!(cms.render(CmeeMode::Off), "\r\n+CMS ERROR: 321\r\n");
        assert_eq!(
            cms.render(CmeeMode::Verbose),
            "\r\n+CMS ERROR: invalid memory index\r\n"
        );

        assert_eq!(AtError::Unknown.render(CmeeMode::Numeric), "\r\nERROR\r\n");
        assert_eq!(
            AtError::NoCarrier.render(CmeeMode::Off),
            "\r\nNO CARRIER\r\n"
        );
    }
}
