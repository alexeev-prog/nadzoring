//! Native acceleration helpers for Nadzoring.
//!
//! The crate intentionally contains only small, side-effect-free operations.
//! Cryptographic primitives and network DNS remain in their audited C/Python
//! libraries; this module speeds up pure-Python CPU-bound scans, validation,
//! template rendering, record formatting and export sanitisation.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::OnceLock;

use pyo3::prelude::*;
use pyo3::types::{PyAny, PyDict, PyList};
use regex::Regex;

const COMMON_PASSWORDS: &[&str] = &[
    "123456",
    "123456789",
    "111111",
    "password",
    "qwerty",
    "abc123",
    "password1",
    "12345678",
    "admin",
    "letmein",
    "welcome",
    "monkey",
    "dragon",
    "master",
    "iloveyou",
    "sunshine",
    "princess",
    "football",
    "charlie",
    "aa123456",
    "qwerty123",
    "1q2w3e4r",
    "zaq12wsx",
    "passw0rd",
    "p@ssw0rd",
];

const SEQUENCES: &[&str] = &[
    "abcdefghijklmnopqrstuvwxyz",
    "0123456789",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
];

fn template_regex() -> &'static Regex {
    static TEMPLATE_RE: OnceLock<Regex> = OnceLock::new();
    TEMPLATE_RE.get_or_init(|| Regex::new(r"\{\{\s*([^{}]+?)\s*\}\}").expect("valid template regex"))
}

fn ansi_regex() -> &'static Regex {
    static ANSI_RE: OnceLock<Regex> = OnceLock::new();
    ANSI_RE.get_or_init(|| Regex::new(r"\x1b\[[0-?]*[ -/]*[@-~]").expect("valid ANSI regex"))
}

fn is_base64ish(value: &str) -> bool {
    value
        .chars()
        .all(|character| character.is_ascii_alphanumeric() || character == '.' || character == '/')
}

fn strip_final_newline(value: &str) -> &str {
    value.strip_suffix('\n').unwrap_or(value)
}

fn match_crypt(value: &str, id: &str, max_salt: usize, min_hash: usize, exact_hash: Option<usize>) -> bool {
    let prefix = format!("${id}$");
    let Some(rest) = value.strip_prefix(&prefix) else {
        return false;
    };
    let Some((salt, hash)) = rest.split_once('$') else {
        return false;
    };
    if salt.chars().count() > max_salt || !is_base64ish(salt) {
        return false;
    }
    let hash_length = hash.chars().count();
    if exact_hash.is_some_and(|expected| hash_length != expected) {
        return false;
    }
    if hash_length < min_hash || !is_base64ish(hash) {
        return false;
    }
    true
}

#[pyfunction]
fn identify_hash(value: &str) -> Option<&'static str> {
    let candidate = strip_final_newline(value);
    if let Some(rest) = candidate.strip_prefix("$2") {
        let rest = rest
            .strip_prefix(['a', 'b', 'y'])
            .unwrap_or(rest);
        if let Some(rest) = rest.strip_prefix('$') {
            let bytes = rest.as_bytes();
            if bytes.len() == 56
                && bytes[0].is_ascii_digit()
                && bytes[1].is_ascii_digit()
                && bytes[2] == b'$'
                && is_base64ish(&rest[3..])
            {
                return Some("bcrypt");
            }
        }
    }
    if match_crypt(candidate, "6", 16, 86, None) {
        return Some("sha512-crypt");
    }
    if match_crypt(candidate, "5", 16, 43, None) {
        return Some("sha256-crypt");
    }
    if match_crypt(candidate, "1", 8, 22, Some(22)) {
        return Some("md5-crypt");
    }
    if candidate.chars().all(|character| character.is_ascii_hexdigit()) {
        return match candidate.len() {
            32 => Some("md5"),
            40 => Some("sha1"),
            64 => Some("sha256"),
            128 => Some("sha512"),
            _ => None,
        };
    }
    None
}

#[pyfunction]
fn password_metrics(password: &str) -> (usize, usize, bool, bool, bool, usize) {
    let length = password.chars().count();
    let mut has_lower = false;
    let mut has_upper = false;
    let mut has_digit = false;
    let mut has_other = false;
    for character in password.chars() {
        if character.is_ascii_lowercase() {
            has_lower = true;
        } else if character.is_ascii_uppercase() {
            has_upper = true;
        } else if character.is_ascii_digit() {
            has_digit = true;
        } else if !character.is_ascii_alphanumeric() {
            has_other = true;
        }
    }
    let mut charset_size = 0usize;
    if has_lower {
        charset_size += 26;
    }
    if has_upper {
        charset_size += 26;
    }
    if has_digit {
        charset_size += 10;
    }
    if has_other {
        charset_size += 33;
    }
    if charset_size == 0 {
        charset_size = 1;
    }
    let lowered = password.to_lowercase();
    let common = COMMON_PASSWORDS.contains(&lowered.as_str());
    let unique = password.chars().collect::<HashSet<char>>().len();
    let too_few_unique = unique <= std::cmp::max(2, length / 3);

    let mut repeated_run = false;
    let mut previous: Option<char> = None;
    let mut run_length = 0usize;
    for character in password.chars() {
        if previous == Some(character) {
            run_length += 1;
        } else {
            previous = Some(character);
            run_length = 1;
        }
        if run_length >= 3 {
            repeated_run = true;
            break;
        }
    }

    let mut sequence_penalty = 0usize;
    for sequence in SEQUENCES {
        let characters: Vec<char> = sequence.chars().collect();
        for window in [5usize, 4, 3] {
            let found = characters.windows(window).any(|candidate| {
                let text: String = candidate.iter().collect();
                lowered.contains(&text)
            });
            if found {
                sequence_penalty += 10;
                break;
            }
        }
    }

    (length, charset_size, common, too_few_unique, repeated_run, sequence_penalty)
}

fn lookup_path<'py>(
    context: &Bound<'py, PyAny>,
    raw_path: &str,
) -> PyResult<Option<Bound<'py, PyAny>>> {
    let normalized = raw_path.replace('[', ".").replace(']', "");
    let mut current = context.clone();
    for part in normalized.split('.') {
        if part.is_empty() {
            continue;
        }
        if let Ok(dict) = current.cast::<PyDict>() {
            if let Some(value) = dict.get_item(part)? {
                current = value;
                continue;
            }
            return Ok(None);
        }
        if let Ok(list) = current.cast::<PyList>() {
            if part.chars().all(|character| character.is_ascii_digit()) {
                if let Ok(index) = part.parse::<usize>() {
                    if index < list.len() {
                        current = list.get_item(index)?;
                        continue;
                    }
                }
            }
            return Ok(None);
        }
        return Ok(None);
    }
    Ok(Some(current))
}

#[pyfunction]
fn lookup_template<'py>(
    py: Python<'py>,
    context: &Bound<'py, PyAny>,
    raw_path: &str,
) -> PyResult<Py<PyAny>> {
    match lookup_path(context, raw_path)? {
        Some(value) => Ok(value.unbind()),
        None => Ok(py.None()),
    }
}

#[pyfunction]
fn render_template_string(text: &str, context: &Bound<'_, PyAny>) -> PyResult<String> {
    if !text.contains("{{") {
        return Ok(text.to_owned());
    }
    let regex = template_regex();
    let mut result = String::with_capacity(text.len());
    let mut position = 0usize;
    for captures in regex.captures_iter(text) {
        let Some(full) = captures.get(0) else {
            continue;
        };
        let Some(raw_path) = captures.get(1) else {
            continue;
        };
        result.push_str(&text[position..full.start()]);
        if let Some(value) = lookup_path(context, raw_path.as_str())? {
            if !value.is_none() {
                result.push_str(value.str()?.to_str()?);
            }
        }
        position = full.end();
    }
    result.push_str(&text[position..]);
    Ok(result)
}

#[pyfunction]
fn validate_domain(domain: &str) -> bool {
    if domain.chars().count() > 255 {
        return false;
    }
    let trimmed = domain.strip_suffix('.').unwrap_or(domain);
    if trimmed.is_empty() {
        return false;
    }
    for label in trimmed.split('.') {
        let character_count = label.chars().count();
        if character_count == 0 || character_count > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '-')
        {
            return false;
        }
    }
    true
}

#[pyfunction]
fn validate_ipv4(value: &str) -> bool {
    value.parse::<Ipv4Addr>().is_ok()
}

#[pyfunction]
fn validate_ipv6(value: &str) -> bool {
    value.parse::<Ipv6Addr>().is_ok()
}

#[pyfunction]
fn validate_ip(value: &str) -> bool {
    value.parse::<IpAddr>().is_ok()
}

#[pyfunction]
fn validate_domains(values: Vec<String>) -> Vec<bool> {
    values.iter().map(|value| validate_domain(value)).collect()
}

#[pyfunction]
fn validate_ips(values: Vec<String>) -> Vec<bool> {
    values.iter().map(|value| validate_ip(value)).collect()
}

#[pyfunction]
fn extract_dns_records(answers: &Bound<'_, PyAny>, record_type: &str) -> PyResult<Vec<String>> {
    let mut records: Vec<String> = Vec::new();
    let iterator = answers.try_iter()?;
    match record_type {
        "MX" => {
            for item in iterator {
                let item = item?;
                let preference = item.getattr("preference")?.str()?.to_string();
                let exchange = item.getattr("exchange")?.str()?.to_string();
                records.push(format!("{} {}", preference, exchange.trim_end_matches('.')));
            }
        }
        "TXT" => {
            for item in iterator {
                let item = item?;
                let strings = item.getattr("strings")?;
                let mut joined = String::new();
                for part in strings.try_iter()? {
                    let part = part?;
                    if part.is_instance_of::<pyo3::types::PyBytes>() {
                        let decoded = part.call_method1("decode", ("utf-8",))?;
                        joined.push_str(decoded.str()?.to_str()?);
                    } else {
                        joined.push_str(part.str()?.to_str()?);
                    }
                }
                records.push(joined);
            }
        }
        "SOA" => {
            for item in iterator {
                let soa = item?;
                let fields = ["mname", "rname", "serial", "refresh", "retry", "expire", "minimum"];
                let mut rendered: Vec<String> = Vec::with_capacity(fields.len());
                for field in fields {
                    rendered.push(soa.getattr(field)?.str()?.to_string());
                }
                records.push(rendered.join(" "));
            }
        }
        _ => {
            for item in iterator {
                let item = item?;
                let text = item.str()?.to_string();
                records.push(text.trim_end_matches('.').to_string());
            }
        }
    }
    Ok(records)
}

#[pyfunction]
fn sanitize_name(value: &str, default: &str) -> String {
    let lowered = value.trim().to_lowercase();
    let mut normalized = String::with_capacity(lowered.len());
    let mut in_separator = false;
    for character in lowered.chars() {
        if character.is_ascii_alphanumeric() || character == '_' {
            normalized.push(character);
            in_separator = false;
        } else if !in_separator {
            normalized.push('_');
            in_separator = true;
        }
    }
    let mut cleaned = normalized
        .trim_matches('_')
        .to_string();
    if cleaned.is_empty() {
        cleaned = default.to_string();
    }
    if cleaned.as_bytes().first().is_some_and(u8::is_ascii_digit) {
        cleaned.insert(0, '_');
    }
    cleaned.truncate(80);
    cleaned
}

#[pyfunction]
fn escape_label(value: &str) -> String {
    let limited: String = value.chars().take(200).collect();
    limited
        .replace('\r', "")
        .replace('\\', "\\\\")
        .replace('\n', "\\n")
        .replace('"', "\\\"")
}

#[pyfunction]
fn slugify(value: &str, fallback: &str) -> String {
    let lowered = value.trim().to_lowercase();
    let mut collapsed = String::with_capacity(lowered.len());
    let mut in_separator = false;
    for character in lowered.chars() {
        if character.is_ascii_alphanumeric() || character == '_' || character == '-' {
            collapsed.push(character);
            in_separator = false;
        } else if !in_separator {
            collapsed.push('-');
            in_separator = true;
        }
    }
    let trimmed = collapsed.trim_matches(|character| character == '-' || character == '_');
    if trimmed.is_empty() {
        return fallback.to_string();
    }
    let mut result = trimmed.to_string();
    if result.as_bytes().first().is_some_and(u8::is_ascii_digit) {
        result.insert_str(0, "stage-");
    }
    result.chars().take(48).collect()
}

#[pyfunction]
fn env_key(prefix: &str, key: &str) -> String {
    let mut cleaned = String::with_capacity(key.len());
    let mut in_separator = false;
    for character in key.trim().chars() {
        if character.is_ascii_alphanumeric() || character == '_' {
            cleaned.push(character);
            in_separator = false;
        } else if !in_separator {
            cleaned.push('_');
            in_separator = true;
        }
    }
    let trimmed = cleaned.trim_matches('_').to_uppercase();
    if trimmed.is_empty() {
        format!("{prefix}_VALUE")
    } else {
        format!("{prefix}_{trimmed}")
    }
}

#[pyfunction]
fn shlex_quote(value: &str) -> String {
    if value.is_empty() {
        return "''".to_string();
    }
    let safe = value.chars().all(|character| {
        character.is_ascii_alphanumeric()
            || matches!(character, '_' | '@' | '%' | '+' | '=' | ':' | ',' | '.' | '/' | '-')
    });
    if safe {
        return value.to_string();
    }
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('\'');
    for character in value.chars() {
        if character == '\'' {
            quoted.push_str("'\"'\"'");
        } else {
            quoted.push(character);
        }
    }
    quoted.push('\'');
    quoted
}

#[pyfunction]
fn strip_ansi(value: &str) -> String {
    ansi_regex().replace_all(value, "").into_owned()
}

#[pyfunction]
fn parse_mac(value: &str) -> Option<(String, String, bool, bool)> {
    let raw = value.trim();
    if raw.is_empty() {
        return None;
    }
    let compact = if raw.contains(':') || raw.contains('-') {
        raw.replace('-', ":").replace('.', "")
    } else {
        raw.replace('.', "")
    };
    let hex_digits = compact.replace(':', "");
    if hex_digits.len() != 12 || !hex_digits.chars().all(|character| character.is_ascii_hexdigit()) {
        return None;
    }
    let octets: Vec<String> = (0..12)
        .step_by(2)
        .map(|index| hex_digits[index..index + 2].to_lowercase())
        .collect();
    let first = u8::from_str_radix(&octets[0], 16).ok()?;
    let multicast = (first & 0x01) != 0;
    let locally_administered = (first & 0x02) != 0;
    Some((
        octets.join(":"),
        octets[..3].join(":").to_uppercase(),
        multicast,
        locally_administered,
    ))
}

#[pymodule]
fn _nadzoring_native(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_function(wrap_pyfunction!(identify_hash, module)?)?;
    module.add_function(wrap_pyfunction!(password_metrics, module)?)?;
    module.add_function(wrap_pyfunction!(lookup_template, module)?)?;
    module.add_function(wrap_pyfunction!(render_template_string, module)?)?;
    module.add_function(wrap_pyfunction!(validate_domain, module)?)?;
    module.add_function(wrap_pyfunction!(validate_ipv4, module)?)?;
    module.add_function(wrap_pyfunction!(validate_ipv6, module)?)?;
    module.add_function(wrap_pyfunction!(validate_ip, module)?)?;
    module.add_function(wrap_pyfunction!(validate_domains, module)?)?;
    module.add_function(wrap_pyfunction!(validate_ips, module)?)?;
    module.add_function(wrap_pyfunction!(extract_dns_records, module)?)?;
    module.add_function(wrap_pyfunction!(sanitize_name, module)?)?;
    module.add_function(wrap_pyfunction!(escape_label, module)?)?;
    module.add_function(wrap_pyfunction!(slugify, module)?)?;
    module.add_function(wrap_pyfunction!(env_key, module)?)?;
    module.add_function(wrap_pyfunction!(shlex_quote, module)?)?;
    module.add_function(wrap_pyfunction!(strip_ansi, module)?)?;
    module.add_function(wrap_pyfunction!(parse_mac, module)?)?;
    Ok(())
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifies_supported_hash_formats() {
        assert_eq!(identify_hash(&format!("$2b$12${}", "a".repeat(53))), Some("bcrypt"));
        assert_eq!(identify_hash(&format!("$6$salt${}", "a".repeat(86))), Some("sha512-crypt"));
        assert_eq!(identify_hash(&format!("$5$salt${}", "a".repeat(43))), Some("sha256-crypt"));
        assert_eq!(identify_hash(&format!("$1$salt${}", "a".repeat(22))), Some("md5-crypt"));
        assert_eq!(identify_hash(&"a".repeat(32)), Some("md5"));
        assert_eq!(identify_hash(&"a".repeat(40)), Some("sha1"));
        assert_eq!(identify_hash(&"a".repeat(64)), Some("sha256"));
        assert_eq!(identify_hash(&"a".repeat(128)), Some("sha512"));
        assert_eq!(identify_hash("not-a-hash"), None);
        assert_eq!(identify_hash(&("a".repeat(64) + "\n")), Some("sha256"));
        assert_eq!(identify_hash("$2b$12$short"), None);
        assert_eq!(identify_hash("$6$salt$bad!"), None);
    }

    #[test]
    fn computes_password_metrics() {
        let (length, pool, common, unique, repeated, sequence) = password_metrics("password");
        assert_eq!((length, pool, common, unique, repeated), (8, 26, true, false, false));
        assert_eq!(sequence, 0);
        let (length, pool, common, unique, repeated, sequence) = password_metrics("Ab1!aaaaaaaaa");
        assert_eq!((length, pool, common, unique), (13, 95, false, false));
        assert!(repeated);
        assert_eq!(sequence, 0);
        let (_, _, _, unique, _, sequence) = password_metrics("qwerty12345");
        assert!(sequence > 0);
        assert!(!unique);
        let (length, pool, _, _, _, _) = password_metrics("");
        assert_eq!((length, pool), (0, 1));
    }

    #[test]
    fn validates_domains_and_addresses() {
        assert!(validate_domain("example.com"));
        assert!(validate_domain("example.com."));
        assert!(validate_domain("sub-domain.example.com"));
        assert!(!validate_domain(""));
        assert!(!validate_domain("-bad.com"));
        assert!(!validate_domain("bad-.com"));
        assert!(!validate_domain("a..b"));
        assert!(!validate_domain(&"a".repeat(256)));
        assert!(!validate_domain(&format!("{}.com", "a".repeat(64))));
        assert!(validate_domain(&"a".repeat(63)));
        assert!(validate_ipv4("192.168.1.1"));
        assert!(!validate_ipv4("::1"));
        assert!(!validate_ipv4("256.1.1.1"));
        assert!(validate_ipv6("::1"));
        assert!(!validate_ipv6("192.168.1.1"));
        assert!(validate_ip("8.8.8.8"));
        assert!(validate_ip("2001:db8::1"));
        assert!(!validate_ip("not-an-ip"));
        assert_eq!(validate_domains(vec!["example.com".into(), "-bad".into()]), vec![true, false]);
        assert_eq!(validate_ips(vec!["127.0.0.1".into(), "nope".into()]), vec![true, false]);
    }

    #[test]
    fn sanitizes_and_escapes_export_text() {
        assert_eq!(sanitize_name("DNS IDN! 123", "value"), "dns_idn_123");
        assert_eq!(sanitize_name("!!!", "value"), "value");
        assert_eq!(sanitize_name("123 command", "value"), "_123_command");
        assert_eq!(sanitize_name(&"a".repeat(100), "value").len(), 80);
        assert_eq!(sanitize_name(&"a".repeat(80), "value").len(), 80);
        assert_eq!(escape_label("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
        assert_eq!(escape_label("a\rb"), "ab");
        assert_eq!(escape_label(&"x".repeat(201)).len(), 200);
    }

    #[test]
    fn rejects_invalid_hash_characters_and_lengths() {
        assert_eq!(identify_hash(&format!("$6$salt${}!{}", "!", "a".repeat(85))), None);
        assert_eq!(identify_hash(&format!("$6${}${}", "a".repeat(17), "a".repeat(86))), None);
        assert_eq!(identify_hash(&format!("$6${}${}", "a".repeat(16), "a".repeat(86))), Some("sha512-crypt"));
        assert_eq!(identify_hash(&format!("$5${}${}", "a".repeat(10), "a".repeat(43))), Some("sha256-crypt"));
        assert_eq!(identify_hash(&format!("$5$s${}", "a".repeat(42))), None);
        assert_eq!(identify_hash(&format!("$1$s${}", "a".repeat(23))), None);
        assert_eq!(identify_hash(&format!("$1$s${}", "a".repeat(22))), Some("md5-crypt"));
        assert_eq!(identify_hash(&format!("$6$s!${}", "a".repeat(86))), None);
        assert_eq!(identify_hash(&format!("$6$sa.lt/${}", "a".repeat(86))), Some("sha512-crypt"));
    }

    #[test]
    fn password_metrics_edge_cases() {
        let (_, _, _, too_few, _, _) = password_metrics("abcdabcdabcd");
        assert!(too_few);
        let (length, _, _, _, repeated, _) = password_metrics("aaa");
        assert_eq!(length, 3);
        assert!(repeated);
        let (_, _, _, _, repeated, _) = password_metrics("aab");
        assert!(!repeated);
        let (_, _, _, _, _, penalty) = password_metrics("qwerty");
        assert_eq!(penalty, 10);
        let (_, _, _, _, _, penalty) = password_metrics("1234");
        assert_eq!(penalty, 10);
        let (_, _, _, _, _, penalty) = password_metrics("abc");
        assert_eq!(penalty, 10);
        let (_, _, _, _, _, penalty) = password_metrics("zzz");
        assert_eq!(penalty, 0);
    }

    #[test]
    fn domain_length_boundaries() {
        let exact = "a.".repeat(127) + "aa";
        assert_eq!(exact.len(), 256);
        assert!(!validate_domain(&exact));
        let max_valid = "a.".repeat(127) + "a";
        assert_eq!(max_valid.len(), 255);
        assert!(validate_domain(&max_valid));
        assert!(validate_domain(&"a".repeat(63)));
        assert!(!validate_domain(&"a".repeat(64)));
    }

    #[test]
    fn slugifies_and_builds_env_keys() {
        assert_eq!(slugify("  Stage One  ", "stage"), "stage-one");
        assert_eq!(slugify("!!!", "fallback"), "fallback");
        assert_eq!(slugify("123 go", "stage"), "stage-123-go");
        assert_eq!(slugify(&"a".repeat(80), "stage").chars().count(), 48);
        assert_eq!(slugify("__keep_--me__", "stage"), "keep_--me");
        assert_eq!(env_key("NADZORING_INPUT", " my key! "), "NADZORING_INPUT_MY_KEY");
        assert_eq!(env_key("NADZORING_VAR", "!!!"), "NADZORING_VAR_VALUE");
        assert_eq!(env_key("PREFIX", "a.b-c"), "PREFIX_A_B_C");
    }

    #[test]
    fn quotes_shell_tokens_and_strips_ansi() {
        assert_eq!(shlex_quote(""), "''");
        assert_eq!(shlex_quote("plain-text_1.2/3"), "plain-text_1.2/3");
        assert_eq!(shlex_quote("a b"), "'a b'");
        assert_eq!(shlex_quote("it's"), "'it'\"'\"'s'");
        assert_eq!(strip_ansi("\x1b[31mred\x1b[0m"), "red");
        assert_eq!(strip_ansi("\x1b[1;32mok\x1b[0m plain"), "ok plain");
        assert_eq!(strip_ansi("no codes"), "no codes");
        assert_eq!(strip_ansi("\x1b[31"), "\x1b[31");
        assert_eq!(strip_ansi("\x1b"), "\x1b");
        assert_eq!(strip_ansi("\x1b[?25h"), "");
        assert_eq!(strip_ansi("\x1b[1 q"), "");
        assert_eq!(strip_ansi("\x1b[31\x1b[0mok"), "\x1b[31ok");
        assert_eq!(strip_ansi("\x1b[\x1b[32mok"), "\x1b[ok");
        assert_eq!(strip_ansi("x\x1b[0m\x1b"), "x\x1b");
        assert_eq!(strip_ansi("x[0m plain"), "x[0m plain");
        assert_eq!(strip_ansi("привет \x1b[1mмир"), "привет мир");
    }

    #[test]
    fn parses_and_classifies_mac_addresses() {
        let (normalized, oui, multicast, local) = parse_mac("A4-BB-CC-DD-EE-FF").expect("valid mac");
        assert_eq!(normalized, "a4:bb:cc:dd:ee:ff");
        assert_eq!(oui, "A4:BB:CC");
        assert!(!multicast);
        assert!(!local);
        let (_, _, multicast, local) = parse_mac("01:00:5e:00:00:01").expect("valid multicast mac");
        assert!(multicast);
        assert!(!local);
        let (_, _, multicast, local) = parse_mac("02:00:00:00:00:01").expect("valid local mac");
        assert!(!multicast);
        assert!(local);
        assert_eq!(parse_mac("a4bb.ccdd.eeff").expect("dot format").0, "a4:bb:cc:dd:ee:ff");
        assert_eq!(parse_mac("   "), None);
        assert_eq!(parse_mac("not-a-mac"), None);
        assert_eq!(parse_mac("aa:bb:cc:dd:ee"), None);
    }

}
