use regex::Regex;
use std::sync::OnceLock;

static IP_REGEX: OnceLock<Regex> = OnceLock::new();
static EMAIL_REGEX: OnceLock<Regex> = OnceLock::new();
static CREDIT_CARD_REGEX: OnceLock<Regex> = OnceLock::new();
static SSN_REGEX: OnceLock<Regex> = OnceLock::new();
static PASSWORD_REGEX: OnceLock<Regex> = OnceLock::new();

fn ip_regex() -> &'static Regex {
    IP_REGEX.get_or_init(|| Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").unwrap())
}

fn email_regex() -> &'static Regex {
    EMAIL_REGEX.get_or_init(|| Regex::new(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b").unwrap())
}

fn credit_card_regex() -> &'static Regex {
    CREDIT_CARD_REGEX.get_or_init(|| Regex::new(r"\b\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b").unwrap())
}

fn ssn_regex() -> &'static Regex {
    SSN_REGEX.get_or_init(|| Regex::new(r"\b\d{3}-\d{2}-\d{4}\b").unwrap())
}

fn password_regex() -> &'static Regex {
    PASSWORD_REGEX.get_or_init(|| {
        Regex::new(r"(?i)\b(?:password|passwd|pwd|secret|token|key|auth|authorization|bearer)\s*[=:]\s*\S+").unwrap()
    })
}

pub fn redact_sensitive_data(input: &str) -> String {
    let mut result = input.to_string();
    result = ip_regex().replace_all(&result, "[IP-REDACTED]").to_string();
    result = email_regex().replace_all(&result, "[EMAIL-REDACTED]").to_string();
    result = password_regex().replace_all(&result, "[SECRET-REDACTED]").to_string();
    result = credit_card_regex().replace_all(&result, "[CARD-REDACTED]").to_string();
    result = ssn_regex().replace_all(&result, "[SSN-REDACTED]").to_string();
    result
}

pub fn redact_packet_data(data: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(data);
    redact_sensitive_data(&text).into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_redact_ip() {
        let input = "Connecting to 192.168.1.100 and 10.0.0.1";
        let result = redact_sensitive_data(input);
        assert!(result.contains("[IP-REDACTED]"));
        assert!(!result.contains("192.168.1.100"));
        assert!(!result.contains("10.0.0.1"));
    }

    #[test]
    fn test_redact_email() {
        let input = "Send mail to user@example.com and admin@test.org";
        let result = redact_sensitive_data(input);
        assert!(result.contains("[EMAIL-REDACTED]"));
        assert!(!result.contains("user@example.com"));
    }

    #[test]
    fn test_redact_credit_card() {
        let input = "Card: 4111 1111 1111 1111";
        let result = redact_sensitive_data(input);
        assert!(result.contains("[CARD-REDACTED]"));
    }

    #[test]
    fn test_redact_password() {
        let input = "password=secret123 and token=abc456";
        let result = redact_sensitive_data(input);
        assert!(result.contains("[SECRET-REDACTED]"));
        assert!(!result.contains("secret123"));
    }

    #[test]
    fn test_no_false_positives() {
        let input = "This is a normal text with words like hello world";
        let result = redact_sensitive_data(input);
        assert_eq!(input, result);
    }

    #[test]
    fn test_redact_packet_data_bytes() {
        let data = b"GET / HTTP/1.1 Host: 192.168.1.1";
        let redacted = redact_packet_data(data);
        let result = String::from_utf8_lossy(&redacted);
        assert!(result.contains("[IP-REDACTED]"));
    }
}