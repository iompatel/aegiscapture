pub mod csv_export;
pub mod redaction;
pub mod json_export;
pub mod pcap_export;
pub mod pcap_import;
pub mod alert_export;

pub use csv_export::*;
pub use redaction::*;
pub use json_export::*;
pub use pcap_export::*;
pub use pcap_import::*;
pub use alert_export::*;

/// Spreadsheet apps evaluate cells that start with these characters as
/// formulas. Exported fields contain attacker-controlled text (DNS names,
/// HTTP hosts, alert titles), so prefix them to keep the file data, not code.
pub fn neutralize_csv_formula(value: &str) -> String {
    if value.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{}", value)
    } else {
        value.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_formulas_are_neutralized() {
        assert_eq!(neutralize_csv_formula("=cmd|' /C calc'!A0"), "'=cmd|' /C calc'!A0");
        assert_eq!(neutralize_csv_formula("+1+1"), "'+1+1");
        assert_eq!(neutralize_csv_formula("example.com"), "example.com");
    }
}
