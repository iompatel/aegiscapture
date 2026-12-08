use csv::Writer;
use crate::models::*;
use crate::exporters::neutralize_csv_formula;
use tracing::info;

/// Exports alerts as CSV with the same escaping rules as the packet exporter.
pub fn export_alerts_to_csv(alerts: &[Alert]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut buffer = Vec::new();
    {
        let mut wtr = Writer::from_writer(&mut buffer);
        wtr.write_record([
            "timestamp", "severity", "rule", "title", "description",
            "source_ip", "destination_ip", "protocol",
        ])?;

        for alert in alerts {
            wtr.write_record(&[
                alert.timestamp.to_rfc3339(),
                alert.severity.to_string(),
                neutralize_csv_formula(&alert.rule_name),
                neutralize_csv_formula(&alert.title),
                neutralize_csv_formula(&alert.description),
                neutralize_csv_formula(alert.source_ip.as_deref().unwrap_or_default()),
                neutralize_csv_formula(alert.destination_ip.as_deref().unwrap_or_default()),
                neutralize_csv_formula(alert.protocol.as_deref().unwrap_or_default()),
            ])?;
        }
        wtr.flush()?;
    }
    info!("Exported {} alerts to CSV", alerts.len());
    Ok(buffer)
}

pub fn export_alerts_to_json(alerts: &[Alert]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut out = Vec::new();
    serde_json::to_writer_pretty(&mut out, alerts)?;
    info!("Exported {} alerts to JSON", alerts.len());
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_alerts_csv_escapes_commas() {
        let mut alert = Alert::new(
            "session-1".into(),
            "plaintext-protocol".into(),
            "Plaintext Protocol".into(),
            AlertSeverity::Medium,
        );
        alert.title = "Cleartext password, user=admin".into();
        alert.source_ip = Some("10.0.0.1".into());

        let data = export_alerts_to_csv(&[alert]).unwrap();
        let text = String::from_utf8(data).unwrap();
        assert!(text.contains("\"Cleartext password, user=admin\""));
        assert!(text.contains("10.0.0.1"));
        assert!(text.contains(",medium,"));
    }

    #[test]
    fn test_alerts_json_round_trip() {
        let alert = Alert::new(
            "session-1".into(),
            "unusual-port".into(),
            "Unusual Port".into(),
            AlertSeverity::High,
        );
        let data = export_alerts_to_json(&[alert]).unwrap();
        let parsed: Vec<Alert> = serde_json::from_slice(&data).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].rule_id, "unusual-port");
    }
}
