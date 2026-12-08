use tauri::State;
use tracing::info;
use crate::services::CaptureService;
use crate::models::*;
use crate::exporters::{
    export_alerts_to_csv, export_alerts_to_json, export_to_csv, export_to_json, export_to_pcap,
};
use std::collections::{HashMap, HashSet};

use std::fs;
use std::path::Path;

/// Exports can contain credentials and payloads. Create them owner-only
/// instead of inheriting the default (often world-readable) umask.
fn write_private_file(path: &Path, data: &[u8]) -> Result<(), String> {
    fs::write(path, data).map_err(|e| format!("Failed to write file: {}", e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

#[tauri::command]
pub async fn get_packets(
    state: State<'_, CaptureService>,
    session_id: String,
    offset: usize,
    limit: usize,
) -> Result<Vec<Packet>, String> {
    Ok(state.get_packets(&session_id, offset, limit.min(1_000_000)))
}

#[tauri::command]
pub async fn get_packet(
    state: State<'_, CaptureService>,
    packet_id: String,
) -> Result<Packet, String> {
    state.get_packet(&packet_id)
}

#[tauri::command]
pub async fn get_alerts(
    state: State<'_, CaptureService>,
    session_id: String,
) -> Result<Vec<Alert>, String> {
    Ok(state.get_alerts(&session_id))
}

#[tauri::command]
pub async fn dismiss_alert(
    state: State<'_, CaptureService>,
    alert_id: String,
) -> Result<(), String> {
    state.dismiss_alert(&alert_id)
}

#[tauri::command]
pub async fn mark_alert_read(
    state: State<'_, CaptureService>,
    alert_id: String,
) -> Result<(), String> {
    state.mark_alert_read(&alert_id)
}

#[tauri::command]
pub async fn get_alert_rules(
    state: State<'_, CaptureService>,
) -> Result<Vec<AlertRuleView>, String> {
    Ok(state.get_alert_rules())
}

#[tauri::command]
pub async fn update_alert_rule(
    state: State<'_, CaptureService>,
    rule_id: String,
    enabled: Option<bool>,
    threshold: Option<u32>,
) -> Result<Vec<AlertRuleView>, String> {
    state.update_alert_rule(&rule_id, enabled, threshold)
}

#[tauri::command]
pub async fn add_bookmark(
    state: State<'_, CaptureService>,
    session_id: String,
    packet_id: String,
    title: String,
    description: String,
) -> Result<Bookmark, String> {
    state.add_bookmark(session_id, packet_id, title, description)
}

#[tauri::command]
pub async fn remove_bookmark(
    state: State<'_, CaptureService>,
    bookmark_id: String,
) -> Result<(), String> {
    state.remove_bookmark(&bookmark_id)
}

#[tauri::command]
pub async fn get_bookmarks(
    state: State<'_, CaptureService>,
    session_id: String,
) -> Result<Vec<Bookmark>, String> {
    Ok(state.get_bookmarks(&session_id))
}

#[tauri::command]
pub async fn add_note(
    state: State<'_, CaptureService>,
    session_id: String,
    packet_id: Option<String>,
    content: String,
    tags: Vec<String>,
) -> Result<AnalystNote, String> {
    state.add_note(session_id, packet_id, content, tags)
}

#[tauri::command]
pub async fn update_note(
    state: State<'_, CaptureService>,
    note_id: String,
    content: String,
    tags: Vec<String>,
) -> Result<(), String> {
    state.update_note(&note_id, &content, &tags)
}

#[tauri::command]
pub async fn remove_note(
    state: State<'_, CaptureService>,
    note_id: String,
) -> Result<(), String> {
    state.remove_note(&note_id)
}

#[tauri::command]
pub async fn get_notes(
    state: State<'_, CaptureService>,
    session_id: String,
) -> Result<Vec<AnalystNote>, String> {
    Ok(state.get_notes(&session_id))
}

#[tauri::command]
pub async fn export_data(
    state: State<'_, CaptureService>,
    session_id: String,
    format: String,
    include_raw_data: bool,
    redact_sensitive: bool,
    output_path: String,
    packet_ids: Option<Vec<String>>,
) -> Result<String, String> {
    let format = format.to_lowercase();
    if format != "csv" && format != "json" && format != "pcap" {
        return Err(format!("Unsupported export format: {}", format));
    }

    // Validate the output path before writing to it.
    let path = Path::new(&output_path);
    let expected_ext = format.to_string();
    let has_valid_ext = path
        .extension()
        .map(|e| e.eq_ignore_ascii_case(expected_ext.as_str()))
        .unwrap_or(false);
    if !has_valid_ext {
        return Err(format!(
            "Export path must end with .{} (got '{}')",
            format, output_path
        ));
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            return Err(format!("Export directory does not exist: {}", parent.display()));
        }
    }

    let mut packets = state.get_packets(&session_id, 0, usize::MAX);
    if let Some(ids) = packet_ids {
        let selected: HashSet<&str> = ids.iter().map(|s| s.as_str()).collect();
        packets.retain(|p| selected.contains(p.id.as_str()));
        if packets.is_empty() {
            return Err("No packets matched the export selection".into());
        }
    }
    let data = match format.as_str() {
        "csv" => export_to_csv(&packets, redact_sensitive).map_err(|e| e.to_string())?,
        "json" => export_to_json(&packets, redact_sensitive, include_raw_data).map_err(|e| e.to_string())?,
        "pcap" => export_to_pcap(&packets).map_err(|e| e.to_string())?,
        _ => unreachable!(),
    };

    write_private_file(path, &data)?;
    info!("Exported {} packets as {} to {}", packets.len(), format, output_path);
    Ok(output_path)
}

#[tauri::command]
pub async fn export_alerts(
    state: State<'_, CaptureService>,
    session_id: String,
    format: String,
    output_path: String,
) -> Result<String, String> {
    let format = format.to_lowercase();
    if format != "csv" && format != "json" {
        return Err(format!("Unsupported export format: {}", format));
    }
    let path = Path::new(&output_path);
    let has_valid_ext = path
        .extension()
        .map(|e| e.eq_ignore_ascii_case(&format))
        .unwrap_or(false);
    if !has_valid_ext {
        return Err(format!(
            "Export path must end with .{} (got '{}')",
            format, output_path
        ));
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            return Err(format!("Export directory does not exist: {}", parent.display()));
        }
    }

    // Make an unknown/expired session an error instead of an empty file.
    state.get_session(&session_id)?;
    let alerts = state.get_alerts(&session_id);
    let data = match format.as_str() {
        "csv" => export_alerts_to_csv(&alerts).map_err(|e| e.to_string())?,
        "json" => export_alerts_to_json(&alerts).map_err(|e| e.to_string())?,
        _ => unreachable!(),
    };
    write_private_file(path, &data)?;
    info!("Exported {} alerts as {} to {}", alerts.len(), format, output_path);
    Ok(output_path)
}

#[tauri::command]
pub async fn import_pcap(
    state: State<'_, CaptureService>,
    file_path: String,
) -> Result<CaptureSession, String> {
    state.import_pcap(&file_path)
}

#[tauri::command]
pub async fn generate_report(
    state: State<'_, CaptureService>,
    session_id: String,
) -> Result<String, String> {
    let packets = state.get_packets(&session_id, 0, usize::MAX);
    let alerts = state.get_alerts(&session_id);
    let session = state.get_session(&session_id).ok();

    // Reports describe the requested session, not whatever capture happens to
    // be running now, so all totals are derived from its packets.
    let total_bytes: u64 = packets.iter().map(|p| p.length as u64).sum();
    let duration = session
        .as_ref()
        .map(|s| s.duration)
        .unwrap_or_else(|| match (packets.first(), packets.last()) {
            (Some(first), Some(last)) if last.timestamp > first.timestamp => {
                (last.timestamp - first.timestamp) / 1000
            }
            _ => 0,
        });
    let packets_per_second = if duration > 0 {
        packets.len() as f64 / duration as f64
    } else {
        0.0
    };
    let dns_queries = packets.iter().filter(|p| p.dns.is_some()).count();
    let active_connections = {
        let mut connections = HashSet::new();
        for packet in &packets {
            let Some(ipv4) = packet.ipv4.as_ref() else { continue };
            let ports = match (packet.tcp.as_ref(), packet.udp.as_ref()) {
                (Some(tcp), _) => (tcp.source_port, tcp.destination_port),
                (_, Some(udp)) => (udp.source_port, udp.destination_port),
                _ => continue,
            };
            let a = (ipv4.source_ip.clone(), ports.0);
            let b = (ipv4.destination_ip.clone(), ports.1);
            connections.insert(if a <= b { (a, b) } else { (b, a) });
        }
        connections.len()
    };

    let mut protocol_counts: HashMap<String, usize> = HashMap::new();
    for packet in &packets {
        *protocol_counts.entry(packet.get_protocol()).or_default() += 1;
    }
    let mut protocol_counts: Vec<(String, usize)> = protocol_counts.into_iter().collect();
    protocol_counts.sort_by_key(|b| std::cmp::Reverse(b.1));
    let total_for_percent = packets.len().max(1);
    let protocol_summary: Vec<String> = protocol_counts
        .iter()
        .take(8)
        .map(|(protocol, count)| {
            format!(
                "  - {}: {} packets ({:.1}%)",
                protocol,
                count,
                *count as f64 / total_for_percent as f64 * 100.0
            )
        })
        .collect();

    let report = format!(
        "AegisCapture Incident Report\n\
        ============================\n\
        Generated: {}\n\
        Capture Duration: {}s\n\
        Total Packets: {}\n\
        Total Bytes: {}\n\
        Packets/Second: {:.1}\n\
        Active Connections: {}\n\
        DNS Queries: {}\n\
        Dropped Packets: {}\n\
        \n\
        Alerts: {} total ({} critical, {} high, {} medium)\n\
        \n\
        Protocol Distribution:\n{}\
        \n\
        This report was generated locally by AegisCapture.\n\
        All data was collected and stored on this device.",
        chrono::Utc::now().to_rfc3339(),
        duration,
        packets.len(),
        total_bytes,
        packets_per_second,
        active_connections,
        dns_queries,
        0,
        alerts.len(),
        alerts.iter().filter(|a| a.severity == AlertSeverity::Critical).count(),
        alerts.iter().filter(|a| a.severity == AlertSeverity::High).count(),
        alerts.iter().filter(|a| a.severity == AlertSeverity::Medium).count(),
        if protocol_summary.is_empty() { "  (none captured)\n".to_string() } else { protocol_summary.join("\n") },
    );
    Ok(report)
}

#[tauri::command]
pub async fn get_settings(state: State<'_, CaptureService>) -> Result<AppSettings, String> {
    Ok(state.get_settings())
}

#[tauri::command]
pub async fn update_settings(state: State<'_, CaptureService>, settings: AppSettings) -> Result<(), String> {
    let settings = settings.sanitized();
    let retention_changed = state.get_settings().data_retention_days != settings.data_retention_days;
    state.update_settings(&settings)?;
    // Apply a new retention window immediately, without re-scanning on every
    // unrelated settings write.
    if retention_changed {
        state.enforce_retention();
    }
    Ok(())
}

#[tauri::command]
pub async fn get_session(state: State<'_, CaptureService>, session_id: String) -> Result<CaptureSession, String> {
    state.get_session(&session_id)
}

#[tauri::command]
pub async fn get_sessions(state: State<'_, CaptureService>) -> Result<Vec<CaptureSession>, String> {
    Ok(state.get_sessions())
}

#[tauri::command]
pub async fn delete_session(state: State<'_, CaptureService>, session_id: String) -> Result<(), String> {
    state.delete_session(&session_id)
}

#[tauri::command]
pub async fn clear_session_data(state: State<'_, CaptureService>, session_id: String) -> Result<(), String> {
    state.clear_session_data(&session_id)
}

#[tauri::command]
pub async fn apply_filter(_state: State<'_, CaptureService>, filter: String) -> Result<(), String> {
    if filter.trim().is_empty() {
        return Ok(());
    }
    // Real BPF validation using libpcap's compiler on a dead (offline)
    // capture — validates the filter syntax without needing capture privileges.
    let mut cap = pcap::Capture::dead(pcap::Linktype::ETHERNET)
        .map_err(|e| format!("Failed to initialize BPF compiler: {}", e))?;
    cap.filter(&filter, true)
        .map_err(|e| format!("Invalid BPF filter '{}': {}", filter, e))?;
    info!("Filter validated: {}", filter);
    Ok(())
}

#[tauri::command]
pub async fn get_system_stats(state: State<'_, CaptureService>) -> Result<Statistics, String> {
    Ok(state.get_statistics())
}
