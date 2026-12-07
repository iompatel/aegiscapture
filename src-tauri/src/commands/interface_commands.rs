use tracing::info;
use crate::models::*;

/// Lists the physical network interfaces available to pcap. No mock/synthetic
/// interfaces are ever injected — the app is production-only.
#[tauri::command]
pub async fn list_interfaces() -> Result<Vec<NetworkInterface>, String> {
    info!("Listing network interfaces");

    let devices = pcap::Device::list().map_err(|e| {
        format!("Failed to list network interfaces: {}. Live capture requires administrator (root) privileges.", e)
    })?;

    let interfaces: Vec<NetworkInterface> = devices
        .into_iter()
        .filter(|d| !d.flags.is_loopback())
        .map(|device| {
            let addresses: Vec<InterfaceAddress> = device.addresses.iter().map(|addr| {
                InterfaceAddress {
                    ip: addr.addr.to_string(),
                    netmask: addr.netmask.map(|n| n.to_string()).unwrap_or_default(),
                    family: if addr.addr.is_ipv4() { "IPv4".into() } else { "IPv6".into() },
                    broadcast: addr.broadcast_addr.map(|b| b.to_string()),
                }
            }).collect();

            NetworkInterface {
                name: device.name.clone(),
                display_name: device.name.clone(),
                description: device.desc.unwrap_or_default(),
                addresses,
                is_up: device.flags.is_up(),
                is_loopback: device.flags.is_loopback(),
                is_running: device.flags.is_running(),
                mac_address: None,
                mtu: 1500,
                speed: 0,
            }
        })
        .collect();

    Ok(interfaces)
}
