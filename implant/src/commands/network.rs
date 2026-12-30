//! Network enumeration — connections and domain info.
//!
//! For network connections: we use GetExtendedTcpTable / GetExtendedUdpTable
//! from iphlpapi.dll. These are the same APIs `netstat` uses internally, but
//! calling them directly avoids spawning netstat.exe.
//!
//! For domain info: environment variables + registry reads. No net.exe, no
//! nltest.exe, no dsquery.exe.

use windows_sys::Win32::NetworkManagement::IpHelper::*;
use windows_sys::Win32::Networking::WinSock::*;

/// List TCP connections (like netstat -an but via API).
pub fn connections() -> (bool, String) {
    let mut output = String::new();
    output.push_str(&format!(
        "{:<6} {:<25} {:<25} {:<15} {}\n",
        "Proto", "Local Address", "Remote Address", "State", "PID"
    ));
    output.push_str(&"-".repeat(80));
    output.push('\n');

    // ── TCP connections ──────────────────────────────────────────────
    unsafe {
        let mut size: u32 = 0;

        // First call to get buffer size
        // AF_INET = 2, TCP_TABLE_OWNER_PID_ALL = 5
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0, // no sorting
            2, // AF_INET
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );

        if size > 0 {
            let mut buffer = vec![0u8; size as usize];
            let result = GetExtendedTcpTable(
                buffer.as_mut_ptr() as *mut _,
                &mut size,
                0,
                2, // AF_INET
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );

            if result == 0 {
                let table = &*(buffer.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
                let entries = std::slice::from_raw_parts(
                    table.table.as_ptr(),
                    table.dwNumEntries as usize,
                );

                for entry in entries {
                    let local_ip = format_ipv4(entry.dwLocalAddr);
                    let local_port = u16::from_be(entry.dwLocalPort as u16);
                    let remote_ip = format_ipv4(entry.dwRemoteAddr);
                    let remote_port = u16::from_be(entry.dwRemotePort as u16);
                    let state = tcp_state_str(entry.dwState);

                    output.push_str(&format!(
                        "{:<6} {:<25} {:<25} {:<15} {}\n",
                        "TCP",
                        format!("{local_ip}:{local_port}"),
                        format!("{remote_ip}:{remote_port}"),
                        state,
                        entry.dwOwningPid
                    ));
                }
            }
        }

        // ── UDP listeners ────────────────────────────────────────────
        size = 0;
        GetExtendedUdpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            2, // AF_INET
            UDP_TABLE_OWNER_PID,
            0,
        );

        if size > 0 {
            let mut buffer = vec![0u8; size as usize];
            let result = GetExtendedUdpTable(
                buffer.as_mut_ptr() as *mut _,
                &mut size,
                0,
                2,
                UDP_TABLE_OWNER_PID,
                0,
            );

            if result == 0 {
                let table = &*(buffer.as_ptr() as *const MIB_UDPTABLE_OWNER_PID);
                let entries = std::slice::from_raw_parts(
                    table.table.as_ptr(),
                    table.dwNumEntries as usize,
                );

                for entry in entries {
                    let local_ip = format_ipv4(entry.dwLocalAddr);
                    let local_port = u16::from_be(entry.dwLocalPort as u16);

                    output.push_str(&format!(
                        "{:<6} {:<25} {:<25} {:<15} {}\n",
                        "UDP",
                        format!("{local_ip}:{local_port}"),
                        "*:*",
                        "LISTENING",
                        entry.dwOwningPid
                    ));
                }
            }
        }
    }

    (true, output)
}

/// Domain and AD information from environment + registry.
/// No ldap queries, no net commands — just local lookups.
pub fn domain_info() -> (bool, String) {
    let mut output = String::new();

    // Basic domain info from environment
    let domain = std::env::var("USERDOMAIN").unwrap_or_else(|_| "N/A".into());
    let dns_domain = std::env::var("USERDNSDOMAIN").unwrap_or_else(|_| "N/A".into());
    let logon_server = std::env::var("LOGONSERVER").unwrap_or_else(|_| "N/A".into());

    output.push_str(&format!("Domain:        {domain}\n"));
    output.push_str(&format!("DNS Domain:    {dns_domain}\n"));
    output.push_str(&format!("Logon Server:  {logon_server}\n"));

    // Check if domain-joined via registry
    if let Some(dj) = crate::commands::registry::query_value_internal(
        "HKLM",
        r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters",
        "Domain",
    ) {
        output.push_str(&format!("TCP/IP Domain: {dj}\n"));
    }

    // Domain controllers from DNS cache / registry
    if let Some(dc) = crate::commands::registry::query_value_internal(
        "HKLM",
        r"SYSTEM\CurrentControlSet\Services\Netlogon\Parameters",
        "DynamicSiteName",
    ) {
        output.push_str(&format!("AD Site:       {dc}\n"));
    }

    // Check if machine is domain-joined
    if let Some(domain_name) = crate::commands::registry::query_value_internal(
        "HKLM",
        r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters",
        "NV Domain",
    ) {
        if !domain_name.is_empty() {
            output.push_str(&format!("NV Domain:     {domain_name}\n"));
            output.push_str("Status:        Domain-joined\n");
        } else {
            output.push_str("Status:        Workgroup\n");
        }
    }

    (true, output)
}

fn format_ipv4(addr: u32) -> String {
    let bytes = addr.to_le_bytes();
    format!("{}.{}.{}.{}", bytes[0], bytes[1], bytes[2], bytes[3])
}

fn tcp_state_str(state: u32) -> &'static str {
    match state {
        1 => "CLOSED",
        2 => "LISTEN",
        3 => "SYN_SENT",
        4 => "SYN_RCVD",
        5 => "ESTABLISHED",
        6 => "FIN_WAIT1",
        7 => "FIN_WAIT2",
        8 => "CLOSE_WAIT",
        9 => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "DELETE_TCB",
        _ => "UNKNOWN",
    }
}
