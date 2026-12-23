/// Parse an IPv4 CIDR prefix used by the Windows route-table queries.
#[cfg(any(target_os = "windows", test))]
fn windows_parse_ipv4_prefix(destination_prefix: &str) -> Option<(Ipv4Addr, u8)> {
    let (network, prefix_len) = destination_prefix.trim().split_once('/')?;
    let network: Ipv4Addr = network.parse().ok()?;
    let prefix_len: u8 = prefix_len.parse().ok()?;
    (prefix_len <= 32).then_some((network, prefix_len))
}

/// Resolve an interface index to its Windows interface alias (friendly name)
/// through the IP Helper API, avoiding a PowerShell subprocess per route.
#[cfg(target_os = "windows")]
fn windows_interface_alias_for_index(interface_index: u32) -> Option<String> {
    use windows_sys::Win32::Foundation::NO_ERROR;
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetIfEntry2, MIB_IF_ROW2};

    let mut row: MIB_IF_ROW2 = unsafe { std::mem::zeroed() };
    row.InterfaceIndex = interface_index;
    let status = unsafe { GetIfEntry2(&mut row) };
    if status != NO_ERROR {
        return None;
    }
    let len = row
        .Alias
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(row.Alias.len());
    let alias = String::from_utf16_lossy(&row.Alias[..len]);
    (!alias.trim().is_empty()).then_some(alias)
}

/// Query the live IPv4 routing table with the IP Helper API
/// (`GetIpForwardTable2` + `GetIfEntry2`) instead of spawning PowerShell.
/// This removes the 15-second `Get-NetRoute` startup stall on Windows and
/// returns the same interface-alias list that the route install logic expects.
#[cfg(target_os = "windows")]
fn windows_get_route_aliases(destination_prefix: &str) -> crate::Result<Vec<String>> {
    use windows_sys::Win32::Foundation::NO_ERROR;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIpForwardTable2, MIB_IPFORWARD_TABLE2,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    let Some((expected_network, expected_prefix)) =
        windows_parse_ipv4_prefix(destination_prefix)
    else {
        return Err(crate::DaemonError::Network(format!(
            "invalid IPv4 destination prefix for Windows route query: {destination_prefix}"
        )));
    };

    struct MibRouteTable(*mut MIB_IPFORWARD_TABLE2);
    impl Drop for MibRouteTable {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { FreeMibTable(self.0.cast()) };
            }
        }
    }

    let mut raw_table = std::ptr::null_mut();
    // SAFETY: `GetIpForwardTable2` allocates the table on `NO_ERROR`;
    // `MibRouteTable` releases it exactly once with `FreeMibTable`.
    let status = unsafe { GetIpForwardTable2(AF_INET, &mut raw_table) };
    if status != NO_ERROR {
        return Err(crate::DaemonError::Network(format!(
            "GetIpForwardTable2 failed for {destination_prefix}: Win32 error {status}"
        )));
    }
    let table = MibRouteTable(raw_table);
    let rows = unsafe {
        if (*table.0).NumEntries == 0 {
            &[][..]
        } else {
            std::slice::from_raw_parts(
                (*table.0).Table.as_ptr(),
                (*table.0).NumEntries as usize,
            )
        }
    };
    let mut interface_indices = Vec::new();
    for row in rows {
        if row.DestinationPrefix.PrefixLength != expected_prefix
            || unsafe { row.DestinationPrefix.Prefix.si_family } != AF_INET
        {
            continue;
        }
        // SOCKADDR_IN.sin_addr is stored in network byte order.
        let dest_bytes = unsafe {
            std::slice::from_raw_parts(
                (&row.DestinationPrefix.Prefix.Ipv4.sin_addr as *const _).cast::<u8>(),
                4,
            )
        };
        let destination = Ipv4Addr::new(
            dest_bytes[0],
            dest_bytes[1],
            dest_bytes[2],
            dest_bytes[3],
        );
        if destination == expected_network && !interface_indices.contains(&row.InterfaceIndex) {
            interface_indices.push(row.InterfaceIndex);
        }
    }
    drop(table);

    let mut aliases = Vec::new();
    for index in interface_indices {
        if let Some(alias) = windows_interface_alias_for_index(index) {
            if !aliases
                .iter()
                .any(|existing| windows_interface_alias_eq(existing, &alias))
            {
                aliases.push(alias);
            }
        } else {
            warn!(
                "GetIfEntry2 failed to resolve interface alias for index {index} while querying {destination_prefix}"
            );
        }
    }
    Ok(aliases)
}

#[cfg(target_os = "windows")]
fn windows_remove_stale_managed_routes(
    destination_prefix: &str,
    current_interface: &str,
    aliases: &[String],
) -> bool {
    let stale_aliases: Vec<&str> = aliases
        .iter()
        .map(String::as_str)
        .filter(|alias| !windows_interface_alias_eq(alias, current_interface))
        .filter(|alias| windows_is_managed_interface_alias(alias))
        .collect();

    for alias in &stale_aliases {
        info!(
            "Removing stale Windows route for {destination_prefix} via {alias} before using {current_interface}"
        );
        let output = windows_powershell_output(&format!(
            "$ErrorActionPreference = 'SilentlyContinue'; Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '{}' -InterfaceAlias '{}' -ErrorAction SilentlyContinue 2>$null | Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue; exit 0",
            ps_quote(destination_prefix),
            ps_quote(alias)
        ), WINDOWS_ROUTE_QUERY_TIMEOUT);

        match output {
            Ok(output) if output.status.success() => {}
            Ok(output) => {
                warn!(
                    "Could not remove stale Windows route for {destination_prefix} via {alias}: {}",
                    powershell_failure_detail(&output)
                );
            }
            Err(err) => {
                warn!(
                    "Could not run stale Windows route cleanup for {destination_prefix} via {alias}: {err}"
                );
            }
        }
    }

    !stale_aliases.is_empty()
}

#[cfg(any(target_os = "windows", test))]
fn windows_is_managed_interface_alias(alias: &str) -> bool {
    let alias = alias.trim().to_ascii_lowercase();
    alias == "p2wlan"
        || alias.starts_with("p2wlan-")
        || alias.starts_with("p2pnet")
        || alias.starts_with("p2r")
}

#[cfg(target_os = "windows")]
fn windows_route_already_exists(output: &std::process::Output) -> bool {
    windows_route_already_exists_message(
        &String::from_utf8_lossy(&output.stdout),
        &String::from_utf8_lossy(&output.stderr),
    )
}

#[cfg(any(target_os = "windows", test))]
fn windows_route_already_exists_message(stdout: &str, stderr: &str) -> bool {
    let text = format!("{stdout}\n{stderr}").to_ascii_lowercase();
    text.contains("already exists")
        || text.contains("object already exists")
        || text.contains("对象已存在")
        || text.contains("物件已存在")
        || text.contains("路由已存在")
        || (text.contains("msft_netroute") && text.contains("system error 87"))
}

#[cfg(any(target_os = "windows", test))]
fn windows_netsh_route_output_has_interface(
    stdout: &str,
    destination_prefix: &str,
    interface: &str,
) -> bool {
    let interface = interface.to_ascii_lowercase();
    stdout.lines().any(|line| {
        line.contains(destination_prefix) && line.to_ascii_lowercase().contains(&interface)
    })
}

#[cfg(target_os = "windows")]
fn windows_interface_alias_eq(left: &str, right: &str) -> bool {
    left.trim().eq_ignore_ascii_case(right.trim())
}

#[cfg(any(target_os = "windows", test))]
fn windows_icmp_echo_rule_name(destination_prefix: &str, interface: &str) -> String {
    use sha2::{Digest, Sha256};
    let identity = format!(
        "p2wlan-icmpv4-v2\0{}\0{}",
        destination_prefix,
        interface.trim().to_ascii_lowercase()
    );
    format!(
        "P2WLAN-ICMPv4-{}",
        hex::encode(Sha256::digest(identity.as_bytes()))
    )
}

#[cfg(any(target_os = "windows", test))]
fn windows_icmp_echo_firewall_script(destination_prefix: &str, interface: &str) -> String {
    format!(
        "$name = '{}'\n$cidr = '{}'\n$interface = '{}'\n{}",
        ps_quote(&windows_icmp_echo_rule_name(destination_prefix, interface)),
        ps_quote(destination_prefix),
        ps_quote(interface),
        include_str!("icmp_echo.ps1"),
    )
}

/// Ensure the ICMPv4 echo firewall rule asynchronously on a dedicated
/// background thread. Firewall management is best-effort and can block for
/// seconds on PowerShell/WMI; it must never delay synchronous route install
/// or the daemon's startup health deadline.
#[cfg(target_os = "windows")]
fn windows_ensure_icmp_echo_firewall_rule(destination_prefix: &str, interface: &str) {
    let script = windows_icmp_echo_firewall_script(destination_prefix, interface);
    let cidr = destination_prefix.to_string();
    let interface = interface.to_string();
    if let Err(err) = std::thread::Builder::new()
        .name("p2wlan-icmp-firewall".into())
        .spawn(move || {
            let output =
                windows_powershell_output(&script, std::time::Duration::from_secs(8));
            match output {
                Ok(output) if output.status.success() => {
                    info!(
                        "Windows firewall rule ensured for ICMPv4 echo on {interface} ({cidr})"
                    );
                }
                Ok(output) => {
                    warn!(
                        event = "overlay_icmp_firewall_failed",
                        interface,
                        cidr,
                        "Could not ensure Windows firewall ICMPv4 echo rule: {}",
                        powershell_failure_detail(&output)
                    );
                }
                Err(err) => {
                    warn!(
                        event = "overlay_icmp_firewall_failed",
                        interface,
                        cidr,
                        "Could not run Windows firewall ICMPv4 echo rule command: {err}"
                    );
                }
            }
        })
    {
        warn!(
            event = "overlay_icmp_firewall_failed",
            interface,
            cidr = destination_prefix,
            "Could not spawn Windows firewall ICMPv4 echo rule worker: {err}"
        );
    }
}

#[cfg(target_os = "windows")]
fn windows_netsh_route_exists_on_interface(destination_prefix: &str, interface: &str) -> bool {
    let output = windows_command_output_with_timeout(
        {
            let mut command = windows_hidden_command("netsh.exe");
            command
                .args(["interface", "ipv4", "show", "route"])
                .arg("level=verbose")
                .arg("store=active");
            command
        },
        std::time::Duration::from_secs(8),
    );

    match output {
        Ok(output) if output.status.success() => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            windows_netsh_route_output_has_interface(&stdout, destination_prefix, interface)
        }
        Ok(output) => {
            warn!(
                "Could not query Windows route table with netsh for {destination_prefix} via {interface}: {}",
                command_failure_detail(&output)
            );
            false
        }
        Err(err) => {
            warn!(
                "Could not run netsh route query for {destination_prefix} via {interface}: {err}"
            );
            false
        }
    }
}

#[cfg(target_os = "windows")]
fn windows_netsh_add_route(
    destination_prefix: &str,
    interface: &str,
    network: Ipv4Addr,
    mask: Ipv4Addr,
    manager: &RouteManager,
) -> crate::Result<()> {
    let output = windows_command_output_with_timeout(
        {
            let mut command = windows_hidden_command("netsh.exe");
            command
                .args(["interface", "ipv4", "add", "route"])
                .arg(format!("prefix={destination_prefix}"))
                .arg(format!("interface={interface}"))
                .arg("nexthop=0.0.0.0")
                .arg("store=active");
            command
        },
        std::time::Duration::from_secs(8),
    )
    .map_err(|error| {
        crate::DaemonError::Network(format!("failed to run netsh route add: {error}"))
    })?;

    if output.status.success() {
        if let Ok(mut added) = manager.routes_added.lock() {
            added.push((network, mask));
        }
        info!("Windows route for {destination_prefix} via {interface} added using netsh");
        return Ok(());
    }

    if windows_route_already_exists(&output) {
        let existing_after = windows_get_route_aliases(destination_prefix).unwrap_or_default();
        if existing_after.is_empty()
            || existing_after
                .iter()
                .any(|alias| windows_interface_alias_eq(alias, interface))
        {
            if let Ok(mut added) = manager.routes_added.lock() {
                added.push((network, mask));
            }
            info!(
                "Windows route for {destination_prefix} via {interface} already exists after netsh fallback"
            );
            return Ok(());
        }
        return Err(crate::DaemonError::Network(format!(
            "routing conflict: route to {destination_prefix} already exists on another interface: {}",
            existing_after.join(", ")
        )));
    }

    if windows_netsh_route_exists_on_interface(destination_prefix, interface) {
        if let Ok(mut added) = manager.routes_added.lock() {
            added.push((network, mask));
        }
        info!(
            "Windows route for {destination_prefix} via {interface} exists after netsh fallback failure"
        );
        return Ok(());
    }

    Err(crate::DaemonError::Network(format!(
        "netsh route add failed for {destination_prefix} via {interface}: {}",
        command_failure_detail(&output)
    )))
}

#[cfg(target_os = "windows")]
fn powershell_failure_detail(output: &std::process::Output) -> String {
    command_failure_detail(output)
}

#[cfg(target_os = "windows")]
fn command_failure_detail(output: &std::process::Output) -> String {
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    match (stderr.is_empty(), stdout.is_empty(), output.status.code()) {
        (false, false, code) => format!(
            "exit={}; stderr={}; stdout={}",
            code.map_or_else(|| "unknown".to_string(), |code| code.to_string()),
            stderr,
            stdout
        ),
        (false, true, code) => format!(
            "exit={}; stderr={}",
            code.map_or_else(|| "unknown".to_string(), |code| code.to_string()),
            stderr
        ),
        (true, false, code) => format!(
            "exit={}; stdout={}",
            code.map_or_else(|| "unknown".to_string(), |code| code.to_string()),
            stdout
        ),
        (true, true, code) => format!(
            "exit={}; no PowerShell output",
            code.map_or_else(|| "unknown".to_string(), |code| code.to_string())
        ),
    }
}

#[cfg(any(target_os = "windows", test))]
fn ps_quote(value: &str) -> String {
    value.replace('\'', "''")
}

#[cfg(target_os = "windows")]
fn windows_powershell_command(script: &str) -> Command {
    use std::os::windows::process::CommandExt;

    const CREATE_NO_WINDOW: u32 = 0x08000000;
    let mut command = Command::new("powershell.exe");
    command.creation_flags(CREATE_NO_WINDOW).args([
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        script,
    ]);
    command
}

#[cfg(target_os = "windows")]
fn windows_powershell_output(
    script: &str,
    timeout: std::time::Duration,
) -> crate::Result<std::process::Output> {
    windows_command_output_with_timeout(windows_powershell_command(script), timeout).map_err(
        |error| {
            crate::DaemonError::Network(format!(
                "PowerShell command timed out or failed after {:?}: {error}",
                timeout
            ))
        },
    )
}

#[cfg(target_os = "windows")]
fn windows_hidden_command(program: &str) -> Command {
    use std::os::windows::process::CommandExt;

    const CREATE_NO_WINDOW: u32 = 0x08000000;
    let mut command = Command::new(program);
    command.creation_flags(CREATE_NO_WINDOW);
    command
}

#[cfg(target_os = "windows")]
fn windows_command_output_with_timeout(
    mut command: Command,
    timeout: std::time::Duration,
) -> std::io::Result<std::process::Output> {
    use std::io;
    use std::process::Stdio;

    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let started = std::time::Instant::now();
    loop {
        if child.try_wait()?.is_some() {
            return child.wait_with_output();
        }
        if started.elapsed() >= timeout {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("command exceeded {:?}", timeout),
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}
