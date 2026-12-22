//! MCP `"mobile"` profile tools and resource helpers for Android emulation & Non-Frida probes.

use crate::mcp::{sanitize_json_strings, McpConfigDto, ToolSpec};
use crate::mobile::types::{
    DeclarativeProbeSpec, MobileAppControlRequest, MobileEventQuery, MobileLaunchRequest,
    MobileUiInteractRequest, ProbeBackendKind, ProbeType,
};
use crate::AppState;
use std::sync::Arc;

pub(crate) fn mobile_tool_catalog() -> Vec<ToolSpec> {
    vec![
        ToolSpec {
            name: "mobile_status",
            risk: "read",
            description: "Return Android SDK/ADB/emulator/LLDB/eBPF agent readiness, active emulator/probe counts, buffered event count, active Rust Suite proxy port, and CA subject_hash_old.",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
        },
        ToolSpec {
            name: "mobile_list_devices",
            risk: "read",
            description: "List connected ADB devices/emulators and configured AVDs with API level, ABI, kernel version, BTF/eBPF readiness, root capability, and supported Non-Frida probe backends.",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
        },
        ToolSpec {
            name: "mobile_launch_emulator",
            risk: "write",
            description: "Launch an Android AVD proxy-free by default (TUN + CA + eBPF path). Pass proxy_port only for explicit legacy HTTP proxy wiring.",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["avd_name"],
                "properties": {
                    "avd_name": { "type": "string", "description": "AVD name from mobile_list_devices." },
                    "proxy_port": { "type": "integer", "description": "Optional legacy proxy port override (omit for proxy-free TUN mode)." },
                    "headless": { "type": "boolean", "description": "Launch with -no-window -no-audio (default false)." },
                    "writable_system": { "type": "boolean", "description": "Launch with -writable-system (default false)." },
                    "wait_boot": { "type": "boolean", "description": "Wait up to 90s for sys.boot_completed=1 (default false)." }
                }
            }),
        },
        ToolSpec {
            name: "mobile_stop_emulator",
            risk: "write",
            description: "Stop a running Android emulator via adb emu kill.",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["device_id"],
                "properties": {
                    "device_id": { "type": "string", "description": "Target deviceId (e.g. adb:emulator-5554 or avd:Pixel_8_API_35)." }
                }
            }),
        },
        ToolSpec {
            name: "mobile_configure_network",
            risk: "write",
            description: "Install Rust Suite CA PEM (<subject_hash_old>.0) and optionally clear or wire Android http_proxy. For proxy-free TUN mode set clear_proxy=true and install_system_ca=true.",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["device_id"],
                "properties": {
                    "device_id": { "type": "string", "description": "Target deviceId (e.g. adb:emulator-5554)." },
                    "proxy_port": { "type": "integer", "description": "Optional proxy port override (legacy proxy mode only)." },
                    "install_system_ca": { "type": "boolean", "description": "Install CA into system + APEX + user trust stores when rootable (default false)." },
                    "clear_proxy": { "type": "boolean", "description": "Clear global http_proxy to :0 for proxy-free TUN mode (default false)." }
                }
            }),
        },
        ToolSpec {
            name: "mobile_app_control",
            risk: "write",
            description: "List installed packages/apps/processes, install an .apk, launch, restart, or force-stop an app on an Android device.",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["device_id", "action"],
                "properties": {
                    "device_id": { "type": "string", "description": "Target deviceId." },
                    "action": { "type": "string", "description": "list_packages | list_user_apps | list_processes | install | launch | stop | restart | enable_global_jdwp." },
                    "app_id": { "type": "string", "description": "Android package name (required for launch/stop/restart)." },
                    "apk_path": { "type": "string", "description": "Local .apk file path (required for install)." },
                    "filter": { "type": "string", "description": "Optional substring filter (or URL for restart)." }
                }
            }),
        },
        ToolSpec {
            name: "mobile_list_system_images",
            risk: "read",
            description: "List installed Android system images across all local SDK roots without requiring Java or sdkmanager.",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
        },
        ToolSpec {
            name: "mobile_create_avd",
            risk: "write",
            description: "Create a new Android AVD offline (zero Java required) from an installed system image ID and hardware profile preset.",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["name", "image_id"],
                "properties": {
                    "name": { "type": "string", "description": "AVD name (letters, digits, '_', '-', '.')." },
                    "image_id": { "type": "string", "description": "Image ID from mobile_list_system_images." },
                    "profile_id": { "type": "string", "description": "pixel_8 (default) | pixel_7 | pixel_6 | medium_phone." },
                    "ram_mb": { "type": "integer", "description": "Optional RAM in MB (1024..16384)." },
                    "data_partition_gb": { "type": "integer", "description": "Optional data partition in GB (2..64)." },
                    "cpu_cores": { "type": "integer", "description": "Optional CPU cores (1..16)." },
                    "launch_after_create": { "type": "boolean", "description": "Launch emulator immediately after creation (default false)." }
                }
            }),
        },
        ToolSpec {
            name: "mobile_delete_avd",
            risk: "write",
            description: "Delete a stopped Android AVD (refuses running, booting, or symlinked AVDs).",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["avd_name"],
                "properties": {
                    "avd_name": { "type": "string", "description": "Stopped AVD name to remove." }
                }
            }),
        },
        ToolSpec {
            name: "mobile_manage_capture",
            risk: "write",
            description: "Start, stop, inspect, or update firewall policies (QUIC→TCP, IPv6 TCP block) for the managed Android capture session.",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": { "type": "string", "description": "start | stop | status | set_firewall." },
                    "device_id": { "type": "string", "description": "Target deviceId (required for start / set_firewall)." },
                    "quic_fallback": { "type": "boolean", "description": "Block UDP:443 to fall back QUIC to TCP." },
                    "ipv6_tcp_block": { "type": "boolean", "description": "Block non-loopback IPv6 TCP on emulators for IPv4-only TUN." }
                }
            }),
        },
        ToolSpec {
            name: "mobile_screenshot",
            risk: "read",
            description: "Capture a PNG screenshot from an Android device via adb exec-out screencap -p and return it as a native MCP image content block.",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["device_id"],
                "properties": {
                    "device_id": { "type": "string", "description": "Target deviceId." }
                }
            }),
        },
        ToolSpec {
            name: "mobile_read_logs",
            risk: "read",
            description: "Read filtered Android logcat entries (threadtime format) sanitized for safe LLM consumption.",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["device_id"],
                "properties": {
                    "device_id": { "type": "string", "description": "Target deviceId." },
                    "app_id": { "type": "string", "description": "Optional Android package name to resolve PID." },
                    "pid": { "type": "integer", "description": "Optional PID filter." },
                    "tag": { "type": "string", "description": "Optional case-insensitive log tag filter." },
                    "min_level": { "type": "string", "description": "Minimum severity: V | D | I | W | E | F." },
                    "limit": { "type": "integer", "description": "Max entries (default 150, max 2000)." }
                }
            }),
        },
        ToolSpec {
            name: "mobile_ui_interact",
            risk: "active",
            description: "Interact with an Android device screen via adb input (tap, swipe, text, keyevent) or dump view hierarchy XML (ui_dump).",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["device_id", "action"],
                "properties": {
                    "device_id": { "type": "string", "description": "Target deviceId." },
                    "action": { "type": "string", "description": "tap | swipe | text | keyevent | ui_dump." },
                    "x": { "type": "integer", "description": "Start/tap X coordinate." },
                    "y": { "type": "integer", "description": "Start/tap Y coordinate." },
                    "x2": { "type": "integer", "description": "End X coordinate for swipe." },
                    "y2": { "type": "integer", "description": "End Y coordinate for swipe." },
                    "duration_ms": { "type": "integer", "description": "Swipe duration in ms (default 250)." },
                    "text": { "type": "string", "description": "Safe text input (no shell metacharacters)." },
                    "keyevent": { "type": "string", "description": "Allowlisted keyevent (e.g. HOME, BACK, ENTER, KEYCODE_HOME, or numeric 0..400)." }
                }
            }),
        },
        ToolSpec {
            name: "mobile_list_symbols",
            risk: "read",
            description: "Inspect Android app classes/methods via pure-Rust JDWP (debuggable PID) or loaded native .so/.oat modules via /proc/<pid>/maps.",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["device_id"],
                "properties": {
                    "device_id": { "type": "string", "description": "Target deviceId." },
                    "app_id": { "type": "string", "description": "Running Android package name." },
                    "pid": { "type": "integer", "description": "Target process PID." },
                    "filter": { "type": "string", "description": "Optional substring filter." },
                    "source": { "type": "string", "description": "auto (default) | jdwp | proc_maps." },
                    "limit": { "type": "integer", "description": "Max items (default 150, max 500)." }
                }
            }),
        },
        ToolSpec {
            name: "mobile_list_probes",
            risk: "read",
            description: "List active and stopped Non-Frida mobile probes with backend type, event counts, dropped counts, and errors.",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
        },
        ToolSpec {
            name: "mobile_manage_probe",
            risk: "write",
            description: "Attach a declarative Non-Frida probe (auto | ebpf_uprobe | jdwp_art | lldb_native | android_trace), detach a probe, or clear buffered events.",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": { "type": "string", "description": "attach | detach | clear_events." },
                    "probe_id": { "type": "string", "description": "Probe ID (required for detach)." },
                    "device_id": { "type": "string", "description": "Target deviceId (required for attach)." },
                    "app_id": { "type": "string", "description": "Target Android package name." },
                    "pid": { "type": "integer", "description": "Target process PID." },
                    "backend": { "type": "string", "description": "auto | ebpf_uprobe | jdwp_art | lldb_native | android_trace." },
                    "probe_type": { "type": "string", "description": "tls_plaintext | native_uprobe | art_method_trace | art_class_load | native_breakpoint | system_trace." },
                    "class_filter": { "type": "string", "description": "Class pattern for JDWP (e.g. com.example.*)." },
                    "module_filter": { "type": "string", "description": "TLS library: 'auto', basename (e.g. libssl.so, libflutter.so), or full Android .so path (/apex/..., /data/app/...)." },
                    "capture_mode": { "type": "string", "description": "eBPF capture source: auto | hook (default) | pcapng (TC + HTTP/2 events)." },
                    "symbols": { "type": "array", "items": { "type": "string" }, "description": "Symbol or method name filters." },
                    "categories": { "type": "array", "items": { "type": "string" }, "description": "atrace categories (network, binder_driver, dalvik, am, ss)." },
                    "return_override": { "type": "string", "description": "Non-Frida JDWP return-value override (requires backend=jdwp_art, class_filter, and symbols): false | true | int:<i32> | long:<i64> | null | string:<text>." },
                    "max_bytes_per_event": { "type": "integer", "description": "Max payload bytes per event (64..65536)." },
                    "rate_limit_per_sec": { "type": "integer", "description": "Rate limit per second (1..2000)." },
                    "capture_backtrace": { "type": "boolean" },
                    "correlate_with_proxy": { "type": "boolean" }
                }
            }),
        },
        ToolSpec {
            name: "mobile_query_events",
            risk: "read",
            description: "Query buffered Non-Frida mobile probe events (filtered list or single event detail by event_id) with correlated HTTP Proxy and TCP stream IDs.",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "event_id": { "type": "integer", "description": "Optional single event ID for full detail." },
                    "device_id": { "type": "string" },
                    "probe_id": { "type": "string" },
                    "app_id": { "type": "string" },
                    "backend": { "type": "string", "description": "ebpf_uprobe | jdwp_art | lldb_native | android_trace." },
                    "symbol": { "type": "string", "description": "Case-insensitive symbol/summary substring filter." },
                    "correlated_http_id": { "type": "integer", "description": "Filter events linked to a specific Proxy HTTP entry ID." },
                    "limit": { "type": "integer", "description": "Max events to return (default 50, max 500)." }
                }
            }),
        },
        ToolSpec {
            name: "mobile_debug_eval",
            risk: "active",
            description: "Evaluate an LLDB expression against a running Android process via loopback lldb-server. Disabled by default in MCP Permissions; enable explicitly when needed.",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["device_id", "expression"],
                "properties": {
                    "device_id": { "type": "string", "description": "Target deviceId." },
                    "app_id": { "type": "string", "description": "Target Android package name." },
                    "pid": { "type": "integer", "description": "Target PID." },
                    "expression": { "type": "string", "description": "LLDB expression to evaluate." }
                }
            }),
        },
    ]
}

fn parse_backend(raw: Option<&str>) -> ProbeBackendKind {
    match raw.unwrap_or("auto").trim().to_ascii_lowercase().as_str() {
        "ebpf_uprobe" | "ebpf" => ProbeBackendKind::EbpfUprobe,
        "jdwp_art" | "jdwp" => ProbeBackendKind::JdwpArt,
        "lldb_native" | "lldb" => ProbeBackendKind::LldbNative,
        "android_trace" | "atrace" => ProbeBackendKind::AndroidTrace,
        _ => ProbeBackendKind::Auto,
    }
}

fn parse_probe_type(raw: Option<&str>) -> Result<ProbeType, String> {
    match raw.unwrap_or("art_method_trace").trim().to_ascii_lowercase().as_str() {
        "tls_plaintext" => Ok(ProbeType::TlsPlaintext),
        "native_uprobe" => Ok(ProbeType::NativeUprobe),
        "art_method_trace" => Ok(ProbeType::ArtMethodTrace),
        "art_class_load" => Ok(ProbeType::ArtClassLoad),
        "native_breakpoint" => Ok(ProbeType::NativeBreakpoint),
        "system_trace" => Ok(ProbeType::SystemTrace),
        other => Err(format!(
            "Unsupported probe_type '{other}'. Expected tls_plaintext | native_uprobe | art_method_trace | art_class_load | native_breakpoint | system_trace."
        )),
    }
}

fn truncate_str(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…[truncated {}B]", &s[..end], s.len() - end)
}

fn parse_optional_pid(args: &serde_json::Value) -> Result<Option<u32>, String> {
    let Some(val) = args.get("pid") else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let Some(n) = val.as_u64() else {
        return Err("Parameter 'pid' must be a positive integer.".to_string());
    };
    if n == 0 {
        return Err("Parameter 'pid' must be >= 1.".to_string());
    }
    let pid = u32::try_from(n)
        .map_err(|_| format!("Parameter 'pid' ({n}) exceeds u32::MAX."))?;
    Ok(Some(pid))
}

pub(crate) fn execute_mobile_tool(
    state: &Arc<AppState>,
    cfg: &McpConfigDto,
    tool_name: &str,
    args: &serde_json::Value,
    max_body: usize,
) -> Option<Result<(serde_json::Value, String), (String, bool)>> {
    let res = match tool_name {
        "mobile_status" => {
            let st = crate::mobile::get_status(state);
            let sum = format!(
                "{} device(s), {} running emulator(s), {} active probe(s), {} buffered event(s)",
                st.devices_count, st.running_emulators, st.active_probes, st.buffered_events
            );
            Ok((sanitize_json_strings(serde_json::to_value(st).unwrap_or_default()), sum))
        }
        "mobile_list_devices" => {
            let devices = crate::mobile::list_devices(state);
            let n = devices.len();
            Ok((
                sanitize_json_strings(serde_json::json!({
                    "count": n,
                    "devices": devices,
                })),
                format!("listed {n} mobile device(s)"),
            ))
        }
        "mobile_launch_emulator" => {
            let Some(avd_name) = args.get("avd_name").and_then(|v| v.as_str()) else {
                return Some(Err(("Missing required parameter 'avd_name'.".to_string(), false)));
            };
            let req = MobileLaunchRequest {
                avd_name: avd_name.to_string(),
                proxy_port: args.get("proxy_port").and_then(|v| v.as_u64()).map(|p| p as u16),
                headless: args.get("headless").and_then(|v| v.as_bool()).unwrap_or(false),
                software_cpu: false,
                writable_system: args.get("writable_system").and_then(|v| v.as_bool()).unwrap_or(false),
                wait_boot: args.get("wait_boot").and_then(|v| v.as_bool()).unwrap_or(false),
            };
            crate::mobile::launch_emulator(state, &req)
                .map(|r| {
                    let sum = format!("launched {} ({})", r.avd_name, r.state);
                    (sanitize_json_strings(serde_json::to_value(r).unwrap_or_default()), sum)
                })
                .map_err(|e| (e, false))
        }
        "mobile_stop_emulator" => {
            let Some(device_id) = args.get("device_id").and_then(|v| v.as_str()) else {
                return Some(Err(("Missing required parameter 'device_id'.".to_string(), false)));
            };
            crate::mobile::stop_emulator(state, device_id)
                .map(|()| {
                    (
                        serde_json::json!({ "stopped": true, "deviceId": device_id }),
                        format!("stopped {device_id}"),
                    )
                })
                .map_err(|e| (e, false))
        }
        "mobile_configure_network" => {
            let Some(device_id) = args.get("device_id").and_then(|v| v.as_str()) else {
                return Some(Err(("Missing required parameter 'device_id'.".to_string(), false)));
            };
            let proxy_port = args.get("proxy_port").and_then(|v| v.as_u64()).map(|p| p as u16);
            let install_system_ca = args.get("install_system_ca").and_then(|v| v.as_bool()).unwrap_or(false);
            let clear_proxy = args.get("clear_proxy").and_then(|v| v.as_bool()).unwrap_or(false);
            crate::mobile::configure_network(state, device_id, proxy_port, install_system_ca, clear_proxy)
                .map(|r| {
                    let sum = format!(
                        "configured network on {} (reverse={}, proxy={}, systemCa={})",
                        r.device_id, r.adb_reverse_ok, r.global_proxy_set, r.system_ca_installed
                    );
                    (sanitize_json_strings(serde_json::to_value(r).unwrap_or_default()), sum)
                })
                .map_err(|e| (e, false))
        }
        "mobile_app_control" => {
            let Some(device_id) = args.get("device_id").and_then(|v| v.as_str()) else {
                return Some(Err(("Missing required parameter 'device_id'.".to_string(), false)));
            };
            let Some(action) = args.get("action").and_then(|v| v.as_str()) else {
                return Some(Err(("Missing required parameter 'action'.".to_string(), false)));
            };
            let req = MobileAppControlRequest {
                device_id: device_id.to_string(),
                action: action.to_string(),
                app_id: args.get("app_id").and_then(|v| v.as_str()).map(|s| s.to_string()),
                apk_path: args.get("apk_path").and_then(|v| v.as_str()).map(|s| s.to_string()),
                filter: args.get("filter").and_then(|v| v.as_str()).map(|s| s.to_string()),
            };
            crate::mobile::app_control(state, &req)
                .map(|r| {
                    let sum = format!("{} on {}: {}", r.action, r.device_id, r.message);
                    (sanitize_json_strings(serde_json::to_value(r).unwrap_or_default()), sum)
                })
                .map_err(|e| (e, false))
        }
        "mobile_screenshot" => {
            let Some(device_id) = args.get("device_id").and_then(|v| v.as_str()) else {
                return Some(Err(("Missing required parameter 'device_id'.".to_string(), false)));
            };
            crate::mobile::screenshot_png(state, device_id)
                .map(|r| {
                    let sum = format!(
                        "screenshot {} ({} bytes)",
                        r.device_id, r.byte_len
                    );
                    let val = serde_json::json!({
                        "deviceId": r.device_id,
                        "mimeType": r.mime_type,
                        "byteLen": r.byte_len,
                        "width": r.width,
                        "height": r.height,
                        "__mcpImage": {
                            "data": r.base64_data,
                            "mimeType": "image/png"
                        }
                    });
                    (val, sum)
                })
                .map_err(|e| (e, false))
        }
        "mobile_read_logs" => {
            let Some(device_id) = args.get("device_id").and_then(|v| v.as_str()) else {
                return Some(Err(("Missing required parameter 'device_id'.".to_string(), false)));
            };
            let app_id = args.get("app_id").and_then(|v| v.as_str());
            let pid = match parse_optional_pid(args) {
                Ok(p) => p,
                Err(e) => return Some(Err((e, false))),
            };
            let tag = args.get("tag").and_then(|v| v.as_str());
            let min_level = args.get("min_level").and_then(|v| v.as_str());
            let limit = args.get("limit").and_then(|v| v.as_u64()).map(|n| n as usize).or(Some(150));
            crate::mobile::read_logs(state, device_id, app_id, pid, tag, min_level, limit)
                .map(|mut entries| {
                    for e in &mut entries {
                        sanitize_mobile_log_for_mcp(e, cfg.redact_secrets, max_body.min(4096));
                    }
                    let n = entries.len();
                    (
                        sanitize_json_strings(serde_json::json!({
                            "deviceId": device_id,
                            "count": n,
                            "entries": entries,
                        })),
                        format!("read {n} logcat entr{}", if n == 1 { "y" } else { "ies" }),
                    )
                })
                .map_err(|e| (e, false))
        }
        "mobile_list_system_images" => {
            let images = crate::mobile::android::avd::list_installed_system_images();
            let n = images.len();
            Ok((
                sanitize_json_strings(serde_json::json!({ "count": n, "images": images })),
                format!("listed {n} installed system image(s)"),
            ))
        }
        "mobile_create_avd" => {
            let Some(name) = args.get("name").and_then(|v| v.as_str()) else {
                return Some(Err(("Missing required parameter 'name'.".to_string(), false)));
            };
            let Some(image_id) = args.get("image_id").and_then(|v| v.as_str()) else {
                return Some(Err(("Missing required parameter 'image_id'.".to_string(), false)));
            };
            let req = crate::mobile::types::MobileCreateAvdRequest {
                name: name.to_string(),
                image_id: image_id.to_string(),
                profile_id: args.get("profile_id").and_then(|v| v.as_str()).unwrap_or("pixel_8").to_string(),
                ram_mb: args.get("ram_mb").and_then(|v| v.as_u64()).and_then(|n| u32::try_from(n).ok()),
                data_partition_gb: args.get("data_partition_gb").and_then(|v| v.as_u64()).and_then(|n| u32::try_from(n).ok()),
                cpu_cores: args.get("cpu_cores").and_then(|v| v.as_u64()).and_then(|n| u32::try_from(n).ok()),
                launch_after_create: args.get("launch_after_create").and_then(|v| v.as_bool()).unwrap_or(false),
            };
            crate::mobile::create_avd(state, &req)
                .map(|r| {
                    let sum = format!("created AVD {} (launched={})", r.avd_name, r.launched);
                    (sanitize_json_strings(serde_json::to_value(r).unwrap_or_default()), sum)
                })
                .map_err(|e| (e, false))
        }
        "mobile_delete_avd" => {
            let Some(avd_name) = args.get("avd_name").and_then(|v| v.as_str()) else {
                return Some(Err(("Missing required parameter 'avd_name'.".to_string(), false)));
            };
            crate::mobile::delete_avd(state, avd_name)
                .map(|()| {
                    (
                        serde_json::json!({ "deleted": true, "avdName": avd_name }),
                        format!("deleted AVD {avd_name}"),
                    )
                })
                .map_err(|e| (e, false))
        }
        "mobile_manage_capture" => {
            let action = args
                .get("action")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            match action.as_str() {
                "status" => {
                    let snap = crate::mobile::get_snapshot(state);
                    Ok((
                        sanitize_json_strings(serde_json::json!({
                            "captureSession": snap.capture_session,
                            "firewall": snap.firewall,
                        })),
                        "returned mobile capture status".to_string(),
                    ))
                }
                "start" => {
                    let Some(device_id) = args.get("device_id").and_then(|v| v.as_str()) else {
                        return Some(Err(("Missing required parameter 'device_id' for start.".to_string(), false)));
                    };
                    let quic = args.get("quic_fallback").and_then(|v| v.as_bool());
                    let v6 = args.get("ipv6_tcp_block").and_then(|v| v.as_bool());
                    crate::mobile::start_managed_capture(state, device_id, quic, v6)
                        .map(|s| {
                            let sum = format!("started capture on {} ({})", s.device_id, s.state);
                            (sanitize_json_strings(serde_json::to_value(s).unwrap_or_default()), sum)
                        })
                        .map_err(|e| (e, false))
                }
                "stop" => {
                    let device_id = args.get("device_id").and_then(|v| v.as_str());
                    crate::mobile::stop_managed_capture(state, device_id)
                        .map(|s| {
                            (
                                sanitize_json_strings(serde_json::json!({ "stopped": true, "captureSession": s })),
                                "stopped mobile capture".to_string(),
                            )
                        })
                        .map_err(|e| (e, false))
                }
                "set_firewall" => {
                    let Some(device_id) = args.get("device_id").and_then(|v| v.as_str()) else {
                        return Some(Err(("Missing required parameter 'device_id' for set_firewall.".to_string(), false)));
                    };
                    let quic = args.get("quic_fallback").and_then(|v| v.as_bool()).unwrap_or(true);
                    let v6 = args.get("ipv6_tcp_block").and_then(|v| v.as_bool()).unwrap_or(true);
                    crate::mobile::set_firewall_policy(state, device_id, quic, v6)
                        .map(|fw| {
                            let sum = format!("updated firewall on {device_id} (verified={})", fw.verified);
                            (sanitize_json_strings(serde_json::to_value(fw).unwrap_or_default()), sum)
                        })
                        .map_err(|e| (e, false))
                }
                _ => Err((
                    "Unsupported action for mobile_manage_capture. Expected start | stop | status | set_firewall.".to_string(),
                    false,
                )),
            }
        }
        "mobile_ui_interact" => {
            let Some(device_id) = args.get("device_id").and_then(|v| v.as_str()) else {
                return Some(Err(("Missing required parameter 'device_id'.".to_string(), false)));
            };
            let Some(action) = args.get("action").and_then(|v| v.as_str()) else {
                return Some(Err(("Missing required parameter 'action'.".to_string(), false)));
            };
            let req = MobileUiInteractRequest {
                device_id: device_id.to_string(),
                action: action.to_string(),
                x: args.get("x").and_then(|v| v.as_i64()).map(|n| n as i32),
                y: args.get("y").and_then(|v| v.as_i64()).map(|n| n as i32),
                x2: args.get("x2").and_then(|v| v.as_i64()).map(|n| n as i32),
                y2: args.get("y2").and_then(|v| v.as_i64()).map(|n| n as i32),
                duration_ms: args.get("duration_ms").and_then(|v| v.as_u64()).map(|n| n as u32),
                text: args.get("text").and_then(|v| v.as_str()).map(|s| s.to_string()),
                keyevent: args.get("keyevent").and_then(|v| v.as_str()).map(|s| s.to_string()),
            };
            crate::mobile::ui_interact(state, &req)
                .map(|mut r| {
                    r.output = truncate_str(&r.output, max_body);
                    let sum = format!("ui {} on {}", r.action, r.device_id);
                    (sanitize_json_strings(serde_json::to_value(r).unwrap_or_default()), sum)
                })
                .map_err(|e| (e, false))
        }
        "mobile_list_symbols" => {
            let Some(device_id) = args.get("device_id").and_then(|v| v.as_str()) else {
                return Some(Err(("Missing required parameter 'device_id'.".to_string(), false)));
            };
            let app_id = args.get("app_id").and_then(|v| v.as_str());
            let pid = args.get("pid").and_then(|v| v.as_u64()).map(|n| n as u32);
            let filter = args.get("filter").and_then(|v| v.as_str());
            let source = args.get("source").and_then(|v| v.as_str());
            let limit = args.get("limit").and_then(|v| v.as_u64()).map(|n| n as usize);
            crate::mobile::list_symbols(state, device_id, app_id, pid, filter, source, limit)
                .map(|r| {
                    let sum = format!("listed {} symbol(s) via {}", r.items.len(), r.source);
                    (sanitize_json_strings(serde_json::to_value(r).unwrap_or_default()), sum)
                })
                .map_err(|e| (e, false))
        }
        "mobile_list_probes" => {
            let probes = state.mobile.list_probes();
            let n = probes.len();
            Ok((
                sanitize_json_strings(serde_json::json!({
                    "count": n,
                    "probes": probes,
                })),
                format!("listed {n} probe(s)"),
            ))
        }
        "mobile_manage_probe" => {
            let action = args
                .get("action")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            match action.as_str() {
                "clear_events" => {
                    let cleared = state.mobile.clear_events();
                    Ok((
                        serde_json::json!({ "cleared": cleared }),
                        format!("cleared {cleared} mobile event(s)"),
                    ))
                }
                "detach" => {
                    let Some(probe_id) = args.get("probe_id").and_then(|v| v.as_str()) else {
                        return Some(Err(("Missing required parameter 'probe_id' for detach.".to_string(), false)));
                    };
                    state
                        .mobile
                        .detach_probe(probe_id)
                        .map(|dto| {
                            let sum = format!("detached {}", dto.id);
                            (sanitize_json_strings(serde_json::to_value(dto).unwrap_or_default()), sum)
                        })
                        .map_err(|e| (e, false))
                }
                "attach" => {
                    let Some(device_id) = args.get("device_id").and_then(|v| v.as_str()) else {
                        return Some(Err(("Missing required parameter 'device_id' for attach.".to_string(), false)));
                    };
                    let probe_type = match parse_probe_type(args.get("probe_type").and_then(|v| v.as_str())) {
                        Ok(pt) => pt,
                        Err(e) => return Some(Err((e, false))),
                    };
                    let symbols: Vec<String> = args
                        .get("symbols")
                        .and_then(|v| v.as_array())
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                                .collect()
                        })
                        .unwrap_or_default();
                    let categories: Vec<String> = args
                        .get("categories")
                        .and_then(|v| v.as_array())
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                                .collect()
                        })
                        .unwrap_or_default();
                    let parsed_pid = match parse_optional_pid(args) {
                        Ok(p) => p,
                        Err(e) => return Some(Err((e, false))),
                    };
                    let spec = DeclarativeProbeSpec {
                        device_id: device_id.to_string(),
                        app_id: args.get("app_id").and_then(|v| v.as_str()).map(|s| s.to_string()),
                        pid: parsed_pid,
                        backend: parse_backend(args.get("backend").and_then(|v| v.as_str())),
                        probe_type,
                        class_filter: args.get("class_filter").and_then(|v| v.as_str()).map(|s| s.to_string()),
                        module_filter: args.get("module_filter").and_then(|v| v.as_str()).map(|s| s.to_string()),
                        capture_mode: args.get("capture_mode").and_then(|v| v.as_str()).map(|s| s.to_string()),
                        symbols,
                        categories,
                        return_override: args
                            .get("return_override")
                            .and_then(|v| v.as_str())
                            .map(|s| s.to_string()),
                        max_bytes_per_event: args
                            .get("max_bytes_per_event")
                            .and_then(|v| v.as_u64())
                            .map(|n| n as usize)
                            .unwrap_or(crate::mobile::types::DEFAULT_PROBE_MAX_BYTES),
                        rate_limit_per_sec: args
                            .get("rate_limit_per_sec")
                            .and_then(|v| v.as_u64())
                            .map(|n| n as u32)
                            .unwrap_or(crate::mobile::types::DEFAULT_PROBE_RATE_LIMIT),
                        capture_backtrace: args
                            .get("capture_backtrace")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(true),
                        correlate_with_proxy: args
                            .get("correlate_with_proxy")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(true),
                    };
                    crate::mobile::attach_probe(state, &spec)
                        .map(|dto| {
                            let sum = format!("attached {} ({})", dto.id, dto.backend.as_str());
                            (sanitize_json_strings(serde_json::to_value(dto).unwrap_or_default()), sum)
                        })
                        .map_err(|e| (e, false))
                }
                _ => Err((
                    "Unsupported action for mobile_manage_probe. Expected attach | detach | clear_events.".to_string(),
                    false,
                )),
            }
        }
        "mobile_query_events" => {
            if let Some(event_id) = args.get("event_id").and_then(|v| v.as_u64()) {
                match state.mobile.get_event(event_id) {
                    Some(mut ev) => {
                        sanitize_mobile_event_for_mcp(&mut ev, cfg.redact_secrets, max_body);
                        Ok((
                            sanitize_json_strings(serde_json::to_value(&ev).unwrap_or_default()),
                            format!("event #{event_id} ({})", ev.symbol),
                        ))
                    }
                    None => Err((format!("Mobile event #{event_id} not found."), false)),
                }
            } else {
                let query = MobileEventQuery {
                    device_id: args.get("device_id").and_then(|v| v.as_str()).map(|s| s.to_string()),
                    probe_id: args.get("probe_id").and_then(|v| v.as_str()).map(|s| s.to_string()),
                    app_id: args.get("app_id").and_then(|v| v.as_str()).map(|s| s.to_string()),
                    backend: args.get("backend").and_then(|v| v.as_str()).map(|s| s.to_string()),
                    symbol: args.get("symbol").and_then(|v| v.as_str()).map(|s| s.to_string()),
                    correlated_http_id: args.get("correlated_http_id").and_then(|v| v.as_u64()),
                    limit: args.get("limit").and_then(|v| v.as_u64()).map(|n| n as usize).or(Some(50)),
                };
                let mut events = state.mobile.query_events(&query);
                for ev in &mut events {
                    sanitize_mobile_event_for_mcp(ev, cfg.redact_secrets, max_body.min(2048));
                }
                let n = events.len();
                Ok((
                    sanitize_json_strings(serde_json::json!({
                        "count": n,
                        "events": events,
                    })),
                    format!("queried {n} mobile event(s)"),
                ))
            }
        }
        "mobile_debug_eval" => {
            let Some(device_id) = args.get("device_id").and_then(|v| v.as_str()) else {
                return Some(Err(("Missing required parameter 'device_id'.".to_string(), false)));
            };
            let Some(expression) = args.get("expression").and_then(|v| v.as_str()) else {
                return Some(Err(("Missing required parameter 'expression'.".to_string(), false)));
            };
            let pid = match parse_optional_pid(args) {
                Ok(p) => p,
                Err(e) => return Some(Err((e, false))),
            };
            let app_id = args.get("app_id").and_then(|v| v.as_str());
            crate::mobile::debug_eval(state, device_id, pid, app_id, expression)
                .map(|out| {
                    let clipped = truncate_str(&out, max_body);
                    (
                        sanitize_json_strings(serde_json::json!({
                            "deviceId": device_id,
                            "output": clipped,
                        })),
                        "evaluated LLDB expression".to_string(),
                    )
                })
                .map_err(|e| (e, false))
        }
        _ => return None,
    };
    Some(res)
}

fn redact_sensitive_text(input: &str) -> (String, bool) {
    let mut changed = false;
    let mut out = String::with_capacity(input.len());
    for line in input.split('\n') {
        let lower = line.trim_start().to_ascii_lowercase();
        let is_secret_header = lower.starts_with("authorization:")
            || lower.starts_with("cookie:")
            || lower.starts_with("set-cookie:")
            || lower.starts_with("proxy-authorization:")
            || lower.starts_with("x-api-key:");
        if is_secret_header {
            changed = true;
            if let Some((k, _)) = line.split_once(':') {
                out.push_str(k);
                out.push_str(": [REDACTED]");
            } else {
                out.push_str("[REDACTED]");
            }
        } else {
            let (scrubbed, line_changed) = redact_query_and_bearer(line);
            if line_changed {
                changed = true;
            }
            out.push_str(&scrubbed);
        }
        out.push('\n');
    }
    if !input.ends_with('\n') && out.ends_with('\n') {
        out.pop();
    }
    (out, changed)
}

fn redact_query_and_bearer(line: &str) -> (String, bool) {
    let mut result = line.to_string();
    let mut changed = false;
    let lower = result.to_ascii_lowercase();
    if let Some(pos) = lower.find("bearer ") {
        let start = pos + 7;
        let end = result[start..]
            .find(|c: char| c.is_whitespace() || matches!(c, '&' | '"' | '\'' | ';' | ','))
            .map(|rel| start + rel)
            .unwrap_or(result.len());
        if end > start {
            result.replace_range(start..end, "[REDACTED]");
            changed = true;
        }
    }
    for key in ["access_token=", "api_key=", "token=", "secret=", "password="] {
        loop {
            let l = result.to_ascii_lowercase();
            let Some(pos) = l.find(key) else { break };
            let start = pos + key.len();
            if result[start..].starts_with("[REDACTED]") {
                break;
            }
            let end = result[start..]
                .find(|c: char| matches!(c, '&' | ' ' | '\r' | '\n' | '"' | '\'' | ';'))
                .map(|rel| start + rel)
                .unwrap_or(result.len());
            if end <= start {
                break;
            }
            result.replace_range(start..end, "[REDACTED]");
            changed = true;
        }
    }
    (result, changed)
}

fn redact_json_value(v: &mut serde_json::Value) -> bool {
    match v {
        serde_json::Value::String(s) => {
            let (red, changed) = redact_sensitive_text(s);
            if changed {
                *s = red;
            }
            changed
        }
        serde_json::Value::Array(arr) => {
            let mut any = false;
            for item in arr {
                if redact_json_value(item) {
                    any = true;
                }
            }
            any
        }
        serde_json::Value::Object(map) => {
            let mut any = false;
            for (k, val) in map.iter_mut() {
                let kl = k.to_ascii_lowercase();
                if matches!(kl.as_str(), "authorization" | "cookie" | "set-cookie" | "token" | "access_token" | "password" | "secret" | "api_key") {
                    *val = serde_json::Value::String("[REDACTED]".to_string());
                    any = true;
                } else if redact_json_value(val) {
                    any = true;
                }
            }
            any
        }
        _ => false,
    }
}

fn sanitize_mobile_event_for_mcp(
    ev: &mut crate::mobile::types::RuntimeProbeEventDto,
    redact_secrets: bool,
    max_body: usize,
) {
    let mut secret_seen = false;
    if let Some(ref p) = ev.payload_utf8 {
        let clipped = truncate_str(p, max_body);
        if redact_secrets {
            let (red, changed) = redact_sensitive_text(&clipped);
            secret_seen |= changed;
            ev.payload_utf8 = Some(red);
        } else {
            ev.payload_utf8 = Some(clipped);
        }
    }
    if redact_secrets {
        let (sum_red, sum_changed) = redact_sensitive_text(&ev.summary);
        secret_seen |= sum_changed;
        ev.summary = sum_red;
        if let Some(ref mut args_val) = ev.args_json {
            secret_seen |= redact_json_value(args_val);
        }
        if secret_seen && ev.payload_hex.is_some() {
            ev.payload_hex = Some("[REDACTED_HEX]".to_string());
        }
    }
}

fn sanitize_mobile_log_for_mcp(
    e: &mut crate::mobile::types::MobileLogEntryDto,
    redact_secrets: bool,
    max_body: usize,
) {
    e.message = truncate_str(&e.message, max_body);
    e.raw = truncate_str(&e.raw, max_body);
    if redact_secrets {
        e.message = redact_sensitive_text(&e.message).0;
        e.raw = redact_sensitive_text(&e.raw).0;
    }
}
