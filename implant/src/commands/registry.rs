//! Windows Registry queries via native APIs (RegOpenKeyExW, RegQueryValueExW).
//!
//! These are completely standard Win32 APIs — every installer, configuration tool,
//! and management agent uses them. No regedit.exe, no reg.exe.

use windows_sys::Win32::System::Registry::*;
use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;

/// Query a registry key and return its values.
pub fn query(hive: &str, path: &str, value_name: Option<&str>) -> (bool, String) {
    let hkey = match hive_to_key(hive) {
        Some(k) => k,
        None => return (false, format!("Unknown hive: {hive}. Use HKLM, HKCU, HKCR, HKU.")),
    };

    unsafe {
        let path_wide = to_wide(path);
        let mut key: HKEY = std::ptr::null_mut();

        let result = RegOpenKeyExW(
            hkey,
            path_wide.as_ptr(),
            0,
            KEY_READ,
            &mut key,
        );

        if result != 0 {
            return (false, format!("Failed to open {hive}\\{path} (error {result})"));
        }

        let output = if let Some(vname) = value_name {
            // Query specific value
            match read_value(key, vname) {
                Some(val) => format!("{vname} = {val}"),
                None => format!("Value '{vname}' not found"),
            }
        } else {
            // Enumerate all values under the key
            enumerate_values(key)
        };

        RegCloseKey(key);
        (true, output)
    }
}

/// Internal helper for reading a specific registry value (used by sitrep etc).
pub fn query_value_internal(hive: &str, path: &str, value_name: &str) -> Option<String> {
    let hkey = hive_to_key(hive)?;

    unsafe {
        let path_wide = to_wide(path);
        let mut key: HKEY = std::ptr::null_mut();

        if RegOpenKeyExW(hkey, path_wide.as_ptr(), 0, KEY_READ, &mut key) != 0 {
            return None;
        }

        let result = read_value(key, value_name);
        RegCloseKey(key);
        result
    }
}

unsafe fn read_value(key: HKEY, value_name: &str) -> Option<String> {
    let name_wide = to_wide(value_name);
    let mut value_type: u32 = 0;
    let mut data_size: u32 = 0;

    // First call to get size
    let result = RegQueryValueExW(
        key,
        name_wide.as_ptr(),
        std::ptr::null(),
        &mut value_type,
        std::ptr::null_mut(),
        &mut data_size,
    );

    if result != 0 || data_size == 0 {
        return None;
    }

    let mut data = vec![0u8; data_size as usize];
    let result = RegQueryValueExW(
        key,
        name_wide.as_ptr(),
        std::ptr::null(),
        &mut value_type,
        data.as_mut_ptr(),
        &mut data_size,
    );

    if result != 0 {
        return None;
    }

    Some(format_reg_value(value_type, &data))
}

unsafe fn enumerate_values(key: HKEY) -> String {
    let mut output = String::new();
    let mut index: u32 = 0;

    loop {
        let mut name_buf = [0u16; 256];
        let mut name_len = name_buf.len() as u32;
        let mut value_type: u32 = 0;
        let mut data = vec![0u8; 4096];
        let mut data_size = data.len() as u32;

        let result = RegEnumValueW(
            key,
            index,
            name_buf.as_mut_ptr(),
            &mut name_len,
            std::ptr::null(),
            &mut value_type,
            data.as_mut_ptr(),
            &mut data_size,
        );

        if result != 0 {
            break; // ERROR_NO_MORE_ITEMS or other error
        }

        let name = OsString::from_wide(&name_buf[..name_len as usize])
            .to_string_lossy()
            .into_owned();
        data.truncate(data_size as usize);
        let value = format_reg_value(value_type, &data);

        let type_str = reg_type_str(value_type);
        output.push_str(&format!("{name} ({type_str}) = {value}\n"));

        index += 1;
    }

    // Also enumerate subkeys
    let mut subkeys = String::new();
    index = 0;
    loop {
        let mut name_buf = [0u16; 256];
        let mut name_len = name_buf.len() as u32;

        let result = RegEnumKeyExW(
            key,
            index,
            name_buf.as_mut_ptr(),
            &mut name_len,
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        );

        if result != 0 {
            break;
        }

        let name = OsString::from_wide(&name_buf[..name_len as usize])
            .to_string_lossy()
            .into_owned();
        subkeys.push_str(&format!("  [subkey] {name}\n"));
        index += 1;
    }

    if !subkeys.is_empty() {
        output.push_str("\nSubkeys:\n");
        output.push_str(&subkeys);
    }

    if output.is_empty() {
        "(empty key)".into()
    } else {
        output
    }
}

fn format_reg_value(value_type: u32, data: &[u8]) -> String {
    match value_type {
        // REG_SZ or REG_EXPAND_SZ
        1 | 2 => {
            if data.len() >= 2 {
                let wide: Vec<u16> = data
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                // Trim null terminator
                let end = wide.iter().position(|&c| c == 0).unwrap_or(wide.len());
                OsString::from_wide(&wide[..end])
                    .to_string_lossy()
                    .into_owned()
            } else {
                "(empty)".into()
            }
        }
        // REG_DWORD
        4 => {
            if data.len() >= 4 {
                let val = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
                format!("0x{val:08X} ({val})")
            } else {
                "(bad dword)".into()
            }
        }
        // REG_QWORD
        11 => {
            if data.len() >= 8 {
                let val = u64::from_le_bytes([
                    data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7],
                ]);
                format!("0x{val:016X} ({val})")
            } else {
                "(bad qword)".into()
            }
        }
        // REG_BINARY
        3 => {
            let hex: Vec<String> = data.iter().take(64).map(|b| format!("{b:02x}")).collect();
            let suffix = if data.len() > 64 { "..." } else { "" };
            format!("[{}]{suffix}", hex.join(" "))
        }
        // REG_MULTI_SZ
        7 => {
            let wide: Vec<u16> = data
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            let s = OsString::from_wide(&wide).to_string_lossy().into_owned();
            s.trim_end_matches('\0')
                .replace('\0', " | ")
        }
        _ => {
            format!("(type {value_type}, {} bytes)", data.len())
        }
    }
}

fn reg_type_str(t: u32) -> &'static str {
    match t {
        0 => "REG_NONE",
        1 => "REG_SZ",
        2 => "REG_EXPAND_SZ",
        3 => "REG_BINARY",
        4 => "REG_DWORD",
        7 => "REG_MULTI_SZ",
        11 => "REG_QWORD",
        _ => "UNKNOWN",
    }
}

fn hive_to_key(hive: &str) -> Option<HKEY> {
    match hive.to_uppercase().as_str() {
        "HKLM" | "HKEY_LOCAL_MACHINE" => Some(HKEY_LOCAL_MACHINE),
        "HKCU" | "HKEY_CURRENT_USER" => Some(HKEY_CURRENT_USER),
        "HKCR" | "HKEY_CLASSES_ROOT" => Some(HKEY_CLASSES_ROOT),
        "HKU" | "HKEY_USERS" => Some(HKEY_USERS),
        _ => None,
    }
}

fn to_wide(s: &str) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}
