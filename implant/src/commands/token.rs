//! Token and privilege enumeration — whoami without whoami.exe.
//!
//! Uses OpenProcessToken + GetTokenInformation to enumerate:
//! - Current user SID → lookup to DOMAIN\user
//! - Token privileges (SeDebugPrivilege, SeImpersonatePrivilege, etc.)
//! - Group memberships (local admins, domain groups)
//!
//! All via standard Win32 security APIs. No whoami.exe, no net.exe.

use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Security::*;
use windows_sys::Win32::Security::Authorization::*;
use windows_sys::Win32::System::Threading::*;
use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;

/// Comprehensive token enumeration — the "whoami /all" equivalent.
pub fn whoami() -> (bool, String) {
    let mut output = String::new();

    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return (false, "Failed to open process token".into());
        }

        // ── User ─────────────────────────────────────────────────────
        output.push_str("=== USER ===\n");
        if let Some(user) = get_token_user(token) {
            output.push_str(&format!("{user}\n"));
        }

        // ── Integrity Level ──────────────────────────────────────────
        output.push_str("\n=== INTEGRITY ===\n");
        output.push_str(&format!("{}\n", get_integrity(token)));

        // ── Privileges ───────────────────────────────────────────────
        output.push_str("\n=== PRIVILEGES ===\n");
        let privs = get_privileges(token);
        for (name, enabled) in &privs {
            let status = if *enabled { "ENABLED" } else { "DISABLED" };
            output.push_str(&format!("  {name:<45} {status}\n"));
        }

        // ── Groups ───────────────────────────────────────────────────
        output.push_str("\n=== GROUPS ===\n");
        let groups = get_groups(token);
        for group in &groups {
            output.push_str(&format!("  {group}\n"));
        }

        // ── Interesting privilege check ──────────────────────────────
        output.push_str("\n=== ABUSE POTENTIAL ===\n");
        let interesting = [
            "SeDebugPrivilege",
            "SeImpersonatePrivilege",
            "SeAssignPrimaryTokenPrivilege",
            "SeTcbPrivilege",
            "SeBackupPrivilege",
            "SeRestorePrivilege",
            "SeLoadDriverPrivilege",
            "SeTakeOwnershipPrivilege",
        ];
        for (name, enabled) in &privs {
            if *enabled && interesting.iter().any(|&i| name.contains(i)) {
                output.push_str(&format!("  [!] {name} — exploitable for escalation\n"));
            }
        }

        CloseHandle(token);
    }

    (true, output)
}

unsafe fn get_token_user(token: HANDLE) -> Option<String> {
    let mut length: u32 = 0;
    GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut length);
    if length == 0 {
        return None;
    }

    let mut buffer = vec![0u8; length as usize];
    if GetTokenInformation(
        token,
        TokenUser,
        buffer.as_mut_ptr() as *mut _,
        length,
        &mut length,
    ) == 0
    {
        return None;
    }

    let token_user = &*(buffer.as_ptr() as *const TOKEN_USER);
    sid_to_name(token_user.User.Sid)
}

unsafe fn get_integrity(token: HANDLE) -> String {
    let mut length: u32 = 0;
    GetTokenInformation(token, TokenIntegrityLevel, std::ptr::null_mut(), 0, &mut length);
    if length == 0 {
        return "unknown".into();
    }

    let mut buffer = vec![0u8; length as usize];
    if GetTokenInformation(
        token,
        TokenIntegrityLevel,
        buffer.as_mut_ptr() as *mut _,
        length,
        &mut length,
    ) == 0
    {
        return "unknown".into();
    }

    let tml = &*(buffer.as_ptr() as *const TOKEN_MANDATORY_LABEL);
    let sid = tml.Label.Sid;
    let count = *GetSidSubAuthorityCount(sid);
    let rid = *GetSidSubAuthority(sid, (count - 1) as u32);

    match rid {
        0x0000..=0x0FFF => "Untrusted (0x0000)".into(),
        0x1000..=0x1FFF => "Low (0x1000)".into(),
        0x2000..=0x2FFF => "Medium (0x2000)".into(),
        0x3000..=0x3FFF => "Medium Plus (0x3000)".into(),
        0x4000..=0x4FFF => "High (0x4000) — Elevated".into(),
        _ => format!("System (0x{rid:04X})"),
    }
}

unsafe fn get_privileges(token: HANDLE) -> Vec<(String, bool)> {
    let mut length: u32 = 0;
    GetTokenInformation(token, TokenPrivileges, std::ptr::null_mut(), 0, &mut length);
    if length == 0 {
        return vec![];
    }

    let mut buffer = vec![0u8; length as usize];
    if GetTokenInformation(
        token,
        TokenPrivileges,
        buffer.as_mut_ptr() as *mut _,
        length,
        &mut length,
    ) == 0
    {
        return vec![];
    }

    let tp = &*(buffer.as_ptr() as *const TOKEN_PRIVILEGES);
    let privs = std::slice::from_raw_parts(tp.Privileges.as_ptr(), tp.PrivilegeCount as usize);

    let mut result = vec![];
    for priv_entry in privs {
        let mut name_buf = [0u16; 256];
        let mut name_len = name_buf.len() as u32;

        if LookupPrivilegeNameW(
            std::ptr::null(),
            &priv_entry.Luid,
            name_buf.as_mut_ptr(),
            &mut name_len,
        ) != 0
        {
            let name = OsString::from_wide(&name_buf[..name_len as usize])
                .to_string_lossy()
                .into_owned();
            // SE_PRIVILEGE_ENABLED = 0x00000002
            let enabled = (priv_entry.Attributes & 0x00000002) != 0;
            result.push((name, enabled));
        }
    }

    result
}

unsafe fn get_groups(token: HANDLE) -> Vec<String> {
    let mut length: u32 = 0;
    GetTokenInformation(token, TokenGroups, std::ptr::null_mut(), 0, &mut length);
    if length == 0 {
        return vec![];
    }

    let mut buffer = vec![0u8; length as usize];
    if GetTokenInformation(
        token,
        TokenGroups,
        buffer.as_mut_ptr() as *mut _,
        length,
        &mut length,
    ) == 0
    {
        return vec![];
    }

    let tg = &*(buffer.as_ptr() as *const TOKEN_GROUPS);
    let groups = std::slice::from_raw_parts(tg.Groups.as_ptr(), tg.GroupCount as usize);

    let mut result = vec![];
    for group in groups {
        if let Some(name) = sid_to_name(group.Sid) {
            result.push(name);
        }
    }

    result
}

unsafe fn sid_to_name(sid: *mut core::ffi::c_void) -> Option<String> {
    // PSID = *mut c_void in windows-sys
    let mut name_buf = [0u16; 256];
    let mut name_len = name_buf.len() as u32;
    let mut domain_buf = [0u16; 256];
    let mut domain_len = domain_buf.len() as u32;
    let mut sid_type: SID_NAME_USE = 0;

    if LookupAccountSidW(
        std::ptr::null(),
        sid,
        name_buf.as_mut_ptr(),
        &mut name_len,
        domain_buf.as_mut_ptr(),
        &mut domain_len,
        &mut sid_type,
    ) != 0
    {
        let name = OsString::from_wide(&name_buf[..name_len as usize])
            .to_string_lossy()
            .into_owned();
        let domain = OsString::from_wide(&domain_buf[..domain_len as usize])
            .to_string_lossy()
            .into_owned();

        if domain.is_empty() {
            Some(name)
        } else {
            Some(format!("{domain}\\{name}"))
        }
    } else {
        // Can't resolve — return SID string
        let mut sid_str: *mut u16 = std::ptr::null_mut();
        if ConvertSidToStringSidW(sid, &mut sid_str) != 0 {
            let len = (0..).take_while(|&i| *sid_str.add(i) != 0).count();
            let s = OsString::from_wide(std::slice::from_raw_parts(sid_str, len))
                .to_string_lossy()
                .into_owned();
            windows_sys::Win32::Foundation::LocalFree(sid_str as _);
            Some(s)
        } else {
            None
        }
    }
}
