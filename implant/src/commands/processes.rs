//! Process listing via CreateToolhelp32Snapshot.
//!
//! Why this API and not NtQuerySystemInformation?
//! - CreateToolhelp32Snapshot is used by thousands of legitimate apps (Task Manager,
//!   system utilities, installers). It's one of the most common Win32 calls.
//! - NtQuerySystemInformation with SystemProcessInformation class (5) is hooked
//!   by every EDR because malware loves it for its detailed output.
//! - The Toolhelp APIs eventually call NtQuerySystemInformation internally, but
//!   the call comes from kernel32.dll (not our code) with a clean call stack.

use shared::protocol::ProcessInfo;
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::System::Diagnostics::ToolHelp::*;
use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;

/// List all running processes with PID, PPID, and name.
pub fn list() -> (bool, String) {
    let procs = enumerate();
    if procs.is_empty() {
        return (false, "Failed to enumerate processes".into());
    }

    let mut output = String::new();
    output.push_str(&format!("{:<8} {:<8} {}\n", "PID", "PPID", "Name"));
    output.push_str(&"-".repeat(50));
    output.push('\n');

    for p in &procs {
        output.push_str(&format!("{:<8} {:<8} {}\n", p.pid, p.ppid, p.name));
    }

    output.push_str(&format!("\nTotal: {} processes", procs.len()));
    (true, output)
}

/// Enumerate processes using Toolhelp32.
pub fn enumerate() -> Vec<ProcessInfo> {
    let mut procs = vec![];

    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return procs;
        }

        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let name_len = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = OsString::from_wide(&entry.szExeFile[..name_len])
                    .to_string_lossy()
                    .into_owned();

                procs.push(ProcessInfo {
                    pid: entry.th32ProcessID,
                    ppid: entry.th32ParentProcessID,
                    name,
                    user: String::new(),
                });

                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }

        CloseHandle(snap);
    }

    procs
}
