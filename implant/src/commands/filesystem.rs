//! File system operations — all via Rust stdlib (which uses Win32 APIs internally).
//!
//! No shells involved. std::fs uses CreateFileW, ReadFile, WriteFile, FindFirstFileW etc.
//! These are completely benign filesystem APIs.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use std::fs;
use std::path::Path;

/// List directory contents with metadata.
pub fn list_dir(path: &str) -> (bool, String) {
    let path = Path::new(path);

    match fs::read_dir(path) {
        Ok(entries) => {
            let mut output = String::new();
            output.push_str(&format!("Directory: {}\n\n", path.display()));
            output.push_str(&format!(
                "{:<12} {:<10} {}\n",
                "Type", "Size", "Name"
            ));
            output.push_str(&"-".repeat(60));
            output.push('\n');

            for entry in entries.flatten() {
                let meta = entry.metadata();
                let file_type = match &meta {
                    Ok(m) if m.is_dir() => "<DIR>",
                    Ok(m) if m.is_symlink() => "<LINK>",
                    _ => "<FILE>",
                };
                let size = meta
                    .as_ref()
                    .map(|m| {
                        if m.is_dir() {
                            String::new()
                        } else {
                            format_size(m.len())
                        }
                    })
                    .unwrap_or_default();
                let name = entry.file_name().to_string_lossy().into_owned();

                output.push_str(&format!("{:<12} {:<10} {}\n", file_type, size, name));
            }

            (true, output)
        }
        Err(e) => (false, format!("Failed to list {}: {e}", path.display())),
    }
}

/// Download (read) a file from target and return its contents as base64.
pub fn download(path: &str) -> (bool, String) {
    match fs::read(path) {
        Ok(data) => {
            let b64 = B64.encode(&data);
            (true, format!("FILE:{}:{}:{}", path, data.len(), b64))
        }
        Err(e) => (false, format!("Failed to read {path}: {e}")),
    }
}

/// Upload (write) base64-encoded data to a file on target.
pub fn upload(path: &str, b64_data: &str) -> (bool, String) {
    match B64.decode(b64_data) {
        Ok(data) => {
            // Ensure parent directory exists
            if let Some(parent) = Path::new(path).parent() {
                let _ = fs::create_dir_all(parent);
            }

            match fs::write(path, &data) {
                Ok(_) => (true, format!("Wrote {} bytes to {path}", data.len())),
                Err(e) => (false, format!("Failed to write {path}: {e}")),
            }
        }
        Err(e) => (false, format!("Invalid base64 data: {e}")),
    }
}

fn format_size(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes}B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1}KB", bytes as f64 / 1024.0)
    } else if bytes < 1024 * 1024 * 1024 {
        format!("{:.1}MB", bytes as f64 / (1024.0 * 1024.0))
    } else {
        format!("{:.1}GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    }
}
