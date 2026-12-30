use std::path::{Path, PathBuf};
use std::fs;

const ELECTRON_APPS: &[(&str, &str)] = &[
    ("Microsoft Teams", "Microsoft\\Teams"),
    ("Microsoft Teams (New)", "Packages\\MSTeams_*"),
    ("Slack", "slack"),
    ("Discord", "Discord"),
    ("VS Code", "Programs\\Microsoft VS Code"),
    ("VS Code Insiders", "Programs\\Microsoft VS Code Insiders"),
    ("Obsidian", "Obsidian"),
    ("Notion", "Notion"),
    ("Figma", "Figma"),
    ("Postman", "Postman"),
    ("1Password", "1Password"),
    ("Signal", "Programs\\signal-desktop"),
    ("Mattermost", "Programs\\mattermost-desktop"),
    ("Bitwarden", "Programs\\Bitwarden"),
];

pub struct ElectronApp {
    pub name: String,
    pub exe_path: PathBuf,
    pub asar_path: Option<PathBuf>,
    pub version_dir: PathBuf,
    pub user_writable: bool,
    pub run_as_node_possible: bool,
}

pub fn scan() -> (bool, String) {
    let apps = find_electron_apps();

    if apps.is_empty() {
        return (true, "none".into());
    }

    let mut output = String::new();
    output.push_str(&format!("{} found:\n\n", apps.len()));

    for app in &apps {
        output.push_str(&format!("  [{}]\n", app.name));
        output.push_str(&format!("    exe:  {}\n", app.exe_path.display()));
        if let Some(ref asar) = app.asar_path {
            output.push_str(&format!("    asar: {} (w)\n", asar.display()));
        }
        output.push_str(&format!("    rw:   {}\n", if app.user_writable { "Y" } else { "N" }));
        output.push_str(&format!("    ran:  {}\n", if app.run_as_node_possible { "Y" } else { "N" }));
        output.push('\n');
    }

    let w: Vec<_> = apps.iter().filter(|a| a.asar_path.is_some() && a.user_writable).collect();
    let r: Vec<_> = apps.iter().filter(|a| a.run_as_node_possible).collect();

    if !w.is_empty() {
        output.push_str("  [!] asar(w): ");
        output.push_str(&w.iter().map(|a| a.name.as_str()).collect::<Vec<_>>().join(", "));
        output.push('\n');
    }
    if !r.is_empty() {
        output.push_str("  [!] ran(y): ");
        output.push_str(&r.iter().map(|a| a.name.as_str()).collect::<Vec<_>>().join(", "));
        output.push('\n');
    }

    (true, output)
}

fn find_electron_apps() -> Vec<ElectronApp> {
    let mut apps = Vec::new();

    let local_app_data = match std::env::var("LOCALAPPDATA") {
        Ok(p) => PathBuf::from(p),
        Err(_) => return apps,
    };

    let program_files = std::env::var("PROGRAMFILES")
        .map(PathBuf::from)
        .unwrap_or_default();

    for (name, rel_path) in ELECTRON_APPS {
        let candidate = local_app_data.join(rel_path);
        if let Some(app) = check_electron_dir(&candidate, name) {
            apps.push(app);
            continue;
        }

        if !program_files.as_os_str().is_empty() {
            let candidate = program_files.join(rel_path);
            if let Some(app) = check_electron_dir(&candidate, name) {
                apps.push(app);
            }
        }
    }

    if let Ok(entries) = fs::read_dir(&local_app_data) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                let already = apps.iter().any(|a| a.version_dir.starts_with(&path));
                if already {
                    continue;
                }
                if let Some(app) = check_electron_dir(&path, &entry.file_name().to_string_lossy()) {
                    apps.push(app);
                }
            }
        }
    }

    apps
}

fn check_electron_dir(dir: &Path, name: &str) -> Option<ElectronApp> {
    if !dir.exists() {
        return None;
    }

    let version_dir = find_latest_version_dir(dir).unwrap_or_else(|| dir.to_path_buf());
    let exe = find_electron_exe(&version_dir)?;

    let resources = version_dir.join("resources");
    let asar_path = if resources.join("app.asar").exists() {
        Some(resources.join("app.asar"))
    } else if resources.join("electron.asar").exists() {
        Some(resources.join("electron.asar"))
    } else {
        None
    };

    let user_writable = is_user_writable(&version_dir);
    let run_as_node_possible = !is_run_as_node_fuse_enabled(&exe);

    Some(ElectronApp {
        name: name.to_string(),
        exe_path: exe,
        asar_path,
        version_dir,
        user_writable,
        run_as_node_possible,
    })
}

fn find_latest_version_dir(dir: &Path) -> Option<PathBuf> {
    let entries = fs::read_dir(dir).ok()?;
    let mut latest: Option<PathBuf> = None;

    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with("app-") && entry.path().is_dir() {
            match &latest {
                Some(prev) => {
                    if name.as_str() > prev.file_name().unwrap_or_default().to_string_lossy().as_ref() {
                        latest = Some(entry.path());
                    }
                }
                None => latest = Some(entry.path()),
            }
        }
    }

    latest
}

fn find_electron_exe(dir: &Path) -> Option<PathBuf> {
    let entries = fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().map(|e| e == "exe").unwrap_or(false) {
            let name = entry.file_name().to_string_lossy().to_lowercase();
            if name.contains("unins") || name.contains("update") || name.contains("crash") {
                continue;
            }
            return Some(path);
        }
    }
    None
}

fn is_run_as_node_fuse_enabled(exe_path: &Path) -> bool {
    let data = match fs::read(exe_path) {
        Ok(d) => d,
        Err(_) => return false,
    };

    let sentinel = b"dL7pKGdnNz796PbbjQWNKmHXBZzF2LC9";

    if let Some(pos) = data.windows(sentinel.len()).position(|w| w == sentinel) {
        let fuse_offset = pos + sentinel.len() + 2;
        if fuse_offset < data.len() {
            return data[fuse_offset] == 0x31;
        }
    }

    false
}

fn is_user_writable(dir: &Path) -> bool {
    let test_file = dir.join(".~dw.tmp");
    match fs::write(&test_file, b"test") {
        Ok(_) => {
            let _ = fs::remove_file(&test_file);
            true
        }
        Err(_) => false,
    }
}
