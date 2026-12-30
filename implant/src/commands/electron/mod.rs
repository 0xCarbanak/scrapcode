//! Electron application abuse for trusted-process execution and persistence.
//!
//! Modern corporate endpoints run multiple Electron apps (Teams, Slack, VS Code,
//! Discord). These are high-value targets for red teams because:
//!
//! 1. Network traffic from Teams.exe or Slack.exe to external endpoints is NORMAL
//! 2. The binaries are code-signed by Microsoft/Slack/etc.
//! 3. They install to user-writable paths (no admin needed)
//! 4. ASAR archives are unsigned — we can inject code
//! 5. ELECTRON_RUN_AS_NODE turns them into a Node.js interpreter
//!
//! Two techniques implemented:
//! - `scan()` — find Electron apps on the system
//! - `run_as_node()` — execute JS payload through a trusted Electron binary
//! - `inject_asar()` — inject persistence into an app's ASAR archive

pub mod scan;
pub mod run_as_node;
pub mod asar_inject;
