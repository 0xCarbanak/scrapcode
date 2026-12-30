mod cli;
mod listener;
mod session;

use shared::crypto::CryptoCtx;
use shared::profile::MalleableProfile;
use std::sync::Arc;
use tokio::sync::RwLock;

pub struct AppState {
    pub crypto: CryptoCtx,
    pub sessions: RwLock<session::SessionStore>,
    pub reg_tokens: Vec<String>,
    pub profile: MalleableProfile,
    /// Path to TLS cert PEM file (None = self-signed)
    pub tls_cert: Option<String>,
    /// Path to TLS key PEM file
    pub tls_key: Option<String>,
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_target(false)
        .init();

    println!(
        r#"
  ██████╗██████╗  █████╗ ██████╗ ██╗     ███████╗
 ██╔════╝██╔══██╗██╔══██╗██╔══██╗██║     ██╔════╝
 ██║     ██████╔╝███████║██║  ██║██║     █████╗
 ██║     ██╔══██╗██╔══██║██║  ██║██║     ██╔══╝
 ╚██████╗██║  ██║██║  ██║██████╔╝███████╗███████╗
  ╚═════╝╚═╝  ╚═╝╚═╝  ╚═╝╚═════╝ ╚══════╝╚══════╝
         stage-1 C2  •  v0.2.0
"#
    );

    // PSK — runtime env overrides baked-in, falls back to auto-generate
    let key_hex = std::env::var("C2_KEY")
        .ok()
        .or_else(|| option_env!("C2_KEY").map(|s| s.to_string()));

    let (key, key_hex_str) = match key_hex {
        Some(hex) => {
            let k = CryptoCtx::key_from_hex(&hex).expect("C2_KEY must be 64 hex chars");
            (k, hex)
        }
        None => {
            let (k, hex) = CryptoCtx::generate_key();
            (k, hex)
        }
    };

    // Registration tokens — runtime overrides baked-in
    let token_str = std::env::var("C2_REG_TOKENS")
        .ok()
        .or_else(|| option_env!("C2_REG_TOKENS").map(|s| s.to_string()));

    let reg_tokens: Vec<String> = token_str
        .map(|s| s.split(',').map(|t| t.trim().to_string()).filter(|t| !t.is_empty()).collect())
        .unwrap_or_default();

    if reg_tokens.is_empty() {
        println!("[!] Open mode — any implant can register");
    } else {
        println!("[*] {} registration token(s) loaded", reg_tokens.len());
    }

    // Malleable profile — runtime overrides baked-in
    let profile: MalleableProfile = if let Ok(p) = std::env::var("C2_PROFILE") {
        MalleableProfile::by_name(&p)
            .or_else(|| MalleableProfile::from_file(&p).ok())
            .unwrap_or_default()
    } else if let Some(json) = option_env!("C2_PROFILE_DATA") {
        serde_json::from_str(json).unwrap_or_default()
    } else {
        MalleableProfile::default()
    };

    // TLS cert/key — runtime only (paths are deployment-specific)
    let tls_cert = std::env::var("C2_TLS_CERT").ok();
    let tls_key = std::env::var("C2_TLS_KEY").ok();

    if tls_cert.is_some() && tls_key.is_some() {
        println!("[*] TLS: custom cert/key");
    } else {
        println!("[*] TLS: self-signed");
    }

    let state = Arc::new(AppState {
        crypto: CryptoCtx::new(&key),
        sessions: RwLock::new(session::SessionStore::new()),
        reg_tokens,
        profile,
        tls_cert,
        tls_key,
    });

    // Listen address — runtime overrides baked-in
    let listen_addr = std::env::var("C2_LISTEN")
        .ok()
        .or_else(|| option_env!("C2_LISTEN").map(|s| s.to_string()))
        .unwrap_or_else(|| "0.0.0.0:443".into());

    let headless = std::env::var("C2_HEADLESS").is_ok() || !atty::is(atty::Stream::Stdin);

    let listener_state = state.clone();
    let addr = listen_addr.clone();
    let listener_handle = tokio::spawn(async move {
        listener::start(listener_state, &addr).await;
    });

    // Determine the external URL for display
    let display_host = if listen_addr.starts_with("0.0.0.0") {
        format!("127.0.0.1:{}", listen_addr.split(':').last().unwrap_or("443"))
    } else {
        listen_addr.clone()
    };
    let base_url = format!("https://{display_host}");

    println!("[*] Listener starting on {listen_addr}");
    println!("[*] Profile: {} — beacon path: {}", state.profile.name, state.profile.beacon_uri);
    println!();
    println!("  ┌─────────────────────────────────────────────────────");
    println!("  │ PSK:        {key_hex_str}");
    println!("  │ Dashboard:  {base_url}/admin/dashboard");
    println!("  │ Profile:    {}", state.profile.name);
    println!("  │");
    println!("  │ Builder command:");
    println!("  │   cargo run -p builder -- \\");
    println!("  │     --url {base_url} \\");
    println!("  │     --key {key_hex_str} \\");
    println!("  │     --profile {}", state.profile.name);
    println!("  └─────────────────────────────────────────────────────");
    println!();

    if headless {
        println!("[*] Running in headless mode (no interactive CLI)");
        println!();
        let _ = listener_handle.await;
    } else {
        cli::run(state).await;
    }
}
