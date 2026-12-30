use sha2::{Sha256, Digest};

pub struct ClickOnceConfig {
    pub app_name: String,
    pub publisher: String,
    pub version: String,
}

pub fn package_clickonce(
    output_dir: &str,
    config: &ClickOnceConfig,
    loader_exe: &[u8],
) -> Result<(), String> {
    let safe_name = config.app_name.replace(' ', ".");

    let app_files_dir = format!(
        "{}/Application Files/{}_{}/",
        output_dir,
        safe_name,
        config.version.replace('.', "_")
    );
    std::fs::create_dir_all(&app_files_dir)
        .map_err(|e| format!("can't create output dirs: {e}"))?;

    // Write the loader EXE with .deploy extension
    let deploy_name = format!("{safe_name}.exe.deploy");
    let deploy_path = format!("{app_files_dir}{deploy_name}");
    std::fs::write(&deploy_path, loader_exe)
        .map_err(|e| format!("can't write deploy file: {e}"))?;

    let exe_hash = sha256_base64(loader_exe);
    let exe_size = loader_exe.len();

    // Generate application manifest
    let app_manifest = generate_application_manifest(config, &safe_name, &exe_hash, exe_size);
    let manifest_path = format!("{app_files_dir}{safe_name}.exe.manifest");
    std::fs::write(&manifest_path, &app_manifest)
        .map_err(|e| format!("can't write app manifest: {e}"))?;

    let manifest_hash = sha256_base64(app_manifest.as_bytes());
    let manifest_size = app_manifest.len();

    // Generate deployment manifest
    let deploy_manifest = generate_deployment_manifest(
        config,
        &safe_name,
        &manifest_hash,
        manifest_size,
    );
    let deploy_manifest_path = format!("{output_dir}/{safe_name}.application");
    std::fs::write(&deploy_manifest_path, &deploy_manifest)
        .map_err(|e| format!("can't write deployment manifest: {e}"))?;

    Ok(())
}

fn generate_application_manifest(
    config: &ClickOnceConfig,
    safe_name: &str,
    exe_hash: &str,
    exe_size: usize,
) -> String {
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<asmv1:assembly xsi:schemaLocation="urn:schemas-microsoft-com:asm.v1 assembly.adaptive.xsd" manifestVersion="1.0" xmlns:asmv1="urn:schemas-microsoft-com:asm.v1" xmlns="urn:schemas-microsoft-com:asm.v2" xmlns:asmv2="urn:schemas-microsoft-com:asm.v2" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:co.v1="urn:schemas-microsoft-com:clickonce.v1" xmlns:dsig="http://www.w3.org/2000/09/xmldsig#" xmlns:co.v2="urn:schemas-microsoft-com:clickonce.v2">
  <asmv1:assemblyIdentity name="{safe_name}.exe" version="{version}" language="neutral" processorArchitecture="msil" type="win32" />
  <application />
  <entryPoint>
    <assemblyIdentity name="{safe_name}" version="{version}" language="neutral" processorArchitecture="msil" />
    <commandLine file="{safe_name}.exe" parameters="" />
  </entryPoint>
  <trustInfo>
    <security>
      <applicationRequestMinimum>
        <PermissionSet Unrestricted="true" ID="Custom" SameSite="site" />
        <defaultAssemblyRequest permissionSetReference="Custom" />
      </applicationRequestMinimum>
      <requestedPrivileges xmlns="urn:schemas-microsoft-com:asm.v3">
        <requestedExecutionLevel level="asInvoker" uiAccess="false" />
      </requestedPrivileges>
    </security>
  </trustInfo>
  <dependency>
    <dependentOS>
      <osVersionInfo>
        <os majorVersion="4" minorVersion="10" buildNumber="0" servicePackMajor="0" />
      </osVersionInfo>
    </dependentOS>
  </dependency>
  <dependency>
    <dependentAssembly dependencyType="preRequisite" allowDelayedBinding="true">
      <assemblyIdentity name="Microsoft.Windows.CommonLanguageRuntime" version="4.0.30319.0" />
    </dependentAssembly>
  </dependency>
  <dependency>
    <dependentAssembly dependencyType="install" allowDelayedBinding="true" codebase="{safe_name}.exe.deploy" size="{exe_size}">
      <assemblyIdentity name="{safe_name}" version="{version}" language="neutral" processorArchitecture="msil" />
      <hash>
        <dsig:Transforms>
          <dsig:Transform Algorithm="urn:schemas-microsoft-com:HashTransforms.Identity" />
        </dsig:Transforms>
        <dsig:DigestMethod Algorithm="http://www.w3.org/2000/09/xmldsig#sha256" />
        <dsig:DigestValue>{exe_hash}</dsig:DigestValue>
      </hash>
    </dependentAssembly>
  </dependency>
  <compatibleFrameworks xmlns="urn:schemas-microsoft-com:clickonce.v2">
    <framework targetVersion="4.8" profile="Full" supportedRuntime="4.0.30319" />
    <framework targetVersion="4.8" profile="Client" supportedRuntime="4.0.30319" />
  </compatibleFrameworks>
</asmv1:assembly>"#,
        version = config.version,
        safe_name = safe_name,
        exe_size = exe_size,
        exe_hash = exe_hash,
    )
}

fn generate_deployment_manifest(
    config: &ClickOnceConfig,
    safe_name: &str,
    manifest_hash: &str,
    manifest_size: usize,
) -> String {
    let version_underscored = config.version.replace('.', "_");
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<asmv1:assembly xsi:schemaLocation="urn:schemas-microsoft-com:asm.v1 assembly.adaptive.xsd" manifestVersion="1.0" xmlns:asmv1="urn:schemas-microsoft-com:asm.v1" xmlns="urn:schemas-microsoft-com:asm.v2" xmlns:asmv2="urn:schemas-microsoft-com:asm.v2" xmlns:xrml="urn:mpeg:mpeg21:2003:01-REL-R-NS" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:dsig="http://www.w3.org/2000/09/xmldsig#" xmlns:co.v1="urn:schemas-microsoft-com:clickonce.v1" xmlns:co.v2="urn:schemas-microsoft-com:clickonce.v2">
  <assemblyIdentity name="{safe_name}.application" version="{version}" publicKeyToken="0000000000000000" language="neutral" processorArchitecture="msil" xmlns="urn:schemas-microsoft-com:asm.v1" />
  <description asmv2:publisher="{publisher}" asmv2:product="{app_name}" xmlns="urn:schemas-microsoft-com:asm.v1" />
  <deployment install="false" mapFileExtensions="true" />
  <compatibleFrameworks xmlns="urn:schemas-microsoft-com:clickonce.v2">
    <framework targetVersion="4.8" profile="Full" supportedRuntime="4.0.30319" />
  </compatibleFrameworks>
  <dependency>
    <dependentAssembly dependencyType="install" codebase="Application Files\{safe_name}_{version_under}\{safe_name}.exe.manifest" size="{manifest_size}">
      <assemblyIdentity name="{safe_name}.exe" version="{version}" publicKeyToken="0000000000000000" language="neutral" processorArchitecture="msil" type="win32" />
      <hash>
        <dsig:Transforms>
          <dsig:Transform Algorithm="urn:schemas-microsoft-com:HashTransforms.Identity" />
        </dsig:Transforms>
        <dsig:DigestMethod Algorithm="http://www.w3.org/2000/09/xmldsig#sha256" />
        <dsig:DigestValue>{manifest_hash}</dsig:DigestValue>
      </hash>
    </dependentAssembly>
  </dependency>
</asmv1:assembly>"#,
        version = config.version,
        safe_name = safe_name,
        publisher = config.publisher,
        app_name = config.app_name,
        version_under = version_underscored,
        manifest_size = manifest_size,
        manifest_hash = manifest_hash,
    )
}

fn sha256_base64(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let hash = hasher.finalize();
    base64_encode(&hash)
}

fn base64_encode(data: &[u8]) -> String {
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut result = String::new();
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        result.push(CHARS[((triple >> 18) & 0x3F) as usize] as char);
        result.push(CHARS[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            result.push(CHARS[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            result.push('=');
        }
        if chunk.len() > 2 {
            result.push(CHARS[(triple & 0x3F) as usize] as char);
        } else {
            result.push('=');
        }
    }
    result
}
