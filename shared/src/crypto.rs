use aes_gcm::{
    aead::{Aead, KeyInit, OsRng},
    Aes256Gcm, Nonce,
};
use rand::RngCore;

/// AES-256-GCM encryption layer for all C2 traffic.
/// Every message between implant and server is encrypted with a pre-shared key.
/// The nonce is prepended to the ciphertext (12 bytes).
pub struct CryptoCtx {
    cipher: Aes256Gcm,
}

impl CryptoCtx {
    /// Create context from a 32-byte pre-shared key.
    pub fn new(key: &[u8; 32]) -> Self {
        let cipher = Aes256Gcm::new_from_slice(key).expect("valid key length");
        Self { cipher }
    }

    /// Generate a random 32-byte key and return it hex-encoded.
    pub fn generate_key() -> ([u8; 32], String) {
        let mut key = [0u8; 32];
        OsRng.fill_bytes(&mut key);
        let hex = hex_encode(&key);
        (key, hex)
    }

    /// Parse a hex-encoded key back into bytes.
    pub fn key_from_hex(hex: &str) -> Result<[u8; 32], String> {
        let bytes = hex_decode(hex).map_err(|e| format!("bad hex key: {e}"))?;
        bytes
            .try_into()
            .map_err(|_| "key must be exactly 32 bytes (64 hex chars)".into())
    }

    /// Encrypt plaintext. Returns nonce (12 bytes) || ciphertext.
    pub fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>, String> {
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = self
            .cipher
            .encrypt(nonce, plaintext)
            .map_err(|e| format!("encrypt failed: {e}"))?;

        let mut out = Vec::with_capacity(12 + ciphertext.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    /// Decrypt nonce || ciphertext back to plaintext.
    pub fn decrypt(&self, data: &[u8]) -> Result<Vec<u8>, String> {
        if data.len() < 12 {
            return Err("ciphertext too short".into());
        }
        let (nonce_bytes, ciphertext) = data.split_at(12);
        let nonce = Nonce::from_slice(nonce_bytes);

        self.cipher
            .decrypt(nonce, ciphertext)
            .map_err(|e| format!("decrypt failed: {e}"))
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode(hex: &str) -> Result<Vec<u8>, String> {
    if hex.len() % 2 != 0 {
        return Err("odd-length hex string".into());
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let (key, hex) = CryptoCtx::generate_key();
        let ctx = CryptoCtx::new(&key);
        let msg = b"beacon check-in";
        let enc = ctx.encrypt(msg).unwrap();
        let dec = ctx.decrypt(&enc).unwrap();
        assert_eq!(dec, msg);

        // Also verify hex round-trip
        let key2 = CryptoCtx::key_from_hex(&hex).unwrap();
        assert_eq!(key, key2);
    }
}
