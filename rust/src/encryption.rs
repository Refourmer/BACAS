// Verschlüsselungsmodul für sensible Daten
// Verwendet AES-GCM für zusätzliche Feldverschlüsselung

use aes_gcm::{
    aead::{Aead, AeadCore, KeyInit, OsRng},
    Aes256Gcm, Nonce,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Verschlüsselungsschlüssel für AES-GCM
/// Wird automatisch aus dem Speicher gelöscht (Zeroize)
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct EncryptionKey {
    key: Vec<u8>,
}

impl EncryptionKey {
    /// Erstellt einen neuen Verschlüsselungsschlüssel
    pub fn new() -> Self {
        // Generiere einen neuen Schlüssel
        let key = Aes256Gcm::generate_key(&mut OsRng);
        Self {
            key: key.as_slice().to_vec(),
        }
    }

    /// Erstellt einen Verschlüsselungsschlüssel aus einem Byte-Array
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() != 32 {
            return Err(format!("Schlüssel muss 32 Bytes lang sein, erhalten: {}", bytes.len()));
        }
        Ok(Self {
            key: bytes.to_vec(),
        })
    }

    /// Gibt den Schlüssel als Byte-Array zurück (für Secure Storage)
    pub fn as_bytes(&self) -> &[u8] {
        &self.key
    }

    /// Verschlüsselt Daten mit AES-GCM
    pub fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>, String> {
        let cipher = Aes256Gcm::new_from_slice(&self.key)
            .map_err(|e| format!("Fehler beim Erstellen des Ciphers: {}", e))?;
        
        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
        
        cipher
            .encrypt(&nonce, plaintext)
            .map_err(|e| format!("Verschlüsselungsfehler: {}", e))
            .map(|mut ciphertext| {
                // Nonce vorne anhängen
                let mut result = nonce.to_vec();
                result.append(&mut ciphertext);
                result
            })
    }

    /// Entschlüsselt Daten mit AES-GCM
    pub fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>, String> {
        if ciphertext.len() < 12 {
            return Err("Ciphertext zu kurz".to_string());
        }

        let cipher = Aes256Gcm::new_from_slice(&self.key)
            .map_err(|e| format!("Fehler beim Erstellen des Ciphers: {}", e))?;
        
        // Nonce extrahieren (erste 12 Bytes)
        let nonce = Nonce::from_slice(&ciphertext[..12]);
        let encrypted_data = &ciphertext[12..];
        
        cipher
            .decrypt(nonce, encrypted_data)
            .map_err(|e| format!("Entschlüsselungsfehler: {}", e))
    }
}

impl Default for EncryptionKey {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encryption_roundtrip() {
        let key = EncryptionKey::new();
        let plaintext = b"Sensible Bankdaten";
        
        let ciphertext = key.encrypt(plaintext).unwrap();
        assert_ne!(ciphertext, plaintext);
        
        let decrypted = key.decrypt(&ciphertext).unwrap();
        assert_eq!(decrypted, plaintext);
    }
}

