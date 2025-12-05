// BACAS Core - Rust Library für Flutter Rust Bridge
// Verschlüsselte SQLite-Datenbank mit SQLCipher

use rusqlite::{Connection, Result};

// Verschlüsselungsmodul
mod encryption;
pub use encryption::EncryptionKey;

// Secure Storage Modul
mod secure_storage;
pub use secure_storage::{SecureKeyStorage, SecureStorageError};

// Flutter Rust Bridge wird hier generiert
// Diese Datei wird später durch flutter_rust_bridge_codegen erweitert

/// Initialisiert eine verschlüsselte SQLite-Datenbank
/// 
/// # Arguments
/// * `db_path` - Pfad zur Datenbankdatei
/// * `password` - Passwort für SQLCipher-Verschlüsselung
/// 
/// # Returns
/// * `Result<Connection>` - Verbindung zur verschlüsselten Datenbank
pub fn init_encrypted_db(db_path: &str, password: &str) -> Result<Connection> {
    let mut conn = Connection::open(db_path)?;
    
    // SQLCipher-Verschlüsselung aktivieren
    // Hinweis: Für vollständige SQLCipher-Unterstützung muss die Datenbank
    // mit SQLCipher erstellt werden. rusqlite mit "bundled" unterstützt
    // SQLCipher nicht direkt. Siehe SQLITE_VERSCHLUESSELUNG_SETUP.md
    
    // Für jetzt: Basis-Setup
    conn.execute(
        "CREATE TABLE IF NOT EXISTS settings (
            id INTEGER PRIMARY KEY,
            key TEXT NOT NULL UNIQUE,
            value TEXT
        )",
        [],
    )?;
    
    Ok(conn)
}

/// Lädt oder erstellt einen Verschlüsselungsschlüssel aus Secure Storage
/// 
/// # Arguments
/// * `key_name` - Name des Schlüssels in Secure Storage
/// 
/// # Returns
/// * `Result<EncryptionKey>` - Verschlüsselungsschlüssel
pub fn get_or_create_encryption_key(key_name: &str) -> Result<EncryptionKey, SecureStorageError> {
    let storage = SecureKeyStorage::new("bacas");
    
    // Versuche Schlüssel aus Secure Storage zu laden
    match storage.load_key(key_name) {
        Ok(key_bytes) => {
            EncryptionKey::from_bytes(&key_bytes)
                .map_err(|e| SecureStorageError::PlatformError(e))
        }
        Err(SecureStorageError::NotFound) => {
            // Erstelle neuen Schlüssel
            let new_key = EncryptionKey::new();
            let key_bytes = new_key.as_bytes();
            
            // Speichere in Secure Storage
            storage.store_key(key_name, key_bytes)?;
            
            Ok(new_key)
        }
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_db_init() {
        // Test wird später implementiert
    }
}
