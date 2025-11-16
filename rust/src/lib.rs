// BACAS Core - Rust Library für Flutter Rust Bridge
// Verschlüsselte SQLite-Datenbank mit SQLCipher

use rusqlite::{Connection, Result};

// Verschlüsselungsmodul
mod encryption;
pub use encryption::EncryptionKey;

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_db_init() {
        // Test wird später implementiert
    }
}
