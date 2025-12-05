// OS-native Secure Storage Module
// Speichert sensible Schlüssel sicher in plattformspezifischen Secure Stores

use std::error::Error;
use std::fmt;

/// Fehler-Typ für Secure Storage Operationen
#[derive(Debug)]
pub enum SecureStorageError {
    NotFound,
    AccessDenied,
    PlatformError(String),
    InvalidData,
}

impl fmt::Display for SecureStorageError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            SecureStorageError::NotFound => write!(f, "Schlüssel nicht gefunden"),
            SecureStorageError::AccessDenied => write!(f, "Zugriff verweigert"),
            SecureStorageError::PlatformError(msg) => write!(f, "Plattform-Fehler: {}", msg),
            SecureStorageError::InvalidData => write!(f, "Ungültige Daten"),
        }
    }
}

impl Error for SecureStorageError {}

/// Secure Storage Trait für plattformspezifische Implementierungen
pub trait SecureStorage {
    fn store(&self, key: &str, value: &[u8]) -> Result<(), SecureStorageError>;
    fn retrieve(&self, key: &str) -> Result<Vec<u8>, SecureStorageError>;
    fn delete(&self, key: &str) -> Result<(), SecureStorageError>;
    fn exists(&self, key: &str) -> bool;
}

// Windows Implementation: Credential Manager
#[cfg(windows)]
mod windows_impl {
    use super::{SecureStorage, SecureStorageError};
    use windows::{
        core::PCWSTR,
        Win32::Security::Credentials::{
            CredDeleteW, CredReadW, CredWriteW, CREDENTIALW, CREDENTIAL_FLAGS, CRED_TYPE_GENERIC,
            CRED_PERSIST_LOCAL_MACHINE,
        },
        Win32::Foundation::{ERROR_NOT_FOUND, FILETIME, WIN32_ERROR},
        Win32::System::Memory::LocalFree,
    };
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;

    pub struct WindowsSecureStorage {
        target_name: String,
    }

    impl WindowsSecureStorage {
        pub fn new(app_name: &str) -> Self {
            Self {
                target_name: format!("BACAS_{}", app_name),
            }
        }

        fn to_wide_string(s: &str) -> Vec<u16> {
            OsStr::new(s).encode_wide().chain(Some(0)).collect()
        }
    }

    impl SecureStorage for WindowsSecureStorage {
        fn store(&self, key: &str, value: &[u8]) -> Result<(), SecureStorageError> {
            let mut target = Self::to_wide_string(&format!("{}_{}", self.target_name, key));
            let mut username = Self::to_wide_string("BACAS_User");
            let mut credential_blob = value.to_vec();

            let credential = CREDENTIALW {
                flags: CREDENTIAL_FLAGS(0),
                type_: CRED_TYPE_GENERIC,
                target_name: PCWSTR::from_raw(target.as_mut_ptr()),
                comment: PCWSTR::null(),
                last_written: FILETIME::default(),
                credential_blob_size: credential_blob.len() as u32,
                credential_blob: credential_blob.as_mut_ptr(),
                persistence: CRED_PERSIST_LOCAL_MACHINE,
                attribute_count: 0,
                attributes: std::ptr::null_mut(),
                target_alias: PCWSTR::null(),
                user_name: PCWSTR::from_raw(username.as_mut_ptr()),
            };

            unsafe {
                CredWriteW(&credential, 0)
                    .ok()
                    .map_err(|e| SecureStorageError::PlatformError(format!("CredWriteW failed: {:?}", e)))?;
            }

            Ok(())
        }

        fn retrieve(&self, key: &str) -> Result<Vec<u8>, SecureStorageError> {
            let mut target = Self::to_wide_string(&format!("{}_{}", self.target_name, key));
            let mut credential_ptr: *mut CREDENTIALW = std::ptr::null_mut();

            unsafe {
                let result = CredReadW(
                    PCWSTR::from_raw(target.as_mut_ptr()),
                    CRED_TYPE_GENERIC,
                    0,
                    &mut credential_ptr,
                );

                if result.is_err() {
                    let error = result.unwrap_err();
                    if error == WIN32_ERROR(ERROR_NOT_FOUND.0) {
                        return Err(SecureStorageError::NotFound);
                    }
                    return Err(SecureStorageError::PlatformError(format!("CredReadW failed: {:?}", error)));
                }

                let credential = &*credential_ptr;
                let blob_size = credential.credential_blob_size as usize;
                let blob_ptr = credential.credential_blob;
                let blob = std::slice::from_raw_parts(blob_ptr, blob_size).to_vec();

                // Cleanup
                LocalFree(credential_ptr as *mut _);

                Ok(blob)
            }
        }

        fn delete(&self, key: &str) -> Result<(), SecureStorageError> {
            let mut target = Self::to_wide_string(&format!("{}_{}", self.target_name, key));

            unsafe {
                let result = CredDeleteW(
                    PCWSTR::from_raw(target.as_mut_ptr()),
                    CRED_TYPE_GENERIC,
                    0,
                );

                if result.is_err() {
                    let error = result.unwrap_err();
                    if error == WIN32_ERROR(ERROR_NOT_FOUND.0) {
                        return Err(SecureStorageError::NotFound);
                    }
                    return Err(SecureStorageError::PlatformError(format!("CredDeleteW failed: {:?}", error)));
                }

                Ok(())
            }
        }

        fn exists(&self, key: &str) -> bool {
            self.retrieve(key).is_ok()
        }
    }

    pub fn create_secure_storage(app_name: &str) -> Box<dyn SecureStorage> {
        Box::new(WindowsSecureStorage::new(app_name))
    }
}

// macOS Implementation: Keychain
#[cfg(target_os = "macos")]
mod macos_impl {
    use super::{SecureStorage, SecureStorageError};
    use security_framework::{
        item::{ItemClass, ItemSearchOptions, Reference},
        os::macos::keychain::SecKeychain,
        secure_storage::*,
    };

    pub struct MacOSSecureStorage {
        service: String,
    }

    impl MacOSSecureStorage {
        pub fn new(app_name: &str) -> Self {
            Self {
                service: format!("BACAS_{}", app_name),
            }
        }
    }

    impl SecureStorage for MacOSSecureStorage {
        fn store(&self, key: &str, value: &[u8]) -> Result<(), SecureStorageError> {
            let account = format!("{}_{}", self.service, key);
            
            // Delete existing if present
            let _ = self.delete(key);

            let mut search = ItemSearchOptions::new();
            search.class(ItemClass::generic_password());
            search.service(&self.service);
            search.account(&account);

            // Store in default keychain
            let keychain = SecKeychain::default().map_err(|e| {
                SecureStorageError::PlatformError(format!("Keychain-Fehler: {:?}", e))
            })?;

            // Note: security-framework doesn't have direct write API in this version
            // This is a simplified implementation - may need adjustment
            Err(SecureStorageError::PlatformError(
                "macOS Keychain Implementation benötigt Anpassung".to_string(),
            ))
        }

        fn retrieve(&self, key: &str) -> Result<Vec<u8>, SecureStorageError> {
            let account = format!("{}_{}", self.service, key);
            
            let mut search = ItemSearchOptions::new();
            search.class(ItemClass::generic_password());
            search.service(&self.service);
            search.account(&account);

            let items = search.search().map_err(|e| {
                SecureStorageError::PlatformError(format!("Keychain-Suche fehlgeschlagen: {:?}", e))
            })?;

            if items.is_empty() {
                return Err(SecureStorageError::NotFound);
            }

            // Note: Actual implementation needs proper keychain item access
            Err(SecureStorageError::PlatformError(
                "macOS Keychain Implementation benötigt Anpassung".to_string(),
            ))
        }

        fn delete(&self, key: &str) -> Result<(), SecureStorageError> {
            let account = format!("{}_{}", self.service, key);
            
            let mut search = ItemSearchOptions::new();
            search.class(ItemClass::generic_password());
            search.service(&self.service);
            search.account(&account);

            let items = search.search().map_err(|e| {
                SecureStorageError::PlatformError(format!("Keychain-Suche fehlgeschlagen: {:?}", e))
            })?;

            for item in items {
                if let Err(e) = item.delete() {
                    return Err(SecureStorageError::PlatformError(format!("Löschen fehlgeschlagen: {:?}", e)));
                }
            }

            Ok(())
        }

        fn exists(&self, key: &str) -> bool {
            self.retrieve(key).is_ok()
        }
    }

    pub fn create_secure_storage(app_name: &str) -> Box<dyn SecureStorage> {
        Box::new(MacOSSecureStorage::new(app_name))
    }
}

// Linux Implementation: Secret Service (D-Bus)
#[cfg(target_os = "linux")]
mod linux_impl {
    use super::{SecureStorage, SecureStorageError};
    use secret_service::{EncryptionType, SecretService};
    use std::collections::HashMap;

    pub struct LinuxSecureStorage {
        service: SecretService<'static>,
        collection: String,
    }

    impl LinuxSecureStorage {
        pub async fn new(app_name: &str) -> Result<Self, SecureStorageError> {
            let service = SecretService::connect(EncryptionType::Dh)
                .await
                .map_err(|e| SecureStorageError::PlatformError(format!("Secret Service Fehler: {:?}", e)))?;

            Ok(Self {
                service,
                collection: format!("BACAS_{}", app_name),
            })
        }
    }

    impl SecureStorage for LinuxSecureStorage {
        fn store(&self, key: &str, value: &[u8]) -> Result<(), SecureStorageError> {
            // Note: Secret Service requires async runtime
            // This is a placeholder - actual implementation needs async/await
            Err(SecureStorageError::PlatformError(
                "Linux Secret Service Implementation benötigt async Runtime".to_string(),
            ))
        }

        fn retrieve(&self, key: &str) -> Result<Vec<u8>, SecureStorageError> {
            Err(SecureStorageError::PlatformError(
                "Linux Secret Service Implementation benötigt async Runtime".to_string(),
            ))
        }

        fn delete(&self, key: &str) -> Result<(), SecureStorageError> {
            Err(SecureStorageError::PlatformError(
                "Linux Secret Service Implementation benötigt async Runtime".to_string(),
            ))
        }

        fn exists(&self, key: &str) -> bool {
            false
        }
    }

    pub fn create_secure_storage(_app_name: &str) -> Box<dyn SecureStorage> {
        // Placeholder - needs async implementation
        todo!("Linux Secret Service benötigt async Runtime")
    }
}

// Platform-specific factory function
#[cfg(windows)]
pub fn create_secure_storage(app_name: &str) -> Box<dyn SecureStorage> {
    windows_impl::create_secure_storage(app_name)
}

#[cfg(target_os = "macos")]
pub fn create_secure_storage(app_name: &str) -> Box<dyn SecureStorage> {
    macos_impl::create_secure_storage(app_name)
}

#[cfg(target_os = "linux")]
pub fn create_secure_storage(_app_name: &str) -> Box<dyn SecureStorage> {
    linux_impl::create_secure_storage("bacas")
        .expect("Linux Secure Storage initialization failed")
}

/// Convenience wrapper für Secure Storage
pub struct SecureKeyStorage {
    storage: Box<dyn SecureStorage>,
}

impl SecureKeyStorage {
    pub fn new(app_name: &str) -> Self {
        Self {
            storage: create_secure_storage(app_name),
        }
    }

    /// Speichert einen Verschlüsselungsschlüssel sicher
    pub fn store_key(&self, key_name: &str, key: &[u8]) -> Result<(), SecureStorageError> {
        self.storage.store(key_name, key)
    }

    /// Lädt einen Verschlüsselungsschlüssel
    pub fn load_key(&self, key_name: &str) -> Result<Vec<u8>, SecureStorageError> {
        self.storage.retrieve(key_name)
    }

    /// Löscht einen Verschlüsselungsschlüssel
    pub fn delete_key(&self, key_name: &str) -> Result<(), SecureStorageError> {
        self.storage.delete(key_name)
    }

    /// Prüft ob ein Schlüssel existiert
    pub fn key_exists(&self, key_name: &str) -> bool {
        self.storage.exists(key_name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(windows)]
    fn test_windows_storage() {
        let storage = SecureKeyStorage::new("test_app");
        let test_key = b"test_encryption_key_12345";
        
        // Store
        assert!(storage.store_key("test_key", test_key).is_ok());
        
        // Retrieve
        let retrieved = storage.load_key("test_key").unwrap();
        assert_eq!(retrieved, test_key);
        
        // Exists
        assert!(storage.key_exists("test_key"));
        
        // Delete
        assert!(storage.delete_key("test_key").is_ok());
        assert!(!storage.key_exists("test_key"));
    }
}

