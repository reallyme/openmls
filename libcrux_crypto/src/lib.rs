use openmls_traits::{types::CryptoError, OpenMlsProvider};

mod crypto;
#[cfg(feature = "virtual-clients-draft")]
mod ff1;

pub use crypto::CryptoProvider;

/// The libcrux-backed provider for OpenMLS.
#[derive(Default)]
pub struct Provider {
    crypto: crypto::CryptoProvider,
    storage: openmls_memory_storage::MemoryStorage,
}

impl Provider {
    /// Instantiate a libcrux-based provider and verify entropy availability now.
    pub fn new() -> Result<Self, CryptoError> {
        let crypto = crypto::CryptoProvider::new()?;
        let storage = openmls_memory_storage::MemoryStorage::default();

        Ok(Self { crypto, storage })
    }
}

impl OpenMlsProvider for Provider {
    type CryptoProvider = CryptoProvider;
    type StorageProvider = openmls_memory_storage::MemoryStorage;

    fn storage(&self) -> &Self::StorageProvider {
        &self.storage
    }

    fn crypto(&self) -> &Self::CryptoProvider {
        &self.crypto
    }
}
