// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT

use openmls_traits::types::CryptoError;
use reallyme_crypto::{
    core::RngOutputKind,
    csprng::{OsSecureRandom, SecureRandom},
};
use zeroize::Zeroizing;

pub(crate) fn fill_random(output: &mut [u8]) -> Result<(), CryptoError> {
    let mut random = OsSecureRandom;
    random
        .fill_secure(output, RngOutputKind::Generic)
        .map_err(|_| CryptoError::InsufficientRandomness)
}

pub(crate) fn random_array<const N: usize>() -> Result<[u8; N], CryptoError> {
    // Keep the destination zeroizing in case entropy fails after a partial write.
    let mut output = Zeroizing::new([0u8; N]);
    fill_random(&mut *output)?;
    Ok(core::mem::replace(&mut *output, [0u8; N]))
}

pub(crate) fn random_vec(length: usize) -> Result<Vec<u8>, CryptoError> {
    // Transfer the allocated buffer to the caller only after a complete fill.
    let mut output = Zeroizing::new(Vec::new());
    output
        .try_reserve_exact(length)
        .map_err(|_| CryptoError::TooMuchData)?;
    output.resize(length, 0);
    fill_random(&mut output)?;
    Ok(core::mem::take(&mut *output))
}

#[cfg(test)]
mod tests {
    use openmls_traits::{crypto::OpenMlsCrypto, types::CryptoError};

    use crate::CryptoProvider;

    #[test]
    fn random_output_respects_the_requested_length() -> Result<(), CryptoError> {
        let crypto = CryptoProvider;
        assert!(crypto.random_array::<0>()?.is_empty());
        assert!(crypto.random_vec(0)?.is_empty());
        assert_eq!(crypto.random_array::<32>()?.len(), 32);
        assert_eq!(crypto.random_vec(32)?.len(), 32);
        Ok(())
    }

    #[test]
    fn oversized_random_output_returns_a_typed_error() {
        assert_eq!(
            CryptoProvider.random_vec(usize::MAX),
            Err(CryptoError::TooMuchData)
        );
    }
}
