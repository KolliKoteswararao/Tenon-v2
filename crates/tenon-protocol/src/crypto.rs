//! Ed25519 identities, `kid`-based rotation and domain-separated signed envelopes.

use std::collections::HashMap;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::canonical::{sha256_hex, to_canonical_string};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("unknown key id `{0}`")]
    UnknownKey(String),
    #[error("unknown client `{0}`")]
    UnknownClient(String),
    #[error("key `{0}` has been revoked")]
    RevokedKey(String),
    #[error("key `{0}` is past its rotation grace period")]
    RetiredKey(String),
    #[error("signature verification failed")]
    BadSignature,
    #[error("malformed key or signature encoding")]
    Encoding,
    #[error("secure random source unavailable")]
    Random,
    #[error("could not serialize the signed body")]
    Serialize,
}

/// Fills an array from the operating system's secure random source.
pub fn random_bytes<const N: usize>() -> Result<[u8; N], CryptoError> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).map_err(|_| CryptoError::Random)?;
    Ok(bytes)
}

pub fn random_hex<const N: usize>() -> Result<String, CryptoError> {
    Ok(hex::encode(random_bytes::<N>()?))
}

fn key_id(public: &VerifyingKey) -> String {
    sha256_hex(public.as_bytes())[..16].to_string()
}

fn decode<const N: usize>(text: &str) -> Result<[u8; N], CryptoError> {
    let mut bytes = [0u8; N];
    hex::decode_to_slice(text, &mut bytes).map_err(|_| CryptoError::Encoding)?;
    Ok(bytes)
}

/// A signing identity. The secret key is zeroized on drop by `ed25519-dalek`.
pub struct Keypair {
    signing: SigningKey,
    kid: String,
}

impl Keypair {
    pub fn generate() -> Result<Self, CryptoError> {
        Ok(Self::from_secret_bytes(random_bytes::<32>()?))
    }

    pub fn from_secret_bytes(secret: [u8; 32]) -> Self {
        let signing = SigningKey::from_bytes(&secret);
        let kid = key_id(&signing.verifying_key());
        Self { signing, kid }
    }

    pub fn from_secret_hex(text: &str) -> Result<Self, CryptoError> {
        Ok(Self::from_secret_bytes(decode::<32>(text.trim())?))
    }

    /// The secret seed, for `tenon keygen` to persist. Never log this.
    pub fn secret_hex(&self) -> String {
        hex::encode(self.signing.to_bytes())
    }

    pub fn kid(&self) -> &str {
        &self.kid
    }

    pub fn public_key(&self) -> PublicKey {
        PublicKey(self.signing.verifying_key())
    }

    pub fn sign_bytes(&self, message: &[u8]) -> String {
        hex::encode(self.signing.sign(message).to_bytes())
    }
}

impl std::fmt::Debug for Keypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Keypair")
            .field("kid", &self.kid)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey(VerifyingKey);

impl PublicKey {
    pub fn from_hex(text: &str) -> Result<Self, CryptoError> {
        VerifyingKey::from_bytes(&decode::<32>(text.trim())?)
            .map(Self)
            .map_err(|_| CryptoError::Encoding)
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0.as_bytes())
    }

    pub fn kid(&self) -> String {
        key_id(&self.0)
    }

    /// Strict verification: rejects small-order keys and malleable signatures.
    pub fn verify_bytes(&self, message: &[u8], signature_hex: &str) -> Result<(), CryptoError> {
        let signature = Signature::from_bytes(&decode::<64>(signature_hex)?);
        self.0
            .verify_strict(message, &signature)
            .map_err(|_| CryptoError::BadSignature)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyStatus {
    Active,
    /// Rotated out, still accepted until the given time.
    Previous {
        accept_until_ms: u64,
    },
    /// Nothing signed from this time on is trusted, and no live frame is.
    Revoked {
        revoked_at_ms: u64,
    },
}

/// The public keys accepted for one identity.
#[derive(Debug, Clone, Default)]
pub struct KeyRing {
    keys: HashMap<String, (PublicKey, KeyStatus)>,
}

impl KeyRing {
    pub fn new(active: PublicKey) -> Self {
        let mut ring = Self::default();
        ring.keys.insert(active.kid(), (active, KeyStatus::Active));
        ring
    }

    /// Makes `next` the active key; the old active key stays valid for `grace_ms`.
    pub fn rotate(&mut self, next: PublicKey, now_ms: u64, grace_ms: u64) {
        for (_, status) in self.keys.values_mut() {
            if *status == KeyStatus::Active {
                *status = KeyStatus::Previous {
                    accept_until_ms: now_ms.saturating_add(grace_ms),
                };
            }
        }
        let kid = next.kid();
        // A revoked key can never be brought back by rotating to it.
        if !matches!(self.keys.get(&kid), Some((_, KeyStatus::Revoked { .. }))) {
            self.keys.insert(kid, (next, KeyStatus::Active));
        }
    }

    /// Revoking again can only move the cut-off earlier. A key that had already
    /// retired stays cut off at the end of its grace period.
    pub fn revoke(&mut self, kid: &str, now_ms: u64) {
        if let Some((_, status)) = self.keys.get_mut(kid) {
            let revoked_at_ms = match *status {
                KeyStatus::Active => now_ms,
                KeyStatus::Previous { accept_until_ms } => {
                    now_ms.min(accept_until_ms.saturating_add(1))
                }
                KeyStatus::Revoked { revoked_at_ms } => now_ms.min(revoked_at_ms),
            };
            *status = KeyStatus::Revoked { revoked_at_ms };
        }
    }

    pub fn status(&self, kid: &str) -> Option<KeyStatus> {
        self.keys.get(kid).map(|(_, status)| *status)
    }

    pub fn key_for(&self, kid: &str, now_ms: u64) -> Result<&PublicKey, CryptoError> {
        match self.keys.get(kid) {
            None => Err(CryptoError::UnknownKey(kid.into())),
            Some((_, KeyStatus::Revoked { .. })) => Err(CryptoError::RevokedKey(kid.into())),
            Some((_, KeyStatus::Previous { accept_until_ms })) if now_ms > *accept_until_ms => {
                Err(CryptoError::RetiredKey(kid.into()))
            }
            Some((key, _)) => Ok(key),
        }
    }

    /// The key for checking a *stored* record signed at `signed_at_ms`. Never
    /// use this for a handshake or request: `signed_at_ms` is the signer's own
    /// claim, so whoever holds a stolen key can backdate it.
    pub fn key_for_history(&self, kid: &str, signed_at_ms: u64) -> Result<&PublicKey, CryptoError> {
        match self.keys.get(kid) {
            Some((key, KeyStatus::Revoked { revoked_at_ms })) if signed_at_ms < *revoked_at_ms => {
                Ok(key)
            }
            _ => self.key_for(kid, signed_at_ms),
        }
    }
}

/// A body that can be signed. `DOMAIN` stops a signature made for one frame type
/// from being accepted as another.
pub trait Signable: Serialize {
    const DOMAIN: &'static str;
}

/// A body plus the key id and Ed25519 signature that cover it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signed<T> {
    pub kid: String,
    pub body: T,
    pub signature: String,
}

fn signing_input<T: Signable>(kid: &str, body: &T) -> Result<Vec<u8>, CryptoError> {
    let json = to_canonical_string(body).map_err(|_| CryptoError::Serialize)?;
    Ok(format!("{}\0{kid}\0{json}", T::DOMAIN).into_bytes())
}

impl<T: Signable> Signed<T> {
    pub fn sign(body: T, keypair: &Keypair) -> Result<Self, CryptoError> {
        let signature = keypair.sign_bytes(&signing_input(keypair.kid(), &body)?);
        Ok(Self {
            kid: keypair.kid().to_string(),
            body,
            signature,
        })
    }

    pub fn verify(&self, ring: &KeyRing, now_ms: u64) -> Result<(), CryptoError> {
        ring.key_for(&self.kid, now_ms)?
            .verify_bytes(&signing_input(&self.kid, &self.body)?, &self.signature)
    }
}
