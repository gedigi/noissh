//! Test-only minisign signer: produces real minisign keys and signatures
//! (Ed25519, prehashed with BLAKE2b-512, the format `minisign -S` writes), so
//! tests exercise the same verification as a signed release.

#![allow(dead_code)]

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use blake2::{Blake2b512, Digest};
use ed25519_dalek::{Signer, SigningKey};

pub struct TestKey {
    sk: SigningKey,
    key_id: [u8; 8],
}

impl TestKey {
    pub fn new(seed: u8) -> Self {
        TestKey {
            sk: SigningKey::from_bytes(&[seed; 32]),
            key_id: [seed, 1, 2, 3, 4, 5, 6, 7],
        }
    }

    /// The public key line, as in the second line of a `minisign.pub` file.
    pub fn public_b64(&self) -> String {
        let mut b = Vec::with_capacity(42);
        b.extend_from_slice(b"Ed");
        b.extend_from_slice(&self.key_id);
        b.extend_from_slice(self.sk.verifying_key().as_bytes());
        STANDARD.encode(b)
    }

    /// A `.minisig` file for `data` with `trusted_comment`.
    pub fn sign(&self, data: &[u8], trusted_comment: &str) -> String {
        let digest = Blake2b512::digest(data);
        let sig = self.sk.sign(&digest).to_bytes();
        let mut bin1 = Vec::with_capacity(74);
        bin1.extend_from_slice(b"ED");
        bin1.extend_from_slice(&self.key_id);
        bin1.extend_from_slice(&sig);
        let mut global = sig.to_vec();
        global.extend_from_slice(trusted_comment.as_bytes());
        let gsig = self.sk.sign(&global).to_bytes();
        format!(
            "untrusted comment: signature from test key\n{}\ntrusted comment: {}\n{}\n",
            STANDARD.encode(bin1),
            trusted_comment,
            STANDARD.encode(gsig)
        )
    }
}
