//! Test-only minisign 2 signer: SLH-DSA-SHA2-128s keys and `.minisig2`
//! signatures in the format `minisign -S` (2.0) writes for an SLH-DSA key, so
//! tests exercise the same verification as a signed release:
//! `slh-dsa(ctx "minisign", SHA-256(file) || trusted comment)`, with the
//! trusted comment covered by that one signature.

#![allow(dead_code)]

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use sha2::{Digest, Sha256};
use slh_dsa::{Sha2_128s, SigningKey};

pub struct TestKey {
    sk: SigningKey<Sha2_128s>,
    key_id: [u8; 8],
}

impl TestKey {
    pub fn new(seed: u8) -> Self {
        let sk = SigningKey::<Sha2_128s>::slh_keygen_internal(
            &[seed; 16],
            &[seed ^ 0x55; 16],
            &[seed ^ 0xaa; 16],
        );
        TestKey {
            sk,
            key_id: [seed, 1, 2, 3, 4, 5, 6, 7],
        }
    }

    /// The public key line, as in the second line of a `minisign2.pub` file.
    pub fn public_b64(&self) -> String {
        let mut b = Vec::with_capacity(42);
        b.extend_from_slice(b"SL");
        b.extend_from_slice(&self.key_id);
        b.extend_from_slice(&self.sk.as_ref().to_bytes());
        STANDARD.encode(b)
    }

    /// A `.minisig2` file for `data` with `trusted_comment`.
    pub fn sign(&self, data: &[u8], trusted_comment: &str) -> String {
        let mut msg = Sha256::digest(data).to_vec();
        msg.extend_from_slice(trusted_comment.as_bytes());
        let sig = self
            .sk
            .try_sign_with_context(&msg, b"minisign", None)
            .expect("sign");
        let mut blob = Vec::with_capacity(7866);
        blob.extend_from_slice(b"SL");
        blob.extend_from_slice(&self.key_id);
        blob.extend_from_slice(&sig.to_bytes());
        format!(
            "untrusted comment: signature from test key\n{}\ntrusted comment: {}\n",
            STANDARD.encode(blob),
            trusted_comment,
        )
    }
}
