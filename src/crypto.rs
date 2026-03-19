// SPDX-FileCopyrightText: 2026 Ledger SAS
//
// SPDX-License-Identifier: MIT

//! A generic utilities module for performing cryptographic operations like computing hashes, generating
//! recipient id from public keys and vice versa.

use aes::{
    Aes256Enc,
    cipher::{BlockEncrypt, KeyInit, KeyIvInit},
};
use hmac::{Hmac, Mac};
use secp256k1::{PublicKey, Secp256k1, SecretKey};
use sha2::Sha256;
use sha3::{Digest, Keccak256};
use std::fmt::Display;

/// Ethereum node ID
#[derive(Clone, Debug)]
pub struct NodeId([u8; 64]);

impl NodeId {
    /// Create a node ID from a slice
    pub fn from_slice(node_id: &[u8]) -> Self {
        let Ok(array) = node_id.try_into() else {
            panic!(
                "Trying to convert a {}-byte slice to a node ID",
                node_id.len()
            );
        };
        Self(array)
    }

    /// Create a node ID from a hexadecimal string
    pub fn from_hex(node_id_hex: &str) -> Self {
        let bytes =
            hex::decode(node_id_hex).expect("node ID must only contain hexadecimal characters");
        NodeId::from_slice(&bytes)
    }

    /// Return a slice from a node ID
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    /// Create a node ID from a secp256k1 public key
    pub fn from_pubkey(public_key: &PublicKey) -> Self {
        Self::from_slice(&public_key.serialize_uncompressed()[1..])
    }

    /// Convert the node ID to a secp256k1 public key
    pub fn to_pubkey(&self) -> PublicKey {
        let mut serialized_pubkey = [0_u8; 65];
        serialized_pubkey[0] = 4;
        serialized_pubkey[1..].copy_from_slice(&self.0);
        PublicKey::from_slice(&serialized_pubkey).expect("failed to load secp256k1 public key")
    }
}

impl Display for NodeId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

/// Compute the SHA256 hash for the given input using the provided data.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Compute the HMAC-SHA256 hash for the given input and key
pub fn sha256_hmac(key: &[u8], input: &[&[u8]]) -> [u8; 32] {
    let mut hmac = <Hmac<Sha256> as Mac>::new_from_slice(key).unwrap();
    for input in input {
        hmac.update(input);
    }
    hmac.finalize().into_bytes().into()
}

/// Create a new Elliptic Curve secret key
#[allow(dead_code)]
pub fn new_random_secret_key() -> SecretKey {
    SecretKey::new(&mut secp256k1::rand::rng())
}

/// Create a simple Elliptic Curve secret key, to enable decrypting network captures
pub fn new_simple_secret_key() -> SecretKey {
    let mut secret = [0u8; 32];
    secret[31] = 1;
    SecretKey::from_byte_array(secret).unwrap()
}

/// Compute the Elliptic Curve public key
pub fn secret2public(secret_key: &SecretKey) -> PublicKey {
    PublicKey::from_secret_key(&Secp256k1::new(), secret_key)
}

/// Compute the shared secret using the Elliptic Curve Diffie-Hellman (ECDH) key exchange with secp256k1 curve.
pub fn ecdh_xchng(public_key: &PublicKey, secret_key: &SecretKey) -> [u8; 32] {
    secp256k1::ecdh::shared_secret_point(public_key, secret_key)[0..32]
        .try_into()
        .unwrap()
}

/// Derive ECIES keys for RLPx handshake
///
/// It consists in Elliptic Curve Diffie-Hellman (ECDH) key exchange followed by
/// NIST SP 800-56 Concatenation Key Derivation Function (KDF), to produce
/// two 32-byte keys (for encryption and MAC).
pub fn derive_ecies_keys(public_key: &PublicKey, secret_key: &SecretKey) -> ([u8; 16], [u8; 32]) {
    let secret = ecdh_xchng(public_key, secret_key);

    let mut hasher = Sha256::default();
    hasher.update(1u32.to_be_bytes()); // counter
    hasher.update(secret);
    let key: [u8; 32] = hasher.finalize().into();

    let (enc_key, pre_mac_key) = key.split_at(16);
    let mac_key = sha256(pre_mac_key);
    (enc_key.try_into().unwrap(), mac_key)
}

/// Derive ECIES keys for RLPx handshake, accepting the all-zero secret key
pub fn derive_ecies_keys_may_zero(
    public_key: &PublicKey,
    secret_key: &Option<SecretKey>,
) -> ([u8; 16], [u8; 32]) {
    let secret: [u8; 32];
    if let Some(secret_key) = secret_key {
        secret = ecdh_xchng(public_key, secret_key);
    } else {
        secret = [0u8; 32];
    }

    let mut hasher = Sha256::default();
    hasher.update(1u32.to_be_bytes()); // counter
    hasher.update(secret);
    let key: [u8; 32] = hasher.finalize().into();

    let (enc_key, pre_mac_key) = key.split_at(16);
    let mac_key = sha256(pre_mac_key);
    (enc_key.try_into().unwrap(), mac_key)
}

pub type Aes128Ctr = ctr::Ctr128BE<aes::Aes128>;
pub type Aes256Ctr = ctr::Ctr128BE<aes::Aes256>;

/// Cryptographic context used to encrypt RLPx frames (AES-CTR encryption and MAC integrity check)
pub struct RlpxFrameEncMac {
    pub aes: Aes256Ctr,
    pub mac: RlpxFrameMac,
}

impl RlpxFrameEncMac {
    /// Derive AES and MAC keys from the handshake data
    pub fn new(
        ephemeral_key: &[u8; 32],
        initiator_nonce: &[u8; 32],
        recipient_nonce: &[u8; 32],
        remote_initial_msg: &[u8],
    ) -> Self {
        // shared-secret = keccak256(ephemeral-key || keccak256(nonce || initiator-nonce))
        let mut hasher = Keccak256::new();
        hasher.update(recipient_nonce);
        hasher.update(initiator_nonce);
        let h_nonce = hasher.finalize();
        let mut hasher = Keccak256::new();
        hasher.update(ephemeral_key);
        hasher.update(h_nonce);
        let shared_secret: [u8; 32] = hasher.finalize().into();

        // aes-secret = keccak256(ephemeral-key || shared-secret)
        let mut hasher = Keccak256::new();
        hasher.update(ephemeral_key);
        hasher.update(shared_secret);
        let aes_secret: [u8; 32] = hasher.finalize().into();

        let ingress_aes = Aes256Ctr::new(aes_secret.as_ref().into(), &[0u8; 16].into());

        // mac-secret = keccak256(ephemeral-key || aes-secret)
        let mut hasher = Keccak256::new();
        hasher.update(ephemeral_key);
        hasher.update(aes_secret.as_ref());
        let mac_secret: [u8; 32] = hasher.finalize().into();

        // ingress-mac = keccak256.init((mac-secret ^ initiator-nonce) || ack)
        let ingress_mac = RlpxFrameMac::new(mac_secret, initiator_nonce, remote_initial_msg);

        Self {
            aes: ingress_aes,
            mac: ingress_mac,
        }
    }
}

/// State of the MAC (Message Authentication Code) used in RLPx frames.
/// https://github.com/ethereum/devp2p/blob/bc76b9809a30e6dc5c8dcda996273f0f9bcf7108/rlpx.md#mac
#[derive(Debug)]
pub struct RlpxFrameMac {
    secret: [u8; 32],
    hasher: Keccak256,
}

impl RlpxFrameMac {
    /// Create a new context to compute RPLx frame MAC
    ///
    /// Initiator's egress-mac = Recipient's ingress-mac =
    ///     keccak256.init((mac-secret ^ recipient-nonce) || auth)
    ///
    /// Initiator's ingress-mac = Recipient's egress-mac =
    ///     keccak256.init((mac-secret ^ initiator-nonce) || ack)
    pub fn new(secret: [u8; 32], nonce: &[u8; 32], initial_msg: &[u8]) -> Self {
        let mut hasher = Keccak256::new();
        let s_xor_n: [u8; 32] = std::array::from_fn(|i| secret[i] ^ nonce[i]);
        hasher.update(s_xor_n);
        hasher.update(initial_msg);
        Self { secret, hasher }
    }

    /// Update MAC with a frame header and return the computed header MAC
    pub fn update_header(&mut self, data: &[u8]) -> [u8; 16] {
        let aes = Aes256Enc::new(self.secret.as_ref().into());

        let mut encrypted = self.digest();
        aes.encrypt_block(encrypted.as_mut().into());
        for i in 0..data.len() {
            encrypted[i] ^= data[i];
        }

        self.hasher.update(encrypted);
        self.digest()
    }

    /// Update MAC with a frame body and return the computed header MAC
    pub fn update_body(&mut self, data: &[u8]) -> [u8; 16] {
        self.hasher.update(data);
        let prev_digest = self.digest();
        let aes = Aes256Enc::new(self.secret.as_ref().into());

        let mut encrypted = prev_digest; // This copies data
        aes.encrypt_block(encrypted.as_mut().into());
        for i in 0..16 {
            encrypted[i] ^= prev_digest[i];
        }

        self.hasher.update(encrypted);
        self.digest()
    }

    /// Return the MAC digest
    pub fn digest(&self) -> [u8; 16] {
        let mut result = [0; 16];
        result.clone_from_slice(&self.hasher.clone().finalize()[0..16]);
        result
    }
}
