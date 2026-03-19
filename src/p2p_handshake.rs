// SPDX-FileCopyrightText: 2026 Ledger SAS
//
// SPDX-License-Identifier: MIT

//! Functions related to devp2p RLPx handshake protocol
//!
//! Documentation: https://github.com/ethereum/devp2p/blob/bc76b9809a30e6dc5c8dcda996273f0f9bcf7108/rlpx.md
use std::time::Duration;

use crate::crypto::{
    Aes128Ctr, NodeId, RlpxFrameEncMac, derive_ecies_keys_may_zero, ecdh_xchng,
    new_simple_secret_key, secret2public, sha256_hmac,
};
use aes::cipher::{KeyIvInit, StreamCipher};
use rand::random_range;
use rlp::{Rlp, RlpStream};
use secp256k1::{PublicKey, Secp256k1, SecretKey};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::timeout,
};

use thiserror::Error;

/// Error which can occur in devp2p RLPx protocol
#[derive(Debug, Error)]
pub enum RlpxError {
    #[error("IO error")]
    IO(#[from] std::io::Error),
    #[error("TCP transmission of \"{0}\" failed: {1}")]
    TcpSendFailed(String, std::io::Error),
    #[error("TCP reception of \"{0}\" failed: {1}")]
    TcpRecvFailed(String, std::io::Error),
    #[error("recipient node rejected auth")]
    RejectedAuth,
    #[error("invalid MAC tag in {0}")]
    InvalidMac(String),
    #[error("invalid public key {0}: {1}")]
    InvalidPublicKey(String, String),
    #[error("unexpected first message: {0}")]
    UnexpectedFirstMessage(String),
    #[error("decoding of RLP message \"{0}\" failed: {1}")]
    RlpDecodeFailure(String, String),
}

impl From<RlpxError> for std::io::Error {
    fn from(error: RlpxError) -> Self {
        Self::other(format!("error: {:?}", error))
    }
}

/// Group AsyncRead and AsyncWrite together
pub trait AsyncReadWrite: AsyncRead + AsyncWrite {}

impl<T> AsyncReadWrite for T
where
    T: AsyncRead,
    T: AsyncWrite,
{
}

pub async fn receive_with_timeout(
    transport: &mut (dyn AsyncRead + Unpin),
    name: &str,
    buffer: &mut [u8],
) -> Result<(), RlpxError> {
    timeout(Duration::from_secs(3), transport.read_exact(buffer))
        .await
        .map_err(|err| RlpxError::TcpRecvFailed(name.to_string(), err.into()))?
        .map_err(|err| RlpxError::TcpRecvFailed(name.to_string(), err))?;
    Ok(())
}

/// Perform a devp2p RLPx handshake and returns information about the recipient
pub async fn perform_handshake_with_recipient(
    transport: &mut (dyn AsyncReadWrite + Unpin),
    remote_id: &NodeId,
    use_zero_secret_key: bool,
) -> Result<RlpxHelloMessage, RlpxError> {
    // Generate initiator keys
    let initiator_secret_key = if use_zero_secret_key {
        // Test CVE-2025-24883
        // https://github.com/ethereum/go-ethereum/security/advisories/GHSA-q26p-9cq4-7fc2
        // Patched in Geth 1.14.13
        None
    } else {
        Some(new_simple_secret_key())
    };
    let ephemeral_secret_key = new_simple_secret_key();
    let initiator_nonce: [u8; 32] = rand::random();

    // Send auth message
    send_auth(
        transport,
        &initiator_secret_key,
        &ephemeral_secret_key,
        &remote_id.to_pubkey(),
        &initiator_nonce,
        true,
    )
    .await?;

    // Receive auth-ack message
    let mut ingress_enc_mac = receive_auth_ack(
        transport,
        &initiator_secret_key,
        &ephemeral_secret_key,
        &initiator_nonce,
    )
    .await?;

    // Receive Hello message
    let hello_frame = receive_frame(transport, &mut ingress_enc_mac).await?;
    RlpxHelloMessage::decode(&hello_frame)
}

/// Send auth message
pub async fn send_auth(
    transport: &mut (dyn AsyncWrite + Unpin),
    initiator_secret_key: &Option<SecretKey>,
    initiator_ephemeral_secret_key: &SecretKey,
    remote_public_key: &PublicKey,
    initiator_nonce: &[u8; 32],
    use_zero_ephemeral_secret_key: bool,
) -> Result<(), RlpxError> {
    // Serialize auth message:
    //     auth = auth-size || enc-auth-body
    //     auth-size = size of enc-auth-body, encoded as a big-endian 16-bit integer
    //     auth-vsn = 4
    //     auth-body = [sig, initiator-pubk, initiator-nonce, auth-vsn, ...]
    //     enc-auth-body = ecies.encrypt(recipient-pubk, auth-body || auth-padding, auth-size)
    //     auth-padding = arbitrary data
    let initiator_node_id: NodeId;
    let shared_secret: [u8; 32];
    if let Some(initiator_secret_key) = initiator_secret_key {
        initiator_node_id = NodeId::from_pubkey(&secret2public(initiator_secret_key));
        shared_secret = ecdh_xchng(remote_public_key, initiator_secret_key);
    } else {
        // Suppose that the secret key is 0 and the public key the point at infinity
        initiator_node_id = NodeId::from_slice(&[0u8; 64]);
        shared_secret = [0u8; 32];
    }
    let msg: [u8; 32] = std::array::from_fn(|i| shared_secret[i] ^ initiator_nonce[i]);
    let (rec_id, sig) = Secp256k1::new()
        .sign_ecdsa_recoverable(
            secp256k1::Message::from_digest(msg),
            initiator_ephemeral_secret_key,
        )
        .serialize_compact();
    let mut signature_bytes = [0_u8; 65];
    signature_bytes[..64].copy_from_slice(&sig);
    signature_bytes[64] = i32::from(rec_id) as u8;

    // auth-body = [sig, initiator-pubk, initiator-nonce, auth-vsn, ...]
    let mut rlp = RlpStream::new_list(4);
    rlp.append(&signature_bytes.as_ref());
    rlp.append(&initiator_node_id.as_slice());
    rlp.append(&&initiator_nonce[..]);
    rlp.append(&5usize); // protocol version

    let mut auth_body = rlp.out();
    auth_body.resize(auth_body.len() + random_range(0..=10), 0);

    // Generate an ephemeral EC key
    let mut public_key_bytes: [u8; 65];
    let maybe_secret_key: Option<SecretKey>;
    if use_zero_ephemeral_secret_key {
        // Test CVE-2026-26314
        // https://github.com/ethereum/go-ethereum/security/advisories/GHSA-2gjw-fg97-vg3r
        // Patched in Geth 1.16.9
        public_key_bytes = [0; 65];
        public_key_bytes[0] = 4;
        maybe_secret_key = None;
    } else {
        let secret_key = new_simple_secret_key();
        public_key_bytes = secret2public(&secret_key).serialize_uncompressed();
        maybe_secret_key = Some(secret_key);
    }
    let (enc_key, mac_key) = derive_ecies_keys_may_zero(remote_public_key, &maybe_secret_key);

    let iv: [u8; 16] = rand::random();
    let mut encryptor = Aes128Ctr::new(enc_key.as_ref().into(), iv.as_ref().into());
    let mut encrypted = auth_body.to_vec();
    encryptor.apply_keystream(&mut encrypted);

    let enc_auth_body_size: u16 = u16::try_from(65 + 16 + auth_body.len() + 32).unwrap();
    let tag = sha256_hmac(
        mac_key.as_ref(),
        &[&iv, &encrypted, &enc_auth_body_size.to_be_bytes()],
    );

    let buf = [
        &enc_auth_body_size.to_be_bytes(),
        &public_key_bytes[..],
        &iv[..],
        &encrypted,
        &tag[..],
    ]
    .concat();
    assert_eq!(buf.len(), 2 + (enc_auth_body_size as usize));

    transport
        .write_all(&buf)
        .await
        .map_err(|err| RlpxError::TcpSendFailed("auth message".to_string(), err))?;
    Ok(())
}

/// Receive auth-ack message, containing remote-ephemeral-pubk and recipient nonce
pub async fn receive_auth_ack(
    transport: &mut (dyn AsyncRead + Unpin),
    initiator_secret_key: &Option<SecretKey>,
    ephemeral_secret_key: &SecretKey,
    initiator_nonce: &[u8; 32],
) -> Result<RlpxFrameEncMac, RlpxError> {
    // Receive the size of the message
    let mut buf = vec![0u8; 2];
    if let Err(err) = receive_with_timeout(transport, "auth ack size", &mut buf).await {
        if let RlpxError::TcpRecvFailed(_, io_err) = &err
            && io_err.kind() == std::io::ErrorKind::UnexpectedEof
        {
            return Err(RlpxError::RejectedAuth);
        }
        return Err(err);
    }
    let payload_size = u16::from_be_bytes([buf[0], buf[1]]) as usize;

    // Receive all remaining bytes
    buf.resize(2 + payload_size, 0);
    receive_with_timeout(transport, "auth ack message", &mut buf[2..]).await?;

    // Save the message, as it is useful for the cryptographic context
    let remote_initial_msg = buf.clone();

    // Decrypt auth-ack message:
    //     ack = ack-size || enc-ack-body
    //     ack-size = size of enc-ack-body, encoded as a big-endian 16-bit integer
    //     ack-vsn = 4
    //     ack-body = [recipient-ephemeral-pubk, recipient-nonce, ack-vsn, ...]
    //     enc-ack-body = ecies.encrypt(initiator-pubk, ack-body || ack-padding, ack-size)
    //     ack-padding = arbitrary data
    let (ack_size_bytes, buf) = buf.split_at_mut(2);
    let (pubkey_bytes, buf) = buf.split_at_mut(65);
    let (iv, buf) = buf.split_at_mut(16);
    let (encrypted_data, tag) = buf.split_at_mut(buf.len() - 32);

    let public_key = PublicKey::from_slice(pubkey_bytes)
        .map_err(|err| RlpxError::InvalidPublicKey(hex::encode(pubkey_bytes), err.to_string()))?;
    let (enc_key, mac_key) = derive_ecies_keys_may_zero(&public_key, initiator_secret_key);

    // Verify the MAC tag
    let computed_tag = sha256_hmac(&mac_key, &[iv, encrypted_data, ack_size_bytes]);
    if computed_tag != tag {
        return Err(RlpxError::InvalidMac("auth ack".to_string()));
    }

    // Decrypt the data in place
    let mut decryptor = Aes128Ctr::new(enc_key.as_ref().into(), iv.as_ref().into());
    decryptor.apply_keystream(encrypted_data);

    // Decode auth-ack message
    let rlp = Rlp::new(encrypted_data);
    let remote_ephemeral_public_key =
        NodeId::from_slice(rlp.at(0).and_then(|r| r.data()).map_err(|err| {
            RlpxError::RlpDecodeFailure(
                "auth-ack.ephemeral_public_key".to_string(),
                err.to_string(),
            )
        })?)
        .to_pubkey();
    let recipient_nonce: [u8; 32] =
        <[u8; 32]>::try_from(rlp.at(1).and_then(|r| r.data()).map_err(|err| {
            RlpxError::RlpDecodeFailure("auth-ack.recipient_nonce".to_string(), err.to_string())
        })?)
        .map_err(|err| {
            RlpxError::RlpDecodeFailure("auth-ack.recipient_nonce".to_string(), err.to_string())
        })?;

    let ephemeral_key = ecdh_xchng(&remote_ephemeral_public_key, ephemeral_secret_key);

    Ok(RlpxFrameEncMac::new(
        &ephemeral_key,
        initiator_nonce,
        &recipient_nonce,
        &remote_initial_msg,
    ))
}

/// Receive a frame
///
/// From https://github.com/ethereum/devp2p/blob/bc76b9809a30e6dc5c8dcda996273f0f9bcf7108/rlpx.md#framing
///
///     frame = header-ciphertext || header-mac || frame-ciphertext || frame-mac
///     header-ciphertext = aes(aes-secret, header)
///     header = frame-size || header-data || header-padding
///     header-data = [capability-id, context-id]
///     capability-id = integer, always zero
///     context-id = integer, always zero
///     header-padding = zero-fill header to 16-byte boundary
///     frame-ciphertext = aes(aes-secret, frame-data || frame-padding)
///     frame-padding = zero-fill frame-data to 16-byte boundary
pub async fn receive_frame(
    transport: &mut (dyn AsyncRead + Unpin),
    ingress_enc_mac: &mut RlpxFrameEncMac,
) -> Result<Vec<u8>, RlpxError> {
    // Receive header-ciphertext || header-mac
    let mut frame_header_mac = [0u8; 32];
    receive_with_timeout(transport, "frame header", &mut frame_header_mac).await?;

    let (header, header_mac) = frame_header_mac.split_at_mut(16);
    let computed_mac = ingress_enc_mac.mac.update_header(header);
    if computed_mac != header_mac {
        return Err(RlpxError::InvalidMac("frame header".to_string()));
    }

    ingress_enc_mac.aes.apply_keystream(header);

    // Decode the body size in the decrypted header
    let body_size = u32::from_be_bytes([0, header[0], header[1], header[2]]) as usize;

    // Header data is supposed to be [0, 0]
    if &header[3..6] != b"\xc2\x80\x80" {
        return Err(RlpxError::UnexpectedFirstMessage(format!(
            "frame header is {}",
            hex::encode(&header)
        )));
    }

    // Receive the frame body
    let aligned_body_size = body_size.next_multiple_of(16);
    let mut frame_body_mac = vec![0u8; aligned_body_size + 16];
    receive_with_timeout(transport, "frame body", &mut frame_body_mac).await?;

    let (body, body_mac) = frame_body_mac.split_at_mut(aligned_body_size);
    let computed_mac = ingress_enc_mac.mac.update_body(body);
    if computed_mac != body_mac {
        return Err(RlpxError::InvalidMac("frame body".to_string()));
    }
    ingress_enc_mac.aes.apply_keystream(body);

    Ok(body[0..body_size].to_vec())
}

/// RLPx Hello Message
/// https://github.com/ethereum/devp2p/blob/bc76b9809a30e6dc5c8dcda996273f0f9bcf7108/rlpx.md#hello-0x00
#[derive(Clone, Debug)]
pub struct RlpxHelloMessage {
    pub protocol_version: u32,
    pub client_version: String,
    pub capabilities: Vec<(String, u32)>,
    pub port: u16,
    pub node_id: NodeId,
}

impl RlpxHelloMessage {
    /// Decode a received Hello message
    ///
    ///     MessageID = 0
    ///     [protocolVersion: P, clientId: B, capabilities, listenPort: P, nodeKey: B_64, ...]
    pub fn decode(hello_frame: &[u8]) -> Result<RlpxHelloMessage, RlpxError> {
        // println!("Received frame body: {}", hex::encode(&hello_frame));
        if hello_frame.len() < 2 {
            return Err(RlpxError::UnexpectedFirstMessage(format!(
                "received frame too short: {} bytes",
                hello_frame.len()
            )));
        }
        // Some nodes send [0x01, 0x04] to encode "Disconnect with reason 4: Too many peers"
        if hello_frame[0] == 0x01 {
            if hello_frame == [0x01, 0x04] {
                return Err(RlpxError::UnexpectedFirstMessage(
                    "received Disconnect message with reason 0x04 (too many peers)".to_string(),
                ));
            }
            if hello_frame == [0x01, 0xc1, 0x04] {
                return Err(RlpxError::UnexpectedFirstMessage(
                    "received Disconnect message with reason [0x04] (too many peers)".to_string(),
                ));
            }
            return Err(RlpxError::UnexpectedFirstMessage(format!(
                "received Disconnect message with reason {}",
                hex::encode(&hello_frame[1..])
            )));
        }

        // The Message ID is 0, encoded as null (string of size 0)
        if hello_frame[0] != 0x80 {
            return Err(RlpxError::UnexpectedFirstMessage(format!(
                "unexpected : RLP-endcoded Message ID {:#04x}",
                hello_frame[0]
            )));
        }

        let rlp = Rlp::new(&hello_frame[1..]);
        let protocol_version = rlp.val_at(0).map_err(|err| {
            RlpxError::RlpDecodeFailure("hello.protocol_version".to_string(), err.to_string())
        })?;
        let client_version = rlp.val_at(1).map_err(|err| {
            RlpxError::RlpDecodeFailure("hello.client_version".to_string(), err.to_string())
        })?;
        let mut capabilities = Vec::new();
        for cap_rlp in rlp
            .at(2)
            .map_err(|err| {
                RlpxError::RlpDecodeFailure("hello.capabilities".to_string(), err.to_string())
            })?
            .into_iter()
        {
            let cap_name = cap_rlp.val_at(0).map_err(|err| {
                RlpxError::RlpDecodeFailure(
                    "hello.capabilities[].name".to_string(),
                    err.to_string(),
                )
            })?;
            let cap_version = cap_rlp.val_at(1).map_err(|err| {
                RlpxError::RlpDecodeFailure(
                    "hello.capabilities[].version".to_string(),
                    err.to_string(),
                )
            })?;
            capabilities.push((cap_name, cap_version));
        }
        let port = rlp.val_at(3).map_err(|err| {
            RlpxError::RlpDecodeFailure("hello.port".to_string(), err.to_string())
        })?;
        let node_id = NodeId::from_slice(rlp.at(4).and_then(|r| r.data()).map_err(|err| {
            RlpxError::RlpDecodeFailure("hello.node_id".to_string(), err.to_string())
        })?);

        Ok(RlpxHelloMessage {
            protocol_version,
            client_version,
            capabilities,
            port,
            node_id,
        })
    }
}
