// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2024-2026 shdw <horizon@resurgamus.com>
//! Hybrid recipient wrap for HA rotation. V2 stores a tagged X25519 public key
//! followed by an ML-KEM public key. The wrap contains the tag, both KEM
//! ciphertexts in the same order, and the AES-256-GCM encrypted content key.
use super::{
    aes_gcm_decrypt_aad_locked, aes_gcm_encrypt_aad_locked_input, hybrid_kdf_core, try_os_fill,
    x25519_public_from_private, SecureBuffer, HYBRID_KEM_LABEL,
};
use curve25519_dalek::MontgomeryPoint;
use fips203::{
    ml_kem_768 as kem,
    traits::{Decaps, Encaps, KeyGen, SerDes},
};
use zeroize::Zeroizing;

const PREFIX: &[u8] = b"RHRK\x02";
const SEED_AAD: &[u8] = b"rhorizon.ha.rekey.v2.recipient-seed";

fn recipient_keys(seed: &[u8; 96]) -> (kem::EncapsKey, kem::DecapsKey) {
    kem::KG::keygen_from_seed(
        seed[32..64].try_into().unwrap(),
        seed[64..].try_into().unwrap(),
    )
}

pub(super) fn generate(wrap_key: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut seed = Zeroizing::new([0u8; 96]);
    try_os_fill(seed.as_mut())?;
    let (ek, _) = recipient_keys(&seed);
    let xpub = x25519_public_from_private(seed[..32].try_into().unwrap());
    let public = [PREFIX, &xpub, &ek.into_bytes()].concat();
    let wrapped = aes_gcm_encrypt_aad_locked_input(wrap_key, seed.as_slice(), SEED_AAD)?;
    Ok((public, wrapped))
}

fn fields(data: &[u8], tail_len: usize) -> Result<(&[u8; 32], &[u8]), String> {
    let raw = data
        .strip_prefix(PREFIX)
        .ok_or("unsupported HA recipient format")?;
    if raw.len() != 32 + tail_len {
        return Err("invalid hybrid HA recipient field length".into());
    }
    Ok((raw[..32].try_into().unwrap(), &raw[32..]))
}

fn wrap_key(
    xprivate: &[u8; 32],
    peer: &[u8; 32],
    ml_secret: &[u8; 32],
    xct: &[u8; 32],
    mlct: &[u8],
    xpub: &[u8; 32],
    mlpub: &[u8],
) -> Result<Zeroizing<[u8; 32]>, String> {
    let dh = Zeroizing::new(MontgomeryPoint(*peer).mul_clamped(*xprivate).to_bytes());
    if *dh == [0; 32] {
        return Err("invalid X25519 recipient agreement".into());
    }
    hybrid_kdf_core(
        dh.as_slice(),
        ml_secret,
        xct,
        mlct,
        xpub,
        mlpub,
        HYBRID_KEM_LABEL,
    )
    .map(Zeroizing::new)
}

pub(super) fn seal(public: &[u8], k: &[u8], aad: &[u8]) -> Result<Vec<u8>, String> {
    if k.len() != 32 {
        return Err("invalid HA content key length".into());
    }
    let (xpub, mlpub) = fields(public, kem::EK_LEN)?;
    let ek = kem::EncapsKey::try_from_bytes(mlpub.try_into().unwrap())?;
    let (secret, ct) = ek.try_encaps()?;
    let mlct = ct.into_bytes();
    let mut private = Zeroizing::new([0; 32]);
    try_os_fill(private.as_mut())?;
    let xct = x25519_public_from_private(&private);
    let key = wrap_key(
        &private,
        xpub,
        &Zeroizing::new(secret.into_bytes()),
        &xct,
        &mlct,
        xpub,
        mlpub,
    )?;
    let encrypted = aes_gcm_encrypt_aad_locked_input(key.as_slice(), k, aad)?;
    Ok([PREFIX, &xct, &mlct, encrypted.as_slice()].concat())
}

pub(super) fn open(
    wrap: &[u8],
    seed_enc: &[u8],
    data: &[u8],
    aad: &[u8],
) -> Result<SecureBuffer, String> {
    let (xct, tail) = fields(data, kem::CT_LEN + 12 + 32 + 16)?;
    let (mlct, encrypted) = tail.split_at(kem::CT_LEN);
    let ct = kem::CipherText::try_from_bytes(mlct.try_into().unwrap())?;
    let seed = aes_gcm_decrypt_aad_locked(wrap, seed_enc, SEED_AAD)?;
    let seed: &[u8; 96] = seed
        .data
        .as_slice()
        .try_into()
        .map_err(|_| "invalid HA recipient seed")?;
    let (ek, dk) = recipient_keys(seed);
    let secret = Zeroizing::new(dk.try_decaps(&ct)?.into_bytes());
    let xprivate = seed[..32].try_into().unwrap();
    let xpub = x25519_public_from_private(xprivate);
    let key = wrap_key(xprivate, xct, &secret, xct, mlct, &xpub, &ek.into_bytes())?;
    aes_gcm_decrypt_aad_locked(key.as_slice(), encrypted, aad)
}
