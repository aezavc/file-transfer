use aead::{AeadInPlace, KeyInit, OsRng};
use aead::generic_array::GenericArray;
use chacha20poly1305::ChaCha20Poly1305;

const TAG_LEN: usize = 16;

fn derive_nonce(base: &[u8; 12], index: u32) -> GenericArray<u8, <ChaCha20Poly1305 as aead::AeadCore>::NonceSize> {
    let mut nonce = *base;
    let idx = index.to_le_bytes();
    nonce[8] ^= idx[0];
    nonce[9] ^= idx[1];
    nonce[10] ^= idx[2];
    nonce[11] ^= idx[3];
    GenericArray::clone_from_slice(&nonce)
}

pub fn encrypt_segment(
    cipher: &ChaCha20Poly1305,
    base_nonce: &[u8; 12],
    segment_index: u32,
    buf: &mut [u8],
) -> Result<[u8; TAG_LEN], aead::Error> {
    let nonce = derive_nonce(base_nonce, segment_index);
    let tag = cipher.encrypt_in_place_detached(&nonce, &[], buf)?;
    let mut t = [0u8; TAG_LEN];
    t.copy_from_slice(&tag);
    Ok(t)
}

pub fn decrypt_segment(
    cipher: &ChaCha20Poly1305,
    base_nonce: &[u8; 12],
    segment_index: u32,
    buf: &mut [u8],
    tag_bytes: &[u8; TAG_LEN],
) -> Result<(), aead::Error> {
    let nonce = derive_nonce(base_nonce, segment_index);
    let tag = GenericArray::clone_from_slice(tag_bytes);
    cipher.decrypt_in_place_detached(&nonce, &[], buf, &tag)
}

pub fn generate_key() -> [u8; 32] {
    let key = ChaCha20Poly1305::generate_key(OsRng);
    let mut k = [0u8; 32];
    k.copy_from_slice(&key);
    k
}

pub fn cipher_from_key(key: &[u8; 32]) -> ChaCha20Poly1305 {
    let k = GenericArray::clone_from_slice(key);
    ChaCha20Poly1305::new(&k)
}
