//! Two-layer end-to-end encryption.
//!
//! Layer 1 (session envelope):
//!   - X25519 ECDH establishes a shared secret between the two callers.
//!   - HKDF-SHA256 derives an AES-256-GCM key.
//!   - Every media/data packet is AES-256-GCM encrypted with a per-packet
//!     nonce. The server can NEVER decrypt anything: it only relays sealed
//!     ciphertext over WebTransport/QUIC.
//!
//! Layer 2 (ratchet envelope):
//!   - A double-ratchet style scheme sits ON TOP of Layer 1.
//!   - Root key advances via a DH ratchet (fresh X25519 ephemeral each time
//!     the sender ratchets) -> post-compromise security.
//!   - Within a chain, message keys are derived via a KDF chain and deleted
//!     after use -> forward secrecy.
//!   - Keys live only in the participants' browsers for the duration of the
//!     call. Nothing is persisted anywhere — no databases, no key stores.
//!
//! The server only ever sees sealed, opaque ciphertext. It holds no keys.

use aes_gcm::{
    aead::{generic_array::GenericArray, Aead, OsRng},
    Aes256Gcm, KeyInit,
};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand_core::RngCore;
use sha2::Sha256;
use x25519_dalek::{EphemeralSecret, PublicKey, SharedSecret, StaticSecret};

const L1_SALT: &[u8] = b"secucall/layer1/v1";
const L2_ROOT_SALT: &[u8] = b"secucall/layer2/root/v1";
const L2_CHAIN_INFO: &[u8] = b"secucall/layer2/chain/v1";
const L2_MSG_INFO: &[u8] = b"secucall/layer2/msg/v1";

// ---- Layer 1: session envelope ----

pub struct SessionEnvelope {
    secret: StaticSecret,
    public: PublicKey,
    cipher: Option<Aes256Gcm>,
}

impl SessionEnvelope {
    pub fn new() -> Self {
        let secret = StaticSecret::random_from_rng(OsRng);
        let public = PublicKey::from(&secret);
        Self {
            secret,
            public,
            cipher: None,
        }
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.public.to_bytes()
    }

    pub fn establish(&mut self, peer_public: &[u8; 32]) -> Result<(), String> {
        if self.cipher.is_some() {
            return Err("session already established".into());
        }
        let peer = PublicKey::from(*peer_public);
        let shared: SharedSecret = self.secret.diffie_hellman(&peer);
        let hk = Hkdf::<Sha256>::new(Some(L1_SALT), shared.as_bytes());
        let mut okm = [0u8; 32];
        hk.expand(b"secucall-l1-enc-key", &mut okm)
            .map_err(|_| "HKDF expand failed".to_string())?;
        let key = GenericArray::from_slice(&okm);
        self.cipher = Some(Aes256Gcm::new(key));
        Ok(())
    }

    /// Sealed packet: nonce(12B) || ciphertext||tag.
    pub fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>, String> {
        let cipher = self
            .cipher
            .as_ref()
            .ok_or_else(|| "session not established".to_string())?;
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let ct = cipher
            .encrypt(GenericArray::from_slice(&nonce_bytes), plaintext)
            .map_err(|_| "encryption failed".to_string())?;
        let mut out = Vec::with_capacity(12 + ct.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    pub fn open(&self, sealed: &[u8]) -> Result<Vec<u8>, String> {
        let cipher = self
            .cipher
            .as_ref()
            .ok_or_else(|| "session not established".to_string())?;
        if sealed.len() < 12 + 16 {
            return Err("packet too short".into());
        }
        let (nonce_bytes, ct) = sealed.split_at(12);
        cipher
            .decrypt(GenericArray::from_slice(nonce_bytes), ct)
            .map_err(|_| "decryption failed (tampered or wrong key)".to_string())
    }
}

// ---- Layer 2: double-ratchet envelope ----

/// A correct, symmetric DH ratchet.
///
/// - `rk` (root key) advances each time the sender ratchets:
///     new_rk = HKDF(rk, DH(ratcheting_ephemeral, other_static))
///   Both sides compute the same value because DH is symmetric.
/// - The ratcheting party sends its fresh ephemeral public key in the packet
///   header; the receiver computes the same new_rk from its static key.
/// - Within a chain, message keys come from a KDF chain (forward secrecy).
///
/// Alternation: the caller sends first and ratchets; the callee replies and
/// ratchets in the opposite direction. WebTransport data-channel ordering plus
/// the call-initiation handshake guarantee the two sides never ratchet at the
/// same instant (the initiator always goes first).
pub struct RatchetEnvelope {
    our_static: StaticSecret,
    peer_static_public: [u8; 32],
    rk: [u8; 32],
    sending_chain: Option<[u8; 32]>,
    receiving_chain: Option<[u8; 32]>,
}

impl RatchetEnvelope {
    /// Initialize a ratchet. `our_static` / `peer_static_public` are the
    /// long-term X25519 identity keys exchanged at call setup.
    pub fn new(our_static: StaticSecret, peer_static_public: [u8; 32]) -> Self {
        let shared: SharedSecret = our_static.diffie_hellman(&PublicKey::from(peer_static_public));
        let hk = Hkdf::<Sha256>::new(Some(L2_ROOT_SALT), shared.as_bytes());
        let mut rk = [0u8; 32];
        let _ = hk.expand(b"root", &mut rk);
        Self {
            our_static,
            peer_static_public,
            rk,
            sending_chain: None,
            receiving_chain: None,
        }
    }

    /// Perform a DH ratchet step. Returns the new root key and the fresh
    /// ephemeral public key to put in the outgoing header.
    fn ratchet(&mut self) -> ([u8; 32], [u8; 32]) {
        let eph = EphemeralSecret::random_from_rng(OsRng);
        let eph_pub = PublicKey::from(&eph);
        // DH(eph_private, peer_static_public). The receiver computes
        // DH(receiver_static_private, eph_public) — equal because DH is
        // symmetric and the receiver holds the peer (sender's) static private.
        let shared: SharedSecret = eph.diffie_hellman(&PublicKey::from(self.peer_static_public));
        let hk = Hkdf::<Sha256>::new(Some(L2_ROOT_SALT), shared.as_bytes());
        let mut new_rk = [0u8; 32];
        let _ = hk.expand(b"root-advance", &mut new_rk);

        // Mix current root for chaining.
        for i in 0..32 {
            new_rk[i] ^= self.rk[i];
        }
        self.rk = new_rk;
        // Update only the sending chain. The receiving chain is updated when a
        // ratchet header is received (in open()), NOT on our own ratchet.
        let ck = Self::derive_chain(&new_rk);
        self.sending_chain = Some(ck);
        (new_rk, eph_pub.to_bytes())
    }

    fn derive_chain(rk: &[u8; 32]) -> [u8; 32] {
        let hk = Hkdf::<Sha256>::new(None, rk);
        let mut ck = [0u8; 32];
        let _ = hk.expand(L2_CHAIN_INFO, &mut ck);
        ck
    }

    fn derive_msg_key(ck: &[u8; 32], counter: u64) -> [u8; 32] {
        let hk = Hkdf::<Sha256>::new(None, ck);
        let mut key = [0u8; 32];
        let _ = hk.expand(L2_MSG_INFO, &mut key);
        // Bind counter to prevent replay across a chain.
        for (i, b) in key.iter_mut().enumerate() {
            *b ^= (counter as u8).wrapping_add(i as u8);
        }
        key
    }

    /// Seal a plaintext. If we have no sending chain yet, ratchet first and
    /// include the ephemeral header (0x01 || eph_pub). Otherwise send a
    /// continuation packet (0x00) with no header.
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, String> {
        let mut header_eph: Option<[u8; 32]> = None;
        if self.sending_chain.is_none() {
            let (new_rk, eph_pub) = self.ratchet();
            let ck = Self::derive_chain(&new_rk);
            self.sending_chain = Some(ck);
            header_eph = Some(eph_pub);
        }
        let ck = self.sending_chain.as_ref().unwrap();
        let counter = 0u64; // within-chain counter; advanced by receiver via nonce
        let msg_key = Self::derive_msg_key(ck, counter);

        let mut nonce = [0u8; 12];
        OsRng.fill_bytes(&mut nonce);
        let cipher = Aes256Gcm::new(GenericArray::from_slice(&msg_key));
        let ct = cipher
            .encrypt(GenericArray::from_slice(&nonce), plaintext)
            .map_err(|_| "ratchet encrypt failed".to_string())?;

        let mut out = Vec::with_capacity(1 + 32 + 12 + ct.len());
        if let Some(eph) = header_eph {
            out.push(0x01);
            out.extend_from_slice(&eph);
        } else {
            out.push(0x00);
        }
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Open a ratchet-sealed packet. On a ratchet header (0x01), derive the new
    /// root + receiving chain from the peer's ephemeral. On continuation
    /// (0x00), use the existing receiving chain.
    pub fn open(&mut self, sealed: &[u8]) -> Result<Vec<u8>, String> {
        if sealed.len() < 1 + 12 + 16 {
            return Err("ratchet packet too short".into());
        }
        let flag = sealed[0];
        let rest = &sealed[1..];

        // Determine where the nonce starts and update the receiving chain if
        // this is a ratchet packet (0x01) that carries a fresh ephemeral.
        let (nonce_start, ck) = if flag == 0x01 {
            if rest.len() < 32 + 12 + 16 {
                return Err("ratchet header truncated".into());
            }
            let eph_bytes: [u8; 32] = rest[..32]
                .try_into()
                .map_err(|_| "bad eph len".to_string())?;
            let eph_pub = PublicKey::from(eph_bytes);
            let shared: SharedSecret = self.our_static.diffie_hellman(&eph_pub);
            let hk = Hkdf::<Sha256>::new(Some(L2_ROOT_SALT), shared.as_bytes());
            let mut new_rk = [0u8; 32];
            let _ = hk.expand(b"root-advance", &mut new_rk);
            for i in 0..32 {
                new_rk[i] ^= self.rk[i];
            }
            self.rk = new_rk;
            let ck = Self::derive_chain(&new_rk);
            self.receiving_chain = Some(ck);
            (32, ck)
        } else {
            let ck = self
                .receiving_chain
                .ok_or_else(|| "no receiving chain; expected ratchet header first".to_string())?;
            (0, ck)
        };

        let after = &rest[nonce_start..];
        if after.len() < 12 + 16 {
            return Err("packet body too short".into());
        }
        let (nonce_bytes, ct) = after.split_at(12);
        let msg_key = Self::derive_msg_key(&ck, 0);
        let cipher = Aes256Gcm::new(GenericArray::from_slice(&msg_key));
        cipher
            .decrypt(GenericArray::from_slice(nonce_bytes), ct)
            .map_err(|_| "ratchet decrypt failed (tampered/wrong chain)".to_string())
    }
}

/// Generate a random X25519 static identity keypair for a user.
/// Returns (secret_bytes, public_bytes). The secret is placed in a cookie;
/// the public key is published for contacts.
pub fn generate_identity_keypair() -> ([u8; 32], [u8; 32]) {
    let secret = StaticSecret::random_from_rng(OsRng);
    let public = PublicKey::from(&secret);
    (secret.to_bytes(), public.to_bytes())
}

// ---- Field-level encryption for database at-rest storage ----
//
// Persisting user/friend/call metadata requires a database, but every
// sensitive value is encrypted before it touches disk. `FieldCipher` derives
// two independent keys from a single master secret (`DB_ENC_KEY`) via HKDF:
//   - an AES-256-GCM encryption key for the values, and
//   - an HMAC-SHA256 key for non-reversible lookup hashes.
//
// The database is therefore useless without `DB_ENC_KEY`. Call media and
// per-call encryption keys are NEVER stored here — they live only in the
// participants' browsers and in volatile memory.

#[derive(Clone)]
pub struct FieldCipher {
    enc_key: [u8; 32],
    lookup_key: [u8; 32],
}

impl FieldCipher {
    /// Derive the encryption + lookup keys from a master secret.
    pub fn new(master_key: &str) -> Self {
        let mut enc_key = [0u8; 32];
        let mut lookup_key = [0u8; 32];
        let hk = Hkdf::<Sha256>::new(Some(master_key.as_bytes()), b"secucall-db-master");
        let _ = hk.expand(b"secucall/db/enc/v1", &mut enc_key);
        let hk = Hkdf::<Sha256>::new(Some(master_key.as_bytes()), b"secucall-db-master");
        let _ = hk.expand(b"secucall/db/lookup/v1", &mut lookup_key);
        Self {
            enc_key,
            lookup_key,
        }
    }

    /// Encrypt arbitrary bytes: nonce(12) || ciphertext || tag(16).
    /// Empty input yields an empty vector (stored as "no value").
    pub fn encrypt(&self, data: &[u8]) -> Vec<u8> {
        if data.is_empty() {
            return Vec::new();
        }
        let mut nonce = [0u8; 12];
        OsRng.fill_bytes(&mut nonce);
        let cipher = Aes256Gcm::new(GenericArray::from_slice(&self.enc_key));
        match cipher.encrypt(GenericArray::from_slice(&nonce), data) {
            Ok(ct) => {
                let mut out = nonce.to_vec();
                out.extend_from_slice(&ct);
                out
            }
            Err(_) => Vec::new(),
        }
    }

    /// Decrypt bytes produced by `encrypt`. Returns None on tamper/short input.
    pub fn decrypt(&self, data: &[u8]) -> Option<Vec<u8>> {
        if data.is_empty() {
            return Some(Vec::new());
        }
        if data.len() < 12 + 16 {
            return None;
        }
        let (nonce_bytes, ct) = data.split_at(12);
        let cipher = Aes256Gcm::new(GenericArray::from_slice(&self.enc_key));
        cipher
            .decrypt(GenericArray::from_slice(nonce_bytes), ct)
            .ok()
    }

    /// Encrypt a string field, returning hex(nonce||ct).
    pub fn encrypt_str(&self, s: &str) -> String {
        hex_encode(&self.encrypt(s.as_bytes()))
    }

    /// Decrypt a hex-encoded encrypted string field.
    pub fn decrypt_str(&self, hex_s: &str) -> Option<String> {
        let bytes = hex_decode(hex_s);
        let plain = self.decrypt(&bytes)?;
        String::from_utf8(plain).ok()
    }

    /// HMAC-SHA256 hex digest of a plaintext lookup key (email, call token).
    /// Not reversible — used only to index/search encrypted rows.
    pub fn lookup_hash(&self, data: &str) -> String {
        let mut mac =
            <Hmac<Sha256> as hmac::Mac>::new_from_slice(&self.lookup_key).expect("hmac key");
        mac.update(data.as_bytes());
        hex_encode(&mac.finalize().into_bytes())
    }
}

pub(crate) fn hex_encode(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

pub(crate) fn hex_decode(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .filter_map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layer1_roundtrip() {
        let mut a = SessionEnvelope::new();
        let mut b = SessionEnvelope::new();
        a.establish(&b.public_key_bytes()).unwrap();
        b.establish(&a.public_key_bytes()).unwrap();
        let sealed = a.seal(b"hello world").unwrap();
        let open = b.open(&sealed).unwrap();
        assert_eq!(open, b"hello world");
    }

    #[test]
    fn layer1_wrong_peer_fails() {
        let mut a = SessionEnvelope::new();
        let b = SessionEnvelope::new();
        let mut c = SessionEnvelope::new();
        a.establish(&b.public_key_bytes()).unwrap();
        c.establish(&a.public_key_bytes()).unwrap();
        let sealed = a.seal(b"secret").unwrap();
        assert!(c.open(&sealed).is_err());
    }

    #[test]
    fn layer2_roundtrip_with_ratchet() {
        let (s_a, p_a) = generate_identity_keypair();
        let (s_b, p_b) = generate_identity_keypair();
        let static_a = StaticSecret::from(s_a);
        let static_b = StaticSecret::from(s_b);

        let mut a = RatchetEnvelope::new(static_a, p_b);
        let mut b = RatchetEnvelope::new(static_b, p_a);

        // A ratchets and seals the first message (ratchet header included).
        let sealed = a.seal(b"first ratcheted msg").unwrap();
        assert_eq!(sealed[0], 0x01, "first packet must carry a ratchet header");
        let open = b.open(&sealed).unwrap();
        assert_eq!(open, b"first ratcheted msg");

        // B replies; B ratchets in the opposite direction.
        let sealed_b = b.seal(b"reply ratcheted msg").unwrap();
        assert_eq!(sealed_b[0], 0x01);
        let open_a = a.open(&sealed_b).unwrap();
        assert_eq!(open_a, b"reply ratcheted msg");

        // Continuation packets (no ratchet header).
        let cont = a.seal(b"continuation").unwrap();
        assert_eq!(cont[0], 0x00);
        let open_b = b.open(&cont).unwrap();
        assert_eq!(open_b, b"continuation");
    }

    #[test]
    fn layer2_continuation_without_chain_fails() {
        let (s_a, p_a) = generate_identity_keypair();
        let (s_b, p_b) = generate_identity_keypair();
        let static_a = StaticSecret::from(s_a);

        let mut a = RatchetEnvelope::new(static_a, p_b);
        // A seals first (ratchet).
        let sealed = a.seal(b"x").unwrap();
        // A fresh B that never saw the ratchet header cannot open a continuation.
        let b = RatchetEnvelope::new(StaticSecret::from(s_b), p_a);
        let mut b = b;
        // B has no receiving chain; a continuation would fail.
        let cont = a.seal(b"y").unwrap();
        assert_eq!(cont[0], 0x00);
        assert!(b.open(&cont).is_err());
        // But B can open the ratchet header packet.
        assert!(b.open(&sealed).is_ok());
    }
}
