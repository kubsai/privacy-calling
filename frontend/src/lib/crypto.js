// Two-layer E2EE implemented in the browser using WebCrypto.
//
// Layer 1 (session envelope): X25519 ECDH -> HKDF-SHA256 -> AES-256-GCM.
// Layer 2 (ratchet envelope): DH ratchet + KDF chain (forward secrecy,
// post-compromise security).
//
// The server never sees keys or plaintext. This mirrors the Rust backend's
// `crypto.rs` so both ends agree on the wire format.

const L1_SALT = new TextEncoder().encode('secucall/layer1/v1');
const L2_ROOT_SALT = new TextEncoder().encode('secucall/layer2/root/v1');
const L2_CHAIN_INFO = new TextEncoder().encode('secucall/layer2/chain/v1');
const L2_MSG_INFO = new TextEncoder().encode('secucall/layer2/msg/v1');

// ---- Layer 1 ----

export class SessionEnvelope {
  constructor() {
    this.privateKey = null; // EcKeyPair (X25519)
    this.publicKey = null; // Uint8Array(32)
    this.cipher = null; // AesGcm
  }

  async init() {
    const pair = await crypto.subtle.generateKey(
      { name: 'ECDH', namedCurve: 'X25519' },
      true,
      ['deriveKey', 'deriveBits']
    );
    this.privateKey = pair.privateKey;
    const raw = await crypto.subtle.exportKey('raw', pair.publicKey);
    this.publicKey = new Uint8Array(raw);
  }

  async establish(peerPublicBytes) {
    const peerKey = await crypto.subtle.importKey(
      'raw',
      peerPublicBytes,
      { name: 'ECDH', namedCurve: 'X25519' },
      false,
      []
    );
    const shared = await crypto.subtle.deriveBits(
      { name: 'ECDH', public: peerKey },
      this.privateKey,
      256
    );
    const key = await hkdf(L1_SALT, shared, new TextEncoder().encode('secucall-l1-enc-key'), 32);
    this.cipher = await crypto.subtle.importKey('raw', key, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
  }

  async seal(plaintext) {
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, this.cipher, plaintext);
    const out = new Uint8Array(12 + ct.byteLength);
    out.set(nonce, 0);
    out.set(new Uint8Array(ct), 12);
    return out;
  }

  async open(sealed) {
    if (sealed.byteLength < 12 + 16) throw new Error('packet too short');
    const nonce = sealed.slice(0, 12);
    const ct = sealed.slice(12);
    return crypto.subtle.decrypt({ name: 'AES-GCM', iv: nonce }, this.cipher, ct);
  }
}

// ---- Layer 2: ratchet ----

export class RatchetEnvelope {
  constructor(ourStaticKey, peerStaticPublic) {
    this.ourStatic = ourStaticKey; // CryptoKey (private, X25519)
    this.peerStaticPublic = peerStaticPublic; // Uint8Array(32)
    this.rk = null; // root key
    this.sendingChain = null;
    this.receivingChain = null;
    this.ephemeralPublic = null;
  }

  async init() {
    const shared = await crypto.subtle.deriveBits(
      { name: 'ECDH', public: await importPublic(this.peerStaticPublic) },
      this.ourStatic,
      256
    );
    this.rk = await hkdf(L2_ROOT_SALT, shared, new TextEncoder().encode('root'), 32);
  }

  async _ratchet() {
    const eph = await crypto.subtle.generateKey(
      { name: 'ECDH', namedCurve: 'X25519' },
      true,
      ['deriveKey', 'deriveBits']
    );
    const ephPubBytes = new Uint8Array(await crypto.subtle.exportKey('raw', eph.publicKey));
    // DH(eph_private, peer_static_public). Both sides agree because DH is
    // symmetric: the receiver computes DH(receiver_static_private, eph_public).
    const shared = await crypto.subtle.deriveBits(
      { name: 'ECDH', public: await importPublic(this.peerStaticPublic) },
      eph.privateKey,
      256
    );
    const newRk = await hkdf(L2_ROOT_SALT, shared, new TextEncoder().encode('root-advance'), 32);
    // XOR with current root for chaining.
    for (let i = 0; i < 32; i++) newRk[i] ^= this.rk[i];
    this.rk = newRk;
    this.ephemeralPublic = ephPubBytes;
    // Update only the sending chain. The receiving chain is updated when a
    // ratchet header is received (in open()), NOT on our own ratchet.
    this.sendingChain = await deriveChain(this.rk);
    return newRk;
  }

  async seal(plaintext) {
    let headerEph = null;
    if (!this.sendingChain) {
      await this._ratchet();
      headerEph = this.ephemeralPublic;
    }
    const msgKey = await deriveMsgKey(this.sendingChain, 0);
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const cipher = await crypto.subtle.importKey('raw', msgKey, { name: 'AES-GCM' }, false, ['encrypt']);
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, cipher, plaintext));

    const out = new Uint8Array(1 + (headerEph ? 32 : 0) + 12 + ct.length);
    let idx = 0;
    out[idx++] = headerEph ? 0x01 : 0x00;
    if (headerEph) {
      out.set(headerEph, idx);
      idx += 32;
    }
    out.set(nonce, idx);
    idx += 12;
    out.set(ct, idx);
    return out;
  }

  async open(sealed) {
    const flag = sealed[0];
    const rest = sealed.slice(1);
    let ck = this.receivingChain;
    let nonceStart = 0;

    if (flag === 0x01) {
      const ephBytes = rest.slice(0, 32);
      const shared = await crypto.subtle.deriveBits(
        { name: 'ECDH', public: await importPublic(ephBytes) },
        this.ourStatic,
        256
      );
      const newRk = await hkdf(L2_ROOT_SALT, shared, new TextEncoder().encode('root-advance'), 32);
      for (let i = 0; i < 32; i++) newRk[i] ^= this.rk[i];
      this.rk = newRk;
      ck = await deriveChain(this.rk);
      this.receivingChain = ck;
      nonceStart = 32;
    } else {
      if (!ck) throw new Error('no receiving chain; expected ratchet header first');
    }

    const after = rest.slice(nonceStart);
    const nonce = after.slice(0, 12);
    const ct = after.slice(12);
    const msgKey = await deriveMsgKey(ck, 0);
    const cipher = await crypto.subtle.importKey('raw', msgKey, { name: 'AES-GCM' }, false, ['decrypt']);
    return crypto.subtle.decrypt({ name: 'AES-GCM', iv: nonce }, cipher, ct);
  }
}

// ---- helpers ----

async function hkdf(salt, ikm, info, len) {
  // Browsers accept a null salt; Node's WebCrypto requires a buffer. Normalize
  // null to an empty Uint8Array (equivalent to the HKDF default zero-salt).
  const saltBuf = salt == null ? new Uint8Array(0) : salt;
  const key = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  const out = await crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: saltBuf, info },
    key,
    len * 8
  );
  return new Uint8Array(out);
}

async function deriveChain(rk) {
  return hkdf(null, rk, L2_CHAIN_INFO, 32);
}

async function deriveMsgKey(ck, counter) {
  const key = await hkdf(null, ck, L2_MSG_INFO, 32);
  for (let i = 0; i < 32; i++) key[i] ^= (counter + i) & 0xff;
  return key;
}

async function importPublic(bytes) {
  return crypto.subtle.importKey('raw', bytes, { name: 'ECDH', namedCurve: 'X25519' }, false, []);
}

/** Generate a static X25519 identity keypair. Returns { privateKey, publicKey }. */
export async function generateIdentity() {
  const pair = await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'X25519' },
    true,
    ['deriveKey', 'deriveBits']
  );
  const pub = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey));
  return { privateKey: pair.privateKey, publicKey: pub };
}

/** Export a static private key to raw bytes (for cookie storage). */
export async function exportPrivate(key) {
  return new Uint8Array(await crypto.subtle.exportKey('pkcs8', key));
}

/** Import a static private key from raw pkcs8 bytes. */
export async function importPrivate(bytes) {
  return crypto.subtle.importKey('pkcs8', bytes, { name: 'ECDH', namedCurve: 'X25519' }, true, [
    'deriveKey',
    'deriveBits',
  ]);
}
