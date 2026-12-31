// Test-only shim: Node's WebCrypto (crypto.subtle) does NOT support X25519,
// but browsers DO. This shim patches ONLY the ECDH+X25519 operations using
// Node's native `crypto` module, delegating everything else (AES-GCM, HKDF,
// SHA-256) to the original Node WebCrypto. Production code stays pure
// WebCrypto and runs natively in browsers.

import { webcrypto, generateKeyPairSync, createPublicKey, createPrivateKey, diffieHellman } from 'node:crypto';

const X25519_SPKI_PREFIX = Buffer.from('302a300506032b656e032100', 'hex'); // 12 bytes

function isX25519(params) {
  return params && params.name === 'ECDH' && params.namedCurve === 'X25519';
}

function wrapKey(keyObj, type, isPrivate) {
  return {
    _x25519: true,
    type,
    isPrivate,
    key: keyObj,
  };
}

async function patchedGenerateKey(algorithm, extractable, keyUsages) {
  if (isX25519(algorithm)) {
    const { publicKey, privateKey } = generateKeyPairSync('x25519');
    return {
      privateKey: wrapKey(privateKey, 'pkcs8', true),
      publicKey: wrapKey(publicKey, 'spki', false),
    };
  }
  return origGenerateKey(algorithm, extractable, keyUsages);
}

async function patchedExportKey(format, key) {
  if (key && key._x25519) {
    if (format === 'raw') {
      if (key.isPrivate) throw new Error('raw export not allowed for private');
      // Node can't export X25519 public as 'raw'; export SPKI DER and strip
      // the 12-byte prefix to get the raw 32-byte public key.
      const der = key.key.export({ format: 'der', type: 'spki' });
      return der.subarray(X25519_SPKI_PREFIX.length);
    }
    if (format === 'pkcs8' && key.isPrivate) {
      return key.key.export({ format: 'pkcs8' });
    }
    if (format === 'der') {
      return key.key.export({ format: 'der', type: key.isPrivate ? 'pkcs8' : 'spki' });
    }
  }
  return origExportKey(format, key);
}

async function patchedImportKey(format, keyData, algorithm, extractable, keyUsages) {
  if (isX25519(algorithm)) {
    const buf = Buffer.from(keyData);
    if (format === 'raw') {
      // raw 32-byte public -> wrap into SPKI DER for Node.
      const spki = Buffer.concat([X25519_SPKI_PREFIX, buf]);
      const pubKey = createPublicKey({ key: spki, format: 'der', type: 'spki' });
      return wrapKey(pubKey, 'spki', false);
    }
    if (format === 'pkcs8') {
      const privKey = createPrivateKey({ key: buf, format: 'pkcs8' });
      return wrapKey(privKey, 'pkcs8', true);
    }
    if (format === 'der') {
      const key = createPublicKey({ key: buf, format: 'der', type: 'spki' });
      return wrapKey(key, 'spki', false);
    }
  }
  return origImportKey(format, keyData, algorithm, extractable, keyUsages);
}

async function patchedDeriveBits(algorithm, baseKey, length) {
  if (algorithm && algorithm.name === 'ECDH' && baseKey && baseKey._x25519) {
    const publicKey = algorithm.public;
    if (!publicKey || !publicKey._x25519) {
      throw new Error('ECDH public key must be X25519');
    }
    const shared = diffieHellman({
      privateKey: baseKey.key,
      publicKey: publicKey.key,
    });
    return shared;
  }
  return origDeriveBits(algorithm, baseKey, length);
}

const origGenerateKey = webcrypto.subtle.generateKey.bind(webcrypto.subtle);
const origExportKey = webcrypto.subtle.exportKey.bind(webcrypto.subtle);
const origImportKey = webcrypto.subtle.importKey.bind(webcrypto.subtle);
const origDeriveBits = webcrypto.subtle.deriveBits.bind(webcrypto.subtle);

// Patch the global crypto.subtle (Node exposes it as globalThis.crypto).
const subtle = globalThis.crypto.subtle;
subtle.generateKey = patchedGenerateKey;
subtle.exportKey = patchedExportKey;
subtle.importKey = patchedImportKey;
subtle.deriveBits = patchedDeriveBits;

export {};
