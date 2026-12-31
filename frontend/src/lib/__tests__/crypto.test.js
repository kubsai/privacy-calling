// Tests for the frontend 2-layer E2EE crypto (WebCrypto).
// Run with: npm test

import { describe, it, expect } from 'vitest';
import { SessionEnvelope, RatchetEnvelope, generateIdentity } from '../crypto';

describe('Layer 1: SessionEnvelope (ECDH + AES-256-GCM)', () => {
  it('round-trips a sealed message', async () => {
    const a = new SessionEnvelope();
    const b = new SessionEnvelope();
    await a.init();
    await b.init();
    await a.establish(b.publicKey);
    await b.establish(a.publicKey);

    const sealed = await a.seal(new TextEncoder().encode('hello world'));
    const open = await b.open(sealed);
    expect(new TextDecoder().decode(open)).toBe('hello world');
  });

  it('fails to open with the wrong peer key', async () => {
    const a = new SessionEnvelope();
    const b = new SessionEnvelope();
    const c = new SessionEnvelope();
    await a.init();
    await b.init();
    await c.init();
    await a.establish(b.publicKey);
    await c.establish(a.publicKey);
    const sealed = await a.seal(new TextEncoder().encode('secret'));
    await expect(c.open(sealed)).rejects.toBeTruthy();
  });
});

describe('Layer 2: RatchetEnvelope (DH ratchet + KDF chain)', () => {
  it('round-trips with ratchet header then continuation', async () => {
    const idA = await generateIdentity();
    const idB = await generateIdentity();

    const a = new RatchetEnvelope(idA.privateKey, idB.publicKey);
    const b = new RatchetEnvelope(idB.privateKey, idA.publicKey);
    await a.init();
    await b.init();

    // First message: ratchet header (0x01).
    const sealed1 = await a.seal(new TextEncoder().encode('first'));
    expect(sealed1[0]).toBe(0x01);
    const open1 = await b.open(sealed1);
    expect(new TextDecoder().decode(open1)).toBe('first');

    // Reply: B ratchets in the opposite direction.
    const sealed2 = await b.seal(new TextEncoder().encode('reply'));
    expect(sealed2[0]).toBe(0x01);
    const open2 = await a.open(sealed2);
    expect(new TextDecoder().decode(open2)).toBe('reply');

    // Continuation: no ratchet header (0x00).
    const sealed3 = await a.seal(new TextEncoder().encode('continuation'));
    expect(sealed3[0]).toBe(0x00);
    const open3 = await b.open(sealed3);
    expect(new TextDecoder().decode(open3)).toBe('continuation');
  });

  it('rejects a continuation without a prior ratchet header', async () => {
    const idA = await generateIdentity();
    const idB = await generateIdentity();
    const a = new RatchetEnvelope(idA.privateKey, idB.publicKey);
    const b = new RatchetEnvelope(idB.privateKey, idA.publicKey);
    await a.init();
    await b.init();

    await a.seal(new TextEncoder().encode('x')); // A ratchets
    const cont = await a.seal(new TextEncoder().encode('y')); // continuation
    expect(cont[0]).toBe(0x00);
    // Fresh B that never saw A's ratchet header cannot open continuation.
    await expect(b.open(cont)).rejects.toBeTruthy();
  });
});

describe('identity keys', () => {
  it('generates unique keypairs', async () => {
    const a = await generateIdentity();
    const b = await generateIdentity();
    expect(a.publicKey).not.toEqual(b.publicKey);
    expect(a.publicKey.length).toBe(32);
  });
});
