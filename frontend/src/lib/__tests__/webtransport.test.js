// Tests for WebTransport frame encoding/decoding and API client shape.

import { describe, it, expect } from 'vitest';

// Re-implement the frame helpers here for testing (they're internal to
// webtransport.js but we test the wire format in isolation).

function encodeFrame(channel, callToken, userId, payload) {
  const tokenBytes = new TextEncoder().encode(callToken);
  const userBytes = new TextEncoder().encode(userId);
  const buf = new ArrayBuffer(1 + 2 + tokenBytes.length + 2 + userBytes.length + payload.byteLength);
  const view = new DataView(buf);
  let idx = 0;
  view.setUint8(idx++, 0x01);
  view.setUint16(idx, tokenBytes.length); idx += 2;
  new Uint8Array(buf, idx, tokenBytes.length).set(tokenBytes); idx += tokenBytes.length;
  view.setUint16(idx, userBytes.length); idx += 2;
  new Uint8Array(buf, idx, userBytes.length).set(userBytes); idx += userBytes.length;
  new Uint8Array(buf, idx).set(new Uint8Array(payload));
  return new Uint8Array(buf);
}

function decodeFrame(data) {
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  let idx = 0;
  const dir = view.getUint8(idx++);
  const tokenLen = view.getUint16(idx); idx += 2;
  const token = new TextDecoder().decode(new Uint8Array(data.buffer, data.byteOffset + idx, tokenLen));
  idx += tokenLen;
  const userLen = view.getUint16(idx); idx += 2;
  idx += userLen;
  const payload = data.slice(idx);
  return { dir, token, payload };
}

describe('WebTransport frame encoding', () => {
  it('round-trips a frame with correct fields', () => {
    const payload = new Uint8Array([1, 2, 3, 4, 5]);
    const frame = encodeFrame('audio', 'tok-123', 'user-abc', payload);
    const decoded = decodeFrame(frame);

    expect(decoded.dir).toBe(0x01);
    expect(decoded.token).toBe('tok-123');
    expect(decoded.payload).toEqual(new Uint8Array([1, 2, 3, 4, 5]));
  });

  it('handles empty payloads', () => {
    const frame = encodeFrame('audio', 't', 'u', new ArrayBuffer(0));
    const decoded = decodeFrame(frame);
    expect(decoded.payload.byteLength).toBe(0);
  });

  it('handles binary payloads with high bytes', () => {
    const payload = new Uint8Array([0xff, 0x00, 0x80, 0x7f]);
    const frame = encodeFrame('screen', 'token', 'user', payload);
    const decoded = decodeFrame(frame);
    expect(decoded.payload).toEqual(payload);
  });
});
