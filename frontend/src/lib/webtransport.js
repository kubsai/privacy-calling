// WebTransport client — the ONLY transport used by the frontend.
// No WebRTC, no WebSockets. WebTransport rides over QUIC (a single UDP
// protocol). This module opens a WebTransport session to the backend's
// `/wt` endpoint, authorizes with the call token + user id, and provides
// bidirectional, low-latency data channels for sealed (double-E2EE) media
// and signaling.

const WT_ENDPOINT = '/wt';

/**
 * Open a WebTransport session for a call.
 * @param {string} callToken  - the high-entropy call bearer (no room id).
 * @param {string} userId     - the authenticated user's id.
 * @returns {Promise<WebTransportSession>}
 */
export async function openSession(callToken, userId) {
  const url = `${WT_ENDPOINT}?call_token=${encodeURIComponent(callToken)}&user_id=${encodeURIComponent(userId)}`;

  if (!('WebTransport' in window)) {
    throw new Error(
      'WebTransport is not supported in this browser. Use a Chromium-based browser (Chrome, Edge) for QUIC calling.'
    );
  }

  const transport = new WebTransport(url, {
    // The backend enforces TLS 1.3; WebTransport requires a secure context.
    allowUnreliable: false,
  });

  await transport.ready;

  const session = new WebTransportSession(transport, callToken, userId);
  return session;
}

export class WebTransportSession {
  constructor(transport, callToken, userId) {
    this.transport = transport;
    this.callToken = callToken;
    this.userId = userId;
    this.handlers = new Map(); // channel -> handler
    this.writer = null; // single writer for the 'data' stream
    this.closed = false;

    transport.closed.then(() => {
      this.closed = true;
      this.handlers.clear();
    });
  }

  /**
   * Open the single bidirectional 'data' stream used for ALL channels
   * (signal + media). The relay pipes bytes between the two participants;
   * each frame carries its channel name so the receiver can route it.
   */
  async open() {
    if (this.writer) return;
    const stream = await this.transport.createBidirectionalStream('data');
    this.writer = stream.writable.getWriter();
    this._readLoop(stream.readable.getReader());
  }

  async _readLoop(reader) {
    try {
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        if (value) {
          const frame = decodeFrame(value);
          if (frame && frame.channel) {
            const handler = this.handlers.get(frame.channel);
            if (handler) handler(frame.payload);
          }
        }
      }
    } catch (e) {
      if (!this.closed) console.warn('WebTransport read loop error:', e);
    }
  }

  /** Send a sealed frame to the peer through the relay. */
  async send(name, payload) {
    if (this.closed) throw new Error('session closed');
    if (!this.writer) throw new Error('data stream not open; call open() first');
    const frame = encodeFrame(name, this.callToken, this.userId, payload);
    await this.writer.write(frame);
  }

  onMessage(name, handler) {
    this.handlers.set(name, handler);
  }

  async close() {
    if (this.closed) return;
    try {
      await this.writer?.close();
    } catch {
      /* ignore */
    }
    try {
      await this.transport.close();
    } catch {
      /* ignore */
    }
  }
}

// ---- frame encoding ----
//
// Frame layout (matches the backend's dispatch_frame parser):
//   [1B: dir] [2B BE: channel_len] [channel]
//   [2B BE: call_token_len] [call_token]
//   [2B BE: user_id_len] [user_id] [payload...]
// The channel name lets the receiver route each message to the right handler.

function encodeFrame(channel, callToken, userId, payload) {
  const channelBytes = new TextEncoder().encode(channel);
  const tokenBytes = new TextEncoder().encode(callToken);
  const userBytes = new TextEncoder().encode(userId);
  const buf = new ArrayBuffer(
    1 + 2 + channelBytes.length + 2 + tokenBytes.length + 2 + userBytes.length + payload.byteLength
  );
  const view = new DataView(buf);
  let idx = 0;
  view.setUint8(idx++, 0x01); // direction: media / signal
  view.setUint16(idx, channelBytes.length); idx += 2;
  new Uint8Array(buf, idx, channelBytes.length).set(channelBytes); idx += channelBytes.length;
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
  const channelLen = view.getUint16(idx); idx += 2;
  const channel = new TextDecoder().decode(
    new Uint8Array(data.buffer, data.byteOffset + idx, channelLen)
  );
  idx += channelLen;
  const tokenLen = view.getUint16(idx); idx += 2;
  const token = new TextDecoder().decode(
    new Uint8Array(data.buffer, data.byteOffset + idx, tokenLen)
  );
  idx += tokenLen;
  const userLen = view.getUint16(idx); idx += 2;
  idx += userLen;
  const payload = data.slice(idx);
  return { dir, channel, token, payload };
}
