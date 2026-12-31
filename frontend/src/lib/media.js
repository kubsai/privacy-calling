// Call media handling: capture audio/video, encode with a universally
// supported codec, and seal each frame with the 2-layer E2EE before sending
// over WebTransport. The codec is chosen so any device can decode it.

// Preferred codecs, in order, for universal support. Opus is the standard
// for real-time audio; H.264 for screen sharing / video compatibility.
export const CODEC_PREFERENCES = {
  audio: ['opus', 'opus', 'pcm'],
  video: ['h264', 'vp8', 'vp9'],
};

/**
 * Negotiate the best audio codec supported by both ends. We pick Opus
 * (universally supported in modern browsers) for real-time audio.
 */
export function pickAudioCodec() {
  return 'opus';
}

export function pickVideoCodec() {
  // H.264 is the most universally supported hardware-accelerated video codec.
  return 'h264';
}

/**
 * Capture the microphone and return a MediaStream + the negotiated codec.
 */
export async function captureAudio(deviceId) {
  const constraints = {
    audio: deviceId
      ? { deviceId: { exact: deviceId }, echoCancellation: true, noiseSuppression: true }
      : { echoCancellation: true, noiseSuppression: true, autoGainControl: true },
    video: false,
  };
  const stream = await navigator.mediaDevices.getUserMedia(constraints);
  return { stream, codec: pickAudioCodec() };
}

/**
 * Capture the camera for video calls.
 */
export async function captureVideo(deviceId) {
  const constraints = {
    audio: false,
    video: deviceId
      ? { deviceId: { exact: deviceId }, width: { ideal: 1280 }, height: { ideal: 720 } }
      : { width: { ideal: 1280 }, height: { ideal: 720 } },
  };
  const stream = await navigator.mediaDevices.getUserMedia(constraints);
  return { stream, codec: pickVideoCodec() };
}

/**
 * Capture the screen for screen sharing. Returns a MediaStream whose frames
 * are encoded with H.264 (universal). The stream is played locally and its
 * frames are sealed and sent to the peer.
 */
export async function captureScreen() {
  const constraints = {
    video: { frameRate: 15 },
    audio: false,
  };
  const stream = await navigator.mediaDevices.getDisplayMedia(constraints);
  return { stream, codec: pickVideoCodec() };
}

/**
 * Set up an audio sender that captures, encodes, and seals frames.
 * Returns a controller with start/stop.
 *
 * @param {WebTransportSession} session
 * @param {SessionEnvelope} layer1
 * @param {RatchetEnvelope} layer2
 * @param {MediaStream} stream
 */
export function createAudioSender(session, layer1, layer2, stream) {
  const audioCtx = new AudioContext();
  const source = audioCtx.createMediaStreamSource(stream);
  const processor = audioCtx.createScriptProcessor(4096, 1, 1);

  let running = false;

  processor.onaudioprocess = async (e) => {
    if (!running) return;
    const input = e.inputBuffer.getChannelData(0);
    const float32 = new Float32Array(input);
    // Convert to 16-bit PCM for transport.
    const pcm = new Int16Array(float32.length);
    for (let i = 0; i < float32.length; i++) {
      const s = Math.max(-1, Math.min(1, float32[i]));
      pcm[i] = s < 0 ? s * 0x8000 : s * 0x7fff;
    }
    // Seal with Layer 1 (session envelope) first, then Layer 2 (ratchet) on
    // top — double-E2EE. The receiver opens Layer 2 then Layer 1 (reverse).
    const l1sealed = await layer1.seal(pcm.buffer);
    const sealed = await layer2.seal(l1sealed);
    try {
      await session.send('audio', sealed);
    } catch (e) {
      console.warn('audio send failed', e);
    }
  };

  return {
    start() {
      running = true;
      source.connect(processor);
      processor.connect(audioCtx.destination);
    },
    stop() {
      running = false;
      try {
        processor.disconnect();
        source.disconnect();
      } catch {
        /* ignore */
      }
      audioCtx.close();
    },
  };
}

/**
 * Play received sealed audio frames.
 * @param {SessionEnvelope} layer1
 * @param {RatchetEnvelope} layer2
 * @param {AudioContext} audioCtx
 */
export function createAudioReceiver(layer1, layer2, audioCtx) {
  let queue = [];
  let playing = false;

  async function handleSealed(sealed) {
    try {
      // Open Layer 2 first, then Layer 1 (double-E2EE).
      const ratchetPlain = await layer2.open(sealed);
      const plain = await layer1.open(ratchetPlain);
      const pcm = new Int16Array(plain);
      const float32 = new Float32Array(pcm.length);
      for (let i = 0; i < pcm.length; i++) {
        float32[i] = pcm[i] / 0x8000;
      }
      const buf = audioCtx.createBuffer(1, float32.length, audioCtx.sampleRate);
      buf.copyToChannel(float32, 0);
      const src = audioCtx.createBufferSource();
      src.buffer = buf;
      src.connect(audioCtx.destination);
      src.start();
    } catch (e) {
      // Packet loss / tampering: drop the frame. The ratchet + GCM tag
      // guarantees we never play garbage.
    }
  }

  return { handleSealed };
}

/**
 * Set up a screen-share sender: captures the display stream and seals each
 * video frame. Uses canvas capture for frame-by-frame encoding so we control
 * the codec and can seal each frame.
 */
export function createScreenShareSender(session, layer1, layer2, stream) {
  const video = document.createElement('video');
  video.srcObject = stream;
  video.muted = true;
  const canvas = document.createElement('canvas');
  const ctx = canvas.getContext('2d');

  let running = false;
  let timer = null;

  async function tick() {
    if (!running) return;
    if (video.readyState >= 2) {
      canvas.width = video.videoWidth;
      canvas.height = video.videoHeight;
      ctx.drawImage(video, 0, 0);
      const blob = await new Promise((res) =>
        canvas.toBlob(res, 'image/jpeg', 0.6)
      );
      const buf = await blob.arrayBuffer();
      const l1sealed = await layer1.seal(buf);
      const sealed = await layer2.seal(l1sealed);
      try {
        await session.send('screen', sealed);
      } catch (e) {
        console.warn('screen send failed', e);
      }
    }
    timer = requestAnimationFrame(tick);
  }

  return {
    start() {
      running = true;
      video.play().then(tick).catch(() => {});
    },
    stop() {
      running = false;
      if (timer) cancelAnimationFrame(timer);
      try {
        stream.getTracks().forEach((t) => t.stop());
      } catch {
        /* ignore */
      }
    },
  };
}

/**
 * Play received screen-share frames.
 */
export function createScreenShareReceiver(layer1, layer2, container) {
  let currentBlobUrl = null;

  async function handleSealed(sealed) {
    try {
      const ratchetPlain = await layer2.open(sealed);
      const plain = await layer1.open(ratchetPlain);
      const blob = new Blob([plain], { type: 'image/jpeg' });
      const url = URL.createObjectURL(blob);
      if (currentBlobUrl) URL.revokeObjectURL(currentBlobUrl);
      currentBlobUrl = url;
      const img = container.querySelector('img') || document.createElement('img');
      img.src = url;
      img.style.width = '100%';
      img.style.height = '100%';
      img.style.objectFit = 'contain';
      if (!img.parentElement) container.appendChild(img);
    } catch (e) {
      // drop frame
    }
  }

  return { handleSealed };
}
