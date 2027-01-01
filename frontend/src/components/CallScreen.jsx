import React, { useState, useEffect, useRef, useCallback } from 'react';
import {
  Phone,
  PhoneOff,
  PhoneIncoming,
  Mic,
  MicOff,
  Monitor,
  Volume2,
  Lock,
  Network,
  ArrowLeft,
} from 'lucide-react';
import { calls, auth } from '../lib/api';
import { openSession } from '../lib/webtransport';
import { SessionEnvelope, RatchetEnvelope, importPrivate } from '../lib/crypto';
import {
  captureAudio,
  captureScreen,
  createAudioSender,
  createAudioReceiver,
  createScreenShareSender,
  createScreenShareReceiver,
  CODEC_PREFERENCES,
} from '../lib/media';

// ---- hex helpers (for the identity key exchange) ----
function bytesToHex(bytes) {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}
function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}

// Call state machine: ringing → connecting → active → ended/declined/dropped
const CALL_PHASES = {
  ringing: 'Incoming call…',
  calling: 'Calling…',
  connecting: 'Connecting over QUIC…',
  active: null, // uses timer
  ended: 'Call ended',
  declined: 'Call declined',
  dropped: 'Call dropped',
  failed: 'Call failed',
};

/**
 * CallScreen — the full call UI handling both caller and callee roles.
 *
 * ## Call flow (Alice → Bob)
 *
 * **Caller (Alice):**
 *   1. Starts a call → call enters `ringing` on the server
 *   2. Shows "Calling…" and polls the call status
 *   3. If callee accepts → "Connecting…" → WebTransport established → "Connected"
 *   4. If callee declines → "Call declined" → caller sees end flag
 *   5. Can hang up → "Call ended"
 *   6. If network drops → "Call dropped"
 *
 * **Callee (Bob):**
 *   1. Receives incoming call notification → shows caller UI with Accept/Decline
 *   2. Accept → "Connecting…" → WebTransport established → "Connected"
 *   3. Decline → "Call declined" → caller sees the decline
 *   4. Can hang up → "Call ended"
 *   5. If network drops → "Call dropped"
 *
 * ## Permissions
 *   - Permission is checked before the call starts (start_call → can_call)
 *   - Re-checked when accepting (accept_call → are_friends)
 *   - Re-checked mid-call via periodic calls.permission() checks
 *   - If permission is revoked mid-call, the call is force-ended
 *
 * ## Call drop
 *   - If WebTransport closes unexpectedly, the call is marked as dropped
 *   - The client reports the drop to the server and shows the drop UI
 *
 * Media uses WebTransport/QUIC (no WebRTC). Seal: 2-layer E2EE
 * (Layer 1 ECDH+AES-GCM, Layer 2 ratchet) before sending.
 */
export default function CallScreen({ call, role, onEnd }) {
  const [phase, setPhase] = useState(role === 'caller' ? 'calling' : 'ringing');
  const [elapsed, setElapsed] = useState(0);
  const [muted, setMuted] = useState(false);
  const [sharing, setSharing] = useState(false);
  const [codec, setCodec] = useState('initializing…');
  const [error, setError] = useState('');

  const sessionRef = useRef(null);
  const layer1Ref = useRef(null);
  const layer2Ref = useRef(null);
  const audioSenderRef = useRef(null);
  const audioReceiverRef = useRef(null);
  const screenSenderRef = useRef(null);
  const screenReceiverRef = useRef(null);
  const audioCtxRef = useRef(null);
  const localStreamRef = useRef(null);
  const screenContainerRef = useRef(null);
  const timerRef = useRef(null);
  const pollRef = useRef(null);
  const permissionRef = useRef(null);
  const phaseRef = useRef(phase);

  // Keep phaseRef in sync with phase
  useEffect(() => { phaseRef.current = phase; }, [phase]);

  const startTimer = useCallback(() => {
    const start = Date.now();
    timerRef.current = setInterval(() => {
      const s = Math.floor((Date.now() - start) / 1000);
      setElapsed(s);
    }, 1000);
  }, []);

  const stopTimer = useCallback(() => {
    if (timerRef.current) { clearInterval(timerRef.current); timerRef.current = null; }
  }, []);

  const cleanup = useCallback(() => {
    stopTimer();
    if (pollRef.current) { clearInterval(pollRef.current); pollRef.current = null; }
    if (permissionRef.current) { clearInterval(permissionRef.current); permissionRef.current = null; }
    audioSenderRef.current?.stop();
    screenSenderRef.current?.stop();
    localStreamRef.current?.getTracks().forEach((t) => t.stop());
    sessionRef.current?.close();
  }, [stopTimer]);

  // Report a call drop to the server and transition to dropped phase.
  const reportDrop = useCallback(async (reason) => {
    const currentPhase = phaseRef.current;
    if (currentPhase === 'ended' || currentPhase === 'declined' ||
        currentPhase === 'dropped' || currentPhase === 'failed') return;
    setError(reason);
    setPhase('dropped');
    stopTimer();
    try {
      await calls.drop(call.token);
    } catch { /* best-effort */ }
  }, [call.token, stopTimer]);

  // ---- Caller flow: poll for callee response ----
  const startCallerFlow = useCallback(async () => {
    try {
      // Poll the call status until the callee responds or the call ends.
      pollRef.current = setInterval(async () => {
        try {
          const data = await calls.status(call.token);
          const st = data.status;
          if (st === 'connecting' || (st === 'active' && phaseRef.current === 'calling')) {
            // Callee accepted — proceed to connect.
            setPhase('connecting');
            // Start the WebTransport + E2EE handshake.
            await startMediaSession();
          } else if (st === 'declined') {
            setPhase('declined');
            cleanup();
            onEnd();
          } else if (st === 'ended' || st === 'dropped' || st === 'failed') {
            setPhase(st === 'dropped' ? 'dropped' : st === 'failed' ? 'failed' : 'ended');
            cleanup();
            onEnd();
          }
          // If still 'ringing', keep polling.
        } catch {
          // Server unreachable — report drop.
          reportDrop('Lost connection to server');
        }
      }, 2000);
    } catch (err) {
      setError(err.message);
      setPhase('failed');
    }
  }, [call.token, cleanup, onEnd, reportDrop]);

  // ---- Establish WebTransport + 2-layer E2EE + media ----
  const startMediaSession = useCallback(async () => {
    try {
      setError('');

      // 1. Open WebTransport session (QUIC, no WebRTC/WS).
      const session = await openSession(call.token, call.callerId || call.calleeId || '');
      sessionRef.current = session;
      await session.open();

      // 2. Load the registered identity from the encrypted cookie.
      const idRes = await auth.identity();
      const identityPrivate = await importPrivate(hexToBytes(idRes.private));
      const identityPublic = hexToBytes(idRes.public);

      // 3. Layer 1: ephemeral session envelope.
      const layer1 = new SessionEnvelope();
      await layer1.init();
      layer1Ref.current = layer1;

      // 4. Handshake: wait for peer's hello.
      let handshakeResolve;
      const handshakeDone = new Promise((res) => { handshakeResolve = res; });
      let peerHello = null;
      session.onMessage('signal', (payload) => {
        try {
          const msg = JSON.parse(new TextDecoder().decode(payload));
          if (msg.l1 && msg.id) {
            peerHello = msg;
            handshakeResolve();
          }
        } catch { /* ignore malformed signal */ }
      });

      // 5. Send our hello.
      const hello = JSON.stringify({
        l1: bytesToHex(layer1.publicKey),
        id: bytesToHex(identityPublic),
      });
      await session.send('signal', new TextEncoder().encode(hello));

      // 6. Wait for peer's hello, then establish Layer 2 + Layer 1.
      await handshakeDone;

      const layer2 = new RatchetEnvelope(identityPrivate, hexToBytes(peerHello.id));
      await layer2.init();
      layer2Ref.current = layer2;
      await layer1.establish(hexToBytes(peerHello.l1));

      setCodec(`${CODEC_PREFERENCES.audio[0]} / ${CODEC_PREFERENCES.video[0]}`);

      // 7. Start audio.
      const audioCtx = new AudioContext();
      audioCtxRef.current = audioCtx;
      const { stream, codec: aCodec } = await captureAudio();
      localStreamRef.current = stream;
      setCodec(`audio:${aCodec} · video:${CODEC_PREFERENCES.video[0]}`);
      const audioSender = createAudioSender(session, layer1, layer2, stream);
      audioSender.start();
      audioSenderRef.current = audioSender;

      const audioReceiver = createAudioReceiver(layer1, layer2, audioCtx);
      session.onMessage('audio', (payload) => audioReceiver.handleSealed(payload));
      audioReceiverRef.current = audioReceiver;

      // 8. Screen share receiver.
      const screenReceiver = createScreenShareReceiver(layer1, layer2, screenContainerRef.current);
      session.onMessage('screen', (payload) => screenReceiver.handleSealed(payload));
      screenReceiverRef.current = screenReceiver;

      // 9. Transition to active.
      setPhase('active');
      startTimer();

      // 10. Monitor WebTransport health for drops.
      session.transport.closed.then(() => {
        if (phaseRef.current === 'active' || phaseRef.current === 'connecting') {
          reportDrop('Connection lost');
        }
      });

      // 11. Mid-call permission check (every 15s).
      permissionRef.current = setInterval(async () => {
        try {
          const perm = await calls.permission(call.token);
          if (perm.permission === 'revoked') {
            setPhase('failed');
            cleanup();
            onEnd();
          }
        } catch { /* ignore transient errors */ }
      }, 15000);
    } catch (err) {
      setError(err.message);
      setPhase('failed');
      cleanup();
    }
  }, [call, startTimer, cleanup, onEnd, reportDrop]);

  // ---- Callee flow: Accept or Decline ----
  const handleAccept = useCallback(async () => {
    try {
      setError('');
      await calls.accept(call.token);
      setPhase('connecting');
      await startMediaSession();
    } catch (err) {
      setError(err.message);
      setPhase('failed');
    }
  }, [call.token, startMediaSession]);

  const handleDecline = useCallback(async () => {
    try {
      await calls.decline(call.token);
    } catch { /* best-effort */ }
    setPhase('declined');
    cleanup();
    onEnd();
  }, [call.token, cleanup, onEnd]);

  // ---- Caller init ----
  useEffect(() => {
    if (role === 'caller') {
      startCallerFlow();
    }
    return () => cleanup();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // ---- Callee init: wait for the call to arrive ----
  // The App component passes the incoming call; the callee shows Accept/Decline.
  // No auto-connect — the callee must explicitly accept.

  const handleMute = () => {
    const next = !muted;
    setMuted(next);
    if (localStreamRef.current) {
      localStreamRef.current.getAudioTracks().forEach((t) => (t.enabled = !next));
    }
  };

  const handleScreenShare = async () => {
    if (sharing) {
      screenSenderRef.current?.stop();
      setSharing(false);
      return;
    }
    try {
      const { stream, codec: sCodec } = await captureScreen();
      const sender = createScreenShareSender(
        sessionRef.current,
        layer1Ref.current,
        layer2Ref.current,
        stream
      );
      sender.start();
      screenSenderRef.current = sender;
      setSharing(true);
      setCodec(`sharing:${sCodec}`);
    } catch {
      setError('Screen share denied or failed');
    }
  };

  const handleEnd = async () => {
    try {
      await calls.end(call.token);
    } catch { /* ignore */ }
    setPhase('ended');
    cleanup();
    onEnd();
  };

  const formatTime = (s) => {
    const m = Math.floor(s / 60);
    const sec = s % 60;
    return `${String(m).padStart(2, '0')}:${String(sec).padStart(2, '0')}`;
  };

  const isTerminal = phase === 'ended' || phase === 'declined' ||
                     phase === 'dropped' || phase === 'failed';

  const displayName = role === 'caller'
    ? (call.calleeName || call.calleeId || 'Call')
    : (call.callerName || call.callerId || 'Call');

  return (
    <div className="call-screen">
      <div className="call-header">
        <button className="icon-btn" onClick={handleEnd} title="Back">
          <ArrowLeft size={20} />
        </button>
        <div className="call-timer">
          {phase === 'active' ? formatTime(elapsed) : CALL_PHASES[phase] || phase}
        </div>
        <div style={{ width: 40 }} />
      </div>

      <div className="call-body">
        <div className="call-avatar-lg" style={{
          background: role === 'caller'
            ? 'linear-gradient(135deg, #6c8cff 0%, #9d6cff 100%)'
            : 'linear-gradient(135deg, #9d6cff 0%, #6c8cff 100%)',
        }}>
          <span>{displayName.charAt(0).toUpperCase()}</span>
        </div>
        <div className="call-name">{displayName.slice(0, 16)}</div>
        <div className="call-status">
          {phase === 'active' ? 'E2EE · QUIC · WebTransport' : CALL_PHASES[phase] || phase}
        </div>
      </div>

      {/* Codec indicator */}
      {phase === 'active' && (
        <div className="codec-bar">
          <span className="codec-chip" style={{ display: 'flex', alignItems: 'center', gap: 5 }}>
            <Lock size={12} /> 2-layer E2EE
          </span>
          <span className="codec-chip" style={{ display: 'flex', alignItems: 'center', gap: 5 }}>
            <Network size={12} /> QUIC
          </span>
          <span className="codec-chip">{codec}</span>
        </div>
      )}

      {/* Screen share overlay */}
      {sharing && <div className="screen-share-overlay" ref={screenContainerRef} />}

      {error && <div className="toast" style={{ bottom: 130 }}>{error}</div>}

      {/* ---- Callee: Accept / Decline UI ---- */}
      {phase === 'ringing' && (
        <div className="call-controls column">
          <button className="ctrl-btn on wide" onClick={handleAccept} title="Accept call"
            style={{ background: 'var(--success)', boxShadow: '0 6px 20px rgba(52,211,153,0.4)' }}>
            <PhoneIncoming size={24} /> Accept
          </button>
          <button className="ctrl-btn end wide" onClick={handleDecline} title="Decline call">
            <PhoneOff size={24} /> Decline
          </button>
        </div>
      )}

      {/* ---- Caller: waiting UI ---- */}
      {(phase === 'calling' || phase === 'connecting') && (
        <div className="call-controls column">
          <div style={{ fontSize: 14, color: 'var(--text-dim)' }}>
            {phase === 'calling' ? 'Waiting for the other person to answer…' : 'Establishing secure connection…'}
          </div>
          <button className="ctrl-btn end wide" onClick={handleEnd} title="Cancel call">
            <PhoneOff size={24} /> Cancel
          </button>
        </div>
      )}

      {/* ---- Active call controls ---- */}
      {phase === 'active' && (
        <div className="call-controls">
          <button
            className={`ctrl-btn ${muted ? 'on' : ''}`}
            onClick={handleMute}
            title="Mute"
          >
            {muted ? <MicOff size={26} /> : <Mic size={26} />}
          </button>
          <button
            className={`ctrl-btn ${sharing ? 'on' : ''}`}
            onClick={handleScreenShare}
            title="Screen share"
          >
            <Monitor size={26} />
          </button>
          <button className="ctrl-btn" title="Speaker">
            <Volume2 size={26} />
          </button>
          <button className="ctrl-btn end" onClick={handleEnd} title="End call">
            <PhoneOff size={26} />
          </button>
        </div>
      )}

      {/* ---- Terminal state: end flag ---- */}
      {isTerminal && (
        <div className="call-controls column">
          <div style={{
            fontSize: 16,
            fontWeight: 600,
            padding: '14px 28px',
            borderRadius: 12,
            textAlign: 'center',
            color: '#fff',
            background: phase === 'dropped' ? '#7f1d1d' : phase === 'declined' ? '#78350f' : '#374151',
          }}>
            {CALL_PHASES[phase]}
          </div>
          <button className="ctrl-btn end wide" onClick={onEnd} title="Back to contacts">
            <ArrowLeft size={22} /> Back to contacts
          </button>
        </div>
      )}
    </div>
  );
}
