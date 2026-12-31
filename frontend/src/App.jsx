import React, { useState, useEffect, useCallback, useRef } from 'react';
import AuthScreen from './components/AuthScreen';
import ContactScreen from './components/ContactScreen';
import CallScreen from './components/CallScreen';
import StatusPage from './components/StatusPage';
import { auth, calls, healthCheck } from './lib/api';

/**
 * App — top-level state machine: not authenticated -> contacts -> call.
 * Phone-app style, single shell. Also supports a status/monitoring page.
 *
 * On mount, runs a health check against the backend. If the backend is
 * unreachable, shows a configuration error screen (the "server couldn't
 * reach" state) with instructions for the administrator to set VITE_API_URL
 * or deploy the backend on the same server.
 *
 * Incoming call detection: while on the contacts screen, the app polls
 * `/calls/incoming` every 3 seconds. When a ringing call is detected for
 * the current user (as callee), it switches to CallScreen with role="callee".
 */
export default function App() {
  const [user, setUser] = useState(null);
  const [checking, setChecking] = useState(true);
  const [backendUp, setBackendUp] = useState(true);
  const [call, setCall] = useState(null); // { token, role, calleeId, calleeName, callerId, callerName }
  const [view, setView] = useState('main'); // 'main' | 'status'
  const [toast, setToast] = useState('');
  const incomingPollRef = useRef(null);

  // On mount: verify the backend is reachable, then check for a session.
  useEffect(() => {
    let cancelled = false;
    (async () => {
      const up = await healthCheck();
      if (cancelled) return;
      setBackendUp(up);
      if (!up) {
        setChecking(false);
        return;
      }
      try {
        const me = await auth.me();
        if (me && me.verified) setUser(me);
      } catch {
        // no session
      } finally {
        if (!cancelled) setChecking(false);
      }
    })();
    return () => { cancelled = true; };
  }, []);

  const showToast = useCallback((msg) => {
    setToast(msg);
    setTimeout(() => setToast(''), 2500);
  }, []);

  const handleAuthed = (res) => {
    setUser({ user_id: res.user_id, verified: true });
    auth.me().then(setUser).catch(() => {});
  };

  const handleLogout = async () => {
    await auth.logout().catch(() => {});
    setUser(null);
    setView('main');
  };

  // ---- Incoming call polling ----
  const checkIncoming = useCallback(async () => {
    if (!user || call) return; // Don't poll during an active call
    try {
      const data = await calls.incoming();
      const incoming = data?.incoming || [];
      if (incoming.length > 0) {
        const inc = incoming[0];
        setCall({
          token: inc.token,
          role: 'callee',
          callerId: inc.caller_id,
          // We don't have the caller's name from the API — show a generic label.
          callerName: inc.caller_id,
        });
      }
    } catch {
      // Ignore transient errors — the poll will try again.
    }
  }, [user, call]);

  useEffect(() => {
    if (user && view === 'main' && !call) {
      checkIncoming();
      incomingPollRef.current = setInterval(checkIncoming, 3000);
    } else if (incomingPollRef.current) {
      clearInterval(incomingPollRef.current);
      incomingPollRef.current = null;
    }
    return () => {
      if (incomingPollRef.current) clearInterval(incomingPollRef.current);
    };
  }, [user, view, call, checkIncoming]);

  // ---- Outgoing call ----
  const startCall = async (peerId, peerName) => {
    showToast('Starting call…');
    try {
      const res = await calls.start(peerId);
      setCall({
        token: res.token,
        role: 'caller',
        calleeId: peerId,
        calleeName: peerName || peerId,
      });
    } catch (err) {
      showToast(err.message);
    }
  };

  const endCall = () => {
    setCall(null);
    // Re-check for any pending incoming calls after ending.
    setTimeout(() => checkIncoming(), 500);
  };

  // ---- Backend unreachable ----
  if (!backendUp && !checking) {
    return (
      <div className="app-shell">
        <div className="auth-screen">
          <div className="auth-logo">⚠️</div>
          <div className="auth-title">Server Unreachable</div>
          <div className="auth-sub">
            The SecuCall backend could not be reached.
          </div>
          <div className="auth-help">
            <p>
              The frontend is running but cannot connect to the backend
              server. An administrator needs to configure the backend URL.
            </p>
            <p>
              <strong>If frontend and backend are on the same server:</strong>
              ensure the backend is running and serving on the expected port.
            </p>
            <p>
              <strong>If they are deployed separately:</strong>
              set the backend URL in the frontend environment file:
            </p>
            <pre>VITE_API_URL=https://your-backend.example.com</pre>
            <p>Then rebuild the frontend and redeploy.</p>
          </div>
        </div>
      </div>
    );
  }

  if (checking) {
    return (
      <div className="app-shell">
        <div className="auth-screen">
          <div className="auth-logo">🔒</div>
          <div className="auth-title">SecuCall</div>
          <div className="auth-sub">Loading…</div>
        </div>
      </div>
    );
  }

  return (
    <div className="app-shell">
      {!user && <AuthScreen onAuthed={handleAuthed} />}
      {user && view === 'status' && <StatusPage onBack={() => setView('main')} />}
      {user && view === 'main' && !call && (
        <ContactScreen
          user={user}
          onCall={startCall}
          onLogout={handleLogout}
          onShowStatus={() => setView('status')}
        />
      )}
      {user && call && (
        <CallScreen call={call} role={call.role} onEnd={endCall} />
      )}
      {toast && <div className="toast">{toast}</div>}
    </div>
  );
}
