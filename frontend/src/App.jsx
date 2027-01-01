import React, { useState, useEffect, useCallback, useRef } from 'react';
import { Users, Inbox, Search, QrCode, User, Activity } from 'lucide-react';
import AuthScreen from './components/AuthScreen';
import ContactScreen from './components/ContactScreen';
import CallScreen from './components/CallScreen';
import StatusPage from './components/StatusPage';
import SearchScreen from './components/SearchScreen';
import RequestsScreen from './components/RequestsScreen';
import QrScreen from './components/QrScreen';
import ProfileScreen from './components/ProfileScreen';
import InviteScreen from './components/InviteScreen';
import { auth, calls, healthCheck, contacts } from './lib/api';

/**
 * App — top-level state machine with a bottom tab navigation.
 *
 * Tabs: Contacts | Requests | Search | QR | Profile (Status is a topbar item).
 *
 * On mount, runs a health check against the backend. If the backend is
 * unreachable, shows a configuration error screen.
 *
 * Incoming call detection: while on a tab (not in a call), the app polls
 * `/calls/incoming` every 3 seconds. When a ringing call is detected for
 * the current user (as callee), it switches to CallScreen with role="callee".
 *
 * Invite handling: reads ?invite=TOKEN from the URL. If present and the
 * user is authenticated, shows the InviteScreen to accept the invite.
 */
export default function App() {
  const [user, setUser] = useState(null);
  const [checking, setChecking] = useState(true);
  const [backendUp, setBackendUp] = useState(true);
  const [call, setCall] = useState(null); // { token, role, calleeId, calleeName, callerId, callerName }
  const [tab, setTab] = useState('contacts'); // contacts | requests | search | qr | profile
  const [view, setView] = useState('main'); // 'main' | 'status'
  const [inviteToken, setInviteToken] = useState(null);
  const [toast, setToast] = useState('');
  const [pendingCount, setPendingCount] = useState(0);
  const incomingPollRef = useRef(null);

  // ---- Read invite token from URL ----
  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const token = params.get('invite');
    if (token) setInviteToken(token);
  }, []);

  // ---- On mount: verify backend, then check session ----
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

  // ---- Refresh pending request count (for the tab badge) ----
  const refreshPending = useCallback(async () => {
    if (!user) return;
    try {
      const data = await contacts.pending();
      setPendingCount((data?.pending || []).length);
    } catch { /* ignore */ }
  }, [user]);

  useEffect(() => {
    if (user) refreshPending();
  }, [user, refreshPending, tab]);

  const handleAuthed = (res) => {
    auth.me().then((me) => {
      setUser(me);
      // Re-check for an invite token after auth.
      const params = new URLSearchParams(window.location.search);
      const token = params.get('invite');
      if (token) setInviteToken(token);
    }).catch(() => {
      setUser({ user_id: res.user_id, verified: true });
    });
  };

  const handleLogout = async () => {
    await auth.logout().catch(() => {});
    setUser(null);
    setTab('contacts');
    setView('main');
    setInviteToken(null);
    // Clear the invite from the URL.
    window.history.replaceState({}, '', window.location.pathname);
  };

  // ---- Incoming call polling ----
  const checkIncoming = useCallback(async () => {
    if (!user || call) return; // Don't poll during an active call
    try {
      const data = await calls.incoming();
      const incoming = data?.incoming || [];
      if (incoming.length > 0) {
        const inc = incoming[0];
        // Look up the caller's name if we have contacts cached.
        let callerName = inc.caller_id;
        try {
          const c = await contacts.list();
          const found = (c?.contacts || []).find((x) => x.user_id === inc.caller_id);
          if (found) callerName = found.display_name;
        } catch { /* ignore */ }
        setCall({
          token: inc.token,
          role: 'callee',
          callerId: inc.caller_id,
          callerName,
        });
      }
    } catch {
      // Ignore transient errors — the poll will try again.
    }
  }, [user, call]);

  useEffect(() => {
    if (user && !call && !inviteToken) {
      checkIncoming();
      incomingPollRef.current = setInterval(checkIncoming, 3000);
    } else if (incomingPollRef.current) {
      clearInterval(incomingPollRef.current);
      incomingPollRef.current = null;
    }
    return () => {
      if (incomingPollRef.current) clearInterval(incomingPollRef.current);
    };
  }, [user, call, inviteToken, checkIncoming]);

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
    setTimeout(() => checkIncoming(), 500);
  };

  const handleInviteAccepted = () => {
    refreshPending();
    // Clear the invite from the URL and go to requests.
    window.history.replaceState({}, '', window.location.pathname);
    setInviteToken(null);
    setTab('requests');
  };

  // ---- Backend unreachable ----
  if (!backendUp && !checking) {
    return (
      <div className="app-shell">
        <div className="auth-screen">
          <div className="auth-logo" style={{ background: 'linear-gradient(135deg, #fb5e7e 0%, #f43f5e 100%)' }}>
            <Activity size={46} strokeWidth={2.2} />
          </div>
          <div className="auth-title">Server Unreachable</div>
          <div className="auth-sub">
            The SecuCall backend could not be reached.
          </div>
          <div className="auth-help" style={{ textAlign: 'left', width: '100%' }}>
            <p style={{ color: 'var(--text-dim)', fontSize: 14, lineHeight: 1.5, marginBottom: 10 }}>
              The frontend is running but cannot connect to the backend server.
            </p>
            <p style={{ color: 'var(--text-dim)', fontSize: 13, lineHeight: 1.5 }}>
              <strong style={{ color: 'var(--text)' }}>If frontend and backend are on the same server:</strong>
              ensure the backend is running and serving on the expected port.
            </p>
            <p style={{ color: 'var(--text-dim)', fontSize: 13, lineHeight: 1.5, marginTop: 8 }}>
              <strong style={{ color: 'var(--text)' }}>If deployed separately:</strong> set the backend URL:
            </p>
            <pre style={{ background: 'var(--bg-elev)', padding: 12, borderRadius: 10, fontSize: 12, overflowX: 'auto' }}>VITE_API_URL=https://your-backend.example.com</pre>
          </div>
        </div>
      </div>
    );
  }

  if (checking) {
    return (
      <div className="app-shell">
        <div className="auth-screen">
          <div className="auth-logo">
            <Activity size={46} strokeWidth={2.2} />
          </div>
          <div className="auth-title">SecuCall</div>
          <div className="auth-sub">Loading…</div>
        </div>
      </div>
    );
  }

  // ---- Invite flow: show invite screen if a token is present ----
  if (user && inviteToken) {
    return (
      <div className="app-shell">
        <div className="topbar">
          <div className="topbar-title">
            <span className="brand-dot" /> Invite
          </div>
        </div>
        <InviteScreen token={inviteToken} onAccepted={handleInviteAccepted} onToast={showToast} />
        {toast && <div className="toast">{toast}</div>}
      </div>
    );
  }

  const tabs = [
    { id: 'contacts', label: 'Contacts', icon: Users },
    { id: 'requests', label: 'Requests', icon: Inbox, badge: pendingCount },
    { id: 'search', label: 'Search', icon: Search },
    { id: 'qr', label: 'QR', icon: QrCode },
    { id: 'profile', label: 'Profile', icon: User },
  ];

  return (
    <div className="app-shell">
      {!user && <AuthScreen onAuthed={handleAuthed} />}

      {user && (
        <>
          {/* Top bar */}
          <div className="topbar">
            <div>
              <div className="topbar-title">
                <span className="brand-dot" />
                {tab === 'contacts' && 'Contacts'}
                {tab === 'requests' && 'Requests'}
                {tab === 'search' && 'Find Friends'}
                {tab === 'qr' && 'QR Code'}
                {tab === 'profile' && 'Profile'}
              </div>
              {tab === 'profile' && user.email && (
                <div className="topbar-sub">{user.email}</div>
              )}
            </div>
            <div className="topbar-actions">
              {view === 'main' && (
                <button className="icon-btn" onClick={() => setView('status')} title="System status">
                  <Activity size={20} />
                </button>
              )}
            </div>
          </div>

          {/* Status page (overlay) */}
          {view === 'status' ? (
            <StatusPage onBack={() => setView('main')} />
          ) : (
            <>
              {tab === 'contacts' && (
                <ContactScreen
                  user={user}
                  onCall={startCall}
                  onLogout={handleLogout}
                  onShowStatus={() => setView('status')}
                  onShowSearch={() => setTab('search')}
                  onToast={showToast}
                />
              )}
              {tab === 'requests' && (
                <RequestsScreen
                  onToast={showToast}
                  onContactsChanged={refreshPending}
                />
              )}
              {tab === 'search' && <SearchScreen onToast={showToast} />}
              {tab === 'qr' && (
                <QrScreen
                  onToast={showToast}
                  onInviteAccepted={handleInviteAccepted}
                />
              )}
              {tab === 'profile' && (
                <ProfileScreen
                  user={user}
                  onUserUpdate={setUser}
                  onLogout={handleLogout}
                  onToast={showToast}
                />
              )}

              {/* Active call takes over the screen */}
              {call && (
                <CallScreen call={call} role={call.role} onEnd={endCall} />
              )}
            </>
          )}

          {/* Bottom tab bar */}
          {view === 'main' && !call && (
            <div className="tab-bar">
              {tabs.map((t) => {
                const Icon = t.icon;
                return (
                  <button
                    key={t.id}
                    className={`tab-item ${tab === t.id ? 'active' : ''}`}
                    onClick={() => setTab(t.id)}
                  >
                    <Icon />
                    <span className="tab-label">{t.label}</span>
                    {t.badge > 0 && <span className="tab-badge">{t.badge}</span>}
                  </button>
                );
              })}
            </div>
          )}
        </>
      )}

      {toast && <div className="toast">{toast}</div>}
    </div>
  );
}
