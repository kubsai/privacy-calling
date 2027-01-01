import React, { useState, useEffect } from 'react';
import {
  UserPlus,
  Loader2,
  Check,
  X,
  ShieldCheck,
  Mail,
} from 'lucide-react';
import { invites } from '../lib/api';

function initialOf(name) {
  return (name || '?').charAt(0).toUpperCase();
}

function avatarStyle(color) {
  return {
    background: `linear-gradient(135deg, ${color} 0%, ${shade(color, -22)} 100%)`,
  };
}
function shade(hex, percent) {
  let c = hex.replace('#', '');
  if (c.length === 3) c = c.split('').map((x) => x + x).join('');
  let r = parseInt(c.slice(0, 2), 16);
  let g = parseInt(c.slice(2, 4), 16);
  let b = parseInt(c.slice(4, 6), 16);
  const t = percent < 0 ? 0 : 255;
  const p = Math.abs(percent) / 100;
  r = Math.round((t - r) * p) + r;
  g = Math.round((t - g) * p) + g;
  b = Math.round((t - b) * p) + b;
  return `#${[r, g, b].map((x) => x.toString(16).padStart(2, '0')).join('')}`;
}

/**
 * InviteScreen — shown when the app is opened with ?invite=TOKEN in the URL.
 * Resolves the invite, shows the inviter's profile, and lets the user accept
 * (sends a friend request to the inviter).
 */
export default function InviteScreen({ token, onAccepted, onToast }) {
  const [state, setState] = useState('loading'); // loading | found | error
  const [inviter, setInviter] = useState(null);
  const [acting, setActing] = useState(false);
  const [result, setResult] = useState(null);
  const [errorMsg, setErrorMsg] = useState('');

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const data = await invites.getProfile(token);
        if (cancelled) return;
        setInviter(data);
        setState('found');
      } catch (err) {
        if (cancelled) return;
        setErrorMsg(err.message);
        setState('error');
      }
    })();
    return () => { cancelled = true; };
  }, [token]);

  const accept = async () => {
    setActing(true);
    try {
      const res = await invites.accept(token);
      setResult(res?.status || 'request_sent');
      onToast?.(
        res?.status === 'already_friends' ? 'You are already friends!'
        : res?.status === 'request_exists' ? 'Request already sent'
        : 'Friend request sent!'
      );
      onAccepted?.();
    } catch (err) {
      onToast?.(err.message);
    } finally {
      setActing(false);
    }
  };

  return (
    <div className="content" style={{ display: 'flex', flexDirection: 'column' }}>
      <div style={{ flex: 1, display: 'flex', flexDirection: 'column', justifyContent: 'center' }}>
        {state === 'loading' && (
          <div className="row" style={{ justifyContent: 'center' }}>
            <Loader2 size={28} className="spin" style={{ color: 'var(--accent)' }} />
          </div>
        )}

        {state === 'error' && (
          <div className="empty-state">
            <div className="empty-state-icon">
              <X size={28} />
            </div>
            <div style={{ fontWeight: 600, marginBottom: 6 }}>Invite unavailable</div>
            <div className="faint" style={{ fontSize: 12 }}>{errorMsg}</div>
          </div>
        )}

        {state === 'found' && inviter && (
          <div className="animate-in">
            <div className="invite-banner">
              <div className="avatar" style={{ width: 72, height: 72, fontSize: 30, ...avatarStyle(inviter.avatar_color) }}>
                <span>{initialOf(inviter.display_name)}</span>
              </div>
              <div className="profile-name" style={{ fontSize: 20 }}>{inviter.display_name}</div>
              <div className="profile-email" style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                <Mail size={13} /> {inviter.email}
              </div>
              <div className="codec-chip" style={{ background: 'var(--accent-soft)', borderColor: 'rgba(108,140,255,0.3)', color: 'var(--accent)' }}>
                <ShieldCheck size={12} style={{ display: 'inline', verticalAlign: '-1px', marginRight: 4 }} />
                Invited you to connect
              </div>
            </div>

            {result === 'already_friends' ? (
              <div className="btn" style={{ marginTop: 20, background: 'var(--success-soft)', border: '1px solid rgba(52,211,153,0.3)', color: 'var(--success)', boxShadow: 'none' }}>
                <Check size={20} /> You are already friends
              </div>
            ) : result === 'request_exists' ? (
              <div className="btn" style={{ marginTop: 20, background: 'var(--accent-soft)', border: '1px solid rgba(108,140,255,0.3)', color: 'var(--accent)', boxShadow: 'none' }}>
                <Check size={20} /> Request already sent
              </div>
            ) : (
              <button className="btn" style={{ marginTop: 20 }} disabled={acting} onClick={accept}>
                {acting ? (
                  <><Loader2 size={20} className="spin" /> Sending…</>
                ) : (
                  <><UserPlus size={20} /> Accept & add friend</>
                )}
              </button>
            )}

            <div className="info-text" style={{ textAlign: 'center', marginTop: 16 }}>
              Accepting sends a friend request to {inviter.display_name}. They'll
              be able to call you once they accept.
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
