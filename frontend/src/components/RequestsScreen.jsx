import React, { useState, useEffect, useCallback } from 'react';
import {
  UserPlus,
  Check,
  X,
  Clock,
  Send,
  Inbox,
  Loader2,
} from 'lucide-react';
import { contacts } from '../lib/api';

function initialOf(name) {
  return (name || '?').charAt(0).toUpperCase();
}

function avatarStyle(color) {
  return {
    background: `linear-gradient(135deg, ${color} 0%, ${shade(color, -20)} 100%)`,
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
 * RequestsScreen — the friend-request page.
 * Shows incoming pending requests (with Accept/Decline) and outgoing sent
 * requests (awaiting the other person's response).
 */
export default function RequestsScreen({ onToast, onContactsChanged }) {
  const [pending, setPending] = useState([]);
  const [sent, setSent] = useState([]);
  const [loading, setLoading] = useState(true);
  const [actingId, setActingId] = useState(null);

  const load = useCallback(async () => {
    try {
      const [p, s] = await Promise.all([contacts.pending(), contacts.sent()]);
      setPending(p?.pending || []);
      setSent(s?.sent || []);
    } catch {
      /* ignore */
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const accept = async (peerId) => {
    setActingId(peerId);
    try {
      await contacts.accept(peerId);
      onToast?.('Friend added');
      await load();
      onContactsChanged?.();
    } catch (err) {
      onToast?.(err.message);
    } finally {
      setActingId(null);
    }
  };

  const decline = async (peerId) => {
    setActingId(peerId);
    try {
      // Declining = removing the pending request. The backend's remove_friend
      // endpoint also handles removing pending requests via the relationship.
      await contacts.decline(peerId);
      onToast?.('Request declined');
      await load();
    } catch (err) {
      onToast?.(err.message);
    } finally {
      setActingId(null);
    }
  };

  if (loading) {
    return (
      <div className="content">
        <div className="row" style={{ justifyContent: 'center', padding: 40 }}>
          <Loader2 size={24} className="spin" style={{ color: 'var(--accent)' }} />
        </div>
      </div>
    );
  }

  const total = pending.length + sent.length;

  return (
    <div className="content">
      {/* Incoming requests */}
      <div className="section-label">
        <span style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
          <Inbox size={14} /> Requests
        </span>
        <span className="count">{pending.length}</span>
      </div>

      {pending.length === 0 ? (
        <div className="empty-state" style={{ padding: '24px 16px' }}>
          <div className="empty-state-icon" style={{ width: 48, height: 48 }}>
            <Inbox size={22} />
          </div>
          No pending requests.
        </div>
      ) : (
        pending.map((item) => (
          <div className="contact-row" key={item.user_id}>
            <div className="avatar" style={avatarStyle(item.avatar_color)}>
              <span>{initialOf(item.display_name)}</span>
            </div>
            <div className="contact-row-info">
              <div className="contact-row-name">{item.display_name}</div>
              <div className="contact-row-sub">{item.email}</div>
            </div>
            <div className="contact-row-action" style={{ display: 'flex', gap: 8 }}>
              <button
                className="call-btn"
                style={{ background: 'var(--success)', width: 38, height: 38 }}
                disabled={actingId === item.user_id}
                onClick={() => accept(item.user_id)}
                title="Accept"
              >
                {actingId === item.user_id ? (
                  <Loader2 size={16} className="spin" />
                ) : (
                  <Check size={18} />
                )}
              </button>
              <button
                className="call-btn"
                style={{ background: 'var(--danger)', width: 38, height: 38 }}
                disabled={actingId === item.user_id}
                onClick={() => decline(item.user_id)}
                title="Decline"
              >
                <X size={18} />
              </button>
            </div>
          </div>
        ))
      )}

      {/* Outgoing requests */}
      {sent.length > 0 && (
        <>
          <div className="section-label">
            <span style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
              <Clock size={14} /> Sent
            </span>
            <span className="count">{sent.length}</span>
          </div>
          {sent.map((item) => (
            <div className="contact-row" key={item.user_id}>
              <div className="avatar" style={avatarStyle(item.avatar_color)}>
                <span>{initialOf(item.display_name)}</span>
              </div>
              <div className="contact-row-info">
                <div className="contact-row-name">{item.display_name}</div>
                <div className="contact-row-sub">
                  <Send size={11} style={{ display: 'inline', verticalAlign: '-1px', marginRight: 3 }} />
                  Awaiting response…
                </div>
              </div>
              <div className="contact-row-action">
                <div className="codec-chip">Sent</div>
              </div>
            </div>
          ))}
        </>
      )}

      {total === 0 && (
        <div className="empty-state">
          <div className="empty-state-icon">
            <UserPlus size={28} />
          </div>
          No friend requests yet.
          <br />
          <span className="faint" style={{ fontSize: 12 }}>
            Use Search or share your invite link to connect.
          </span>
        </div>
      )}
    </div>
  );
}
