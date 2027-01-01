import React, { useState, useEffect, useCallback } from 'react';
import {
  Phone,
  Plus,
  Users,
  LayoutGrid,
  Search,
  LogOut,
  Activity,
} from 'lucide-react';
import { contacts } from '../lib/api';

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
 * ContactScreen — the contact list built on a friend-request system.
 * Shows accepted contacts with avatars, display names, and a call button.
 * Includes a compact grid density toggle.
 */
export default function ContactScreen({ user, onCall, onLogout, onShowStatus, onShowSearch, onToast }) {
  const [contactList, setContactList] = useState([]);
  const [loading, setLoading] = useState(true);
  const [gridCols, setGridCols] = useState(3);

  const load = useCallback(async () => {
    try {
      const data = await contacts.list();
      setContactList(data?.contacts || []);
    } catch (err) {
      onToast?.(err.message);
    } finally {
      setLoading(false);
    }
  }, [onToast]);

  useEffect(() => {
    load();
  }, [load]);

  const handleCall = (peer) => {
    onCall(peer.user_id, peer.display_name);
  };

  return (
    <div className="content">
      {/* Add friend button */}
      <button
        className="btn btn-secondary"
        style={{ marginBottom: 16, justifyContent: 'flex-start' }}
        onClick={onShowSearch}
      >
        <Plus size={20} /> Add friends
      </button>

      {/* Contacts header */}
      <div className="section-label">
        <span style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
          <Users size={14} /> My contacts
        </span>
        <span className="count">{contactList.length}</span>
      </div>

      {loading ? (
        <div className="row" style={{ justifyContent: 'center', padding: 30 }}>
          <div className="spinner" />
        </div>
      ) : contactList.length === 0 ? (
        <div className="empty-state">
          <div className="empty-state-icon">
            <Users size={28} />
          </div>
          No contacts yet.
          <br />
          <span className="faint" style={{ fontSize: 12 }}>
            Tap “Add friends” to search for people on SecuCall.
          </span>
        </div>
      ) : (
        <>
          {/* Grid density toggle */}
          <div className="row" style={{ justifyContent: 'center', marginBottom: 14 }}>
            <div className="codec-chip" style={{ display: 'flex', alignItems: 'center', gap: 5 }}>
              <LayoutGrid size={12} /> Grid
            </div>
            {[2, 3, 4].map((n) => (
              <button
                key={n}
                className={`codec-chip ${gridCols === n ? 'on' : ''}`}
                style={{
                  cursor: 'pointer',
                  background: gridCols === n ? 'var(--accent-grad)' : 'var(--bg-elev)',
                  color: gridCols === n ? '#fff' : 'var(--text-dim)',
                  border: '1px solid var(--border)',
                  padding: '5px 12px',
                  borderRadius: 20,
                }}
                onClick={() => setGridCols(n)}
              >
                {n} cols
              </button>
            ))}
          </div>

          {/* Contact grid */}
          <div className={`contact-grid ${gridCols !== 3 ? `cols-${gridCols}` : ''}`}
            style={gridCols === 3 ? {} : { gridTemplateColumns: `repeat(${gridCols}, 1fr)` }}
          >
            {contactList.map((peer, i) => (
              <div
                className="contact-card"
                key={peer.user_id}
                style={{ animationDelay: `${i * 0.04}s` }}
                onClick={() => handleCall(peer)}
              >
                <div className="avatar" style={avatarStyle(peer.avatar_color)}>
                  <span>{initialOf(peer.display_name)}</span>
                </div>
                <div className="contact-card-name">{peer.display_name}</div>
                <button
                  className="call-btn"
                  onClick={(e) => { e.stopPropagation(); handleCall(peer); }}
                  title="Call"
                >
                  <Phone size={18} />
                </button>
              </div>
            ))}
          </div>
        </>
      )}
    </div>
  );
}
