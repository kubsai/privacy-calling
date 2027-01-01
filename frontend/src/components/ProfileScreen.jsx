import React, { useState, useEffect } from 'react';
import {
  User,
  LogOut,
  Save,
  Check,
  Loader2,
  Shield,
  Hash,
} from 'lucide-react';
import { auth, profile } from '../lib/api';

const AVATAR_COLORS = [
  '#6c8cff',
  '#9d6cff',
  '#34d399',
  '#fbbf5e',
  '#fb5e7e',
  '#38bdf8',
  '#f472b6',
  '#a78bfa',
];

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
 * ProfileScreen — edit display name, pick an avatar color, and manage the
 * session. Shows the user's email and verified status.
 */
export default function ProfileScreen({ user, onUserUpdate, onLogout, onToast }) {
  const [displayName, setDisplayName] = useState(user?.display_name || '');
  const [avatarColor, setAvatarColor] = useState(user?.avatar_color || AVATAR_COLORS[0]);
  const [saving, setSaving] = useState(false);
  const [saved, setSaved] = useState(false);

  useEffect(() => {
    if (user) {
      setDisplayName(user.display_name || '');
      setAvatarColor(user.avatar_color || AVATAR_COLORS[0]);
    }
  }, [user]);

  const save = async () => {
    setSaving(true);
    setSaved(false);
    try {
      await profile.update(displayName.trim(), avatarColor);
      const me = await auth.me();
      onUserUpdate?.(me);
      setSaved(true);
      onToast?.('Profile updated');
      setTimeout(() => setSaved(false), 2000);
    } catch (err) {
      onToast?.(err.message);
    } finally {
      setSaving(false);
    }
  };

  const display = displayName.trim() || user?.email?.split('@')[0] || 'User';

  return (
    <div className="content">
      <div className="profile-header">
        <div className="profile-avatar" style={avatarStyle(avatarColor)}>
          <span>{initialOf(display)}</span>
        </div>
        <div className="profile-name">{user?.display_name || display}</div>
        <div className="profile-email">{user?.email}</div>
        {user?.verified && (
          <div className="codec-chip" style={{ marginTop: 8, background: 'var(--success-soft)', borderColor: 'rgba(52,211,153,0.3)', color: 'var(--success)' }}>
            <Shield size={12} style={{ display: 'inline', verticalAlign: '-1px', marginRight: 4 }} />
            Verified
          </div>
        )}
      </div>

      {/* Display name */}
      <div className="section-label">
        <span style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
          <User size={14} /> Display name
        </span>
      </div>
      <input
        className="field"
        type="text"
        placeholder="Your name"
        value={displayName}
        onChange={(e) => setDisplayName(e.target.value.slice(0, 40))}
        maxLength={40}
      />

      {/* Avatar color */}
      <div className="section-label">
        <span style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
          <Hash size={14} /> Avatar color
        </span>
      </div>
      <div className="color-grid">
        {AVATAR_COLORS.map((c) => (
          <div
            key={c}
            className={`color-swatch ${avatarColor === c ? 'selected' : ''}`}
            style={{ background: `linear-gradient(135deg, ${c}, ${shade(c, -22)})` }}
            onClick={() => setAvatarColor(c)}
          />
        ))}
      </div>

      <button className="btn" style={{ marginTop: 8 }} disabled={saving} onClick={save}>
        {saving ? (
          <><Loader2 size={20} className="spin" /> Saving…</>
        ) : saved ? (
          <><Check size={20} /> Saved</>
        ) : (
          <><Save size={20} /> Save profile</>
        )}
      </button>

      <div className="section-label">
        <span>Account</span>
      </div>
      <button className="btn btn-danger" style={{ marginTop: 0 }} onClick={onLogout}>
        <LogOut size={20} /> Log out
      </button>
    </div>
  );
}
