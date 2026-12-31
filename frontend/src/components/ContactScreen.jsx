import React, { useState, useEffect, useCallback } from 'react';
import { contacts, auth } from '../lib/api';

/**
 * ContactScreen — the contact list built on a friend-request system.
 * Shows accepted contacts in an adjustable grid, plus pending requests.
 */
export default function ContactScreen({ user, onCall, onLogout, onShowStatus }) {
  const [contactList, setContactList] = useState([]);
  const [pending, setPending] = useState([]);
  const [addEmail, setAddEmail] = useState('');
  const [error, setError] = useState('');
  const [gridCols, setGridCols] = useState(3);
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    try {
      const [c, p] = await Promise.all([contacts.list(), contacts.pending()]);
      setContactList(c.contacts || []);
      setPending(p.pending || []);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const sendRequest = async (e) => {
    e.preventDefault();
    setError('');
    try {
      await contacts.sendRequest(addEmail.trim());
      setAddEmail('');
      load();
    } catch (err) {
      setError(err.message);
    }
  };

  const accept = async (peerId) => {
    try {
      await contacts.accept(peerId);
      load();
    } catch (err) {
      setError(err.message);
    }
  };

  const initial = (name) => (name ? name.charAt(0).toUpperCase() : '?');

  return (
    <div className="content">
      <div className="topbar">
        <div>
          <h1>
            <span className="brand-dot" />Contacts
          </h1>
          <div style={{ fontSize: 12, color: 'var(--text-dim)' }}>
            {user.email}
          </div>
        </div>
        <div style={{ display: 'flex', gap: 8 }}>
          {onShowStatus && (
            <button className="icon-btn" onClick={onShowStatus} title="System status">
              📊
            </button>
          )}
          <button className="icon-btn" onClick={onLogout} title="Log out">
            ⎋
          </button>
        </div>
      </div>

      {/* Add friend */}
      <form onSubmit={sendRequest} className="row" style={{ marginBottom: 6 }}>
        <input
          className="field grow"
          type="email"
          placeholder="Add by email…"
          value={addEmail}
          onChange={(e) => setAddEmail(e.target.value)}
          autoCapitalize="none"
        />
        <button className="btn btn-secondary" type="submit" style={{ width: 'auto', padding: '0 18px' }}>
          Add
        </button>
      </form>
      {error && <div className="error-text">{error}</div>}

      {/* Grid density control */}
      <div className="row" style={{ justifyContent: 'center', margin: '14px 0 4px' }}>
        <span className="codec-chip">Grid:</span>
        {[2, 3, 4].map((n) => (
          <button
            key={n}
            className={`codec-chip ${gridCols === n ? 'on' : ''}`}
            style={{
              cursor: 'pointer',
              background: gridCols === n ? 'var(--accent)' : 'var(--bg-elev)',
              color: gridCols === n ? 'white' : 'var(--text-dim)',
              border: '1px solid var(--border)',
            }}
            onClick={() => setGridCols(n)}
          >
            {n} cols
          </button>
        ))}
      </div>

      {/* Pending requests */}
      {pending.length > 0 && (
        <>
          <div className="section-label">Pending requests ({pending.length})</div>
          <div className="row" style={{ flexWrap: 'wrap', gap: 8 }}>
            {pending.map((item) => (
              <div
                key={item.id}
                className="contact-card"
                style={{ flexDirection: 'row', width: 'auto', padding: '8px 12px' }}
              >
                <div className="avatar" style={{ width: 36, height: 36, fontSize: 14 }}>
                  {initial(item.email || item.id)}
                </div>
                <div className="contact-name">{item.email || item.id}</div>
                <button className="call-btn" style={{ width: 32, height: 32, fontSize: 14 }} onClick={() => accept(item.id)}>
                  ✓
                </button>
              </div>
            ))}
          </div>
        </>
      )}

      {/* Contact grid */}
      <div className="section-label">My contacts ({contactList.length})</div>
      {loading ? (
        <div className="empty-state">Loading…</div>
      ) : contactList.length === 0 ? (
        <div className="empty-state">
          No contacts yet. Add someone by email above.
        </div>
      ) : (
        <div className={`contact-grid cols-${gridCols}`}>
          {contactList.map((id) => (
            <div key={id} className="contact-card" onClick={() => onCall(id)}>
              <div className="avatar">{initial(id)}</div>
              <div className="contact-name">{id.slice(0, 10)}</div>
              <button className="call-btn" onClick={(e) => { e.stopPropagation(); onCall(id); }}>
                📞
              </button>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
