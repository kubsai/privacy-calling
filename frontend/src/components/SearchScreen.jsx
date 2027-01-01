import React, { useState, useEffect, useRef, useCallback } from 'react';
import { Search, X, UserPlus, Loader2, UserCheck, AlertCircle } from 'lucide-react';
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
  // Lighten/darken a hex color by percent (-100..100).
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
 * SearchScreen — dynamic search of registered users in the application
 * database. Only users who exist in the database are returned. If the query
 * matches no registered user, no suggestions are shown (the user being
 * searched for is simply not in the database). Each result has a "Add"
 * button that sends a friend request.
 */
export default function SearchScreen({ onToast }) {
  const [query, setQuery] = useState('');
  const [results, setResults] = useState([]);
  const [loading, setLoading] = useState(false);
  const [searched, setSearched] = useState(false);
  const [pendingId, setPendingId] = useState(null);
  const debounceRef = useRef(null);

  const runSearch = useCallback(async (q) => {
    if (!q.trim()) {
      setResults([]);
      setSearched(false);
      setLoading(false);
      return;
    }
    setLoading(true);
    setSearched(true);
    try {
      const data = await contacts.search(q.trim());
      setResults(data?.results || []);
    } catch {
      setResults([]);
    } finally {
      setLoading(false);
    }
  }, []);

  // Debounced dynamic search as the user types.
  useEffect(() => {
    if (debounceRef.current) clearTimeout(debounceRef.current);
    if (query.trim()) {
      debounceRef.current = setTimeout(() => runSearch(query), 300);
    } else {
      setResults([]);
      setSearched(false);
      setLoading(false);
    }
    return () => {
      if (debounceRef.current) clearTimeout(debounceRef.current);
    };
  }, [query, runSearch]);

  const sendRequest = async (user) => {
    setPendingId(user.user_id);
    try {
      const res = await contacts.sendRequest(user.email);
      const msg = res?.status === 'already_friends' ? 'Already friends'
        : res?.status === 'request_exists' ? 'Request already sent'
        : res?.status === 'already_requested_you' ? 'They already requested you'
        : 'Friend request sent';
      onToast?.(msg);
      // Remove from results since the request is now pending.
      setResults((prev) => prev.filter((r) => r.user_id !== user.user_id));
    } catch (err) {
      onToast?.(err.message);
    } finally {
      setPendingId(null);
    }
  };

  return (
    <div className="content">
      <div className="search-bar">
        <Search className="search-icon" />
        <input
          className="field"
          type="text"
          placeholder="Search by name or email…"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          autoCapitalize="none"
          autoComplete="off"
        />
        {query && (
          <button className="search-clear" onClick={() => setQuery('')}>
            <X size={14} />
          </button>
        )}
      </div>

      {loading && (
        <div className="row" style={{ justifyContent: 'center', padding: 20 }}>
          <Loader2 size={20} className="spin" style={{ color: 'var(--accent)' }} />
        </div>
      )}

      {!loading && searched && results.length === 0 && (
        <div className="empty-state">
          <div className="empty-state-icon">
            <AlertCircle size={28} />
          </div>
          {query.trim() ? (
            <>
              No registered users found for “{query.trim()}”.
              <br />
              <span className="faint" style={{ fontSize: 12 }}>
                They need to sign up with SecuCall first.
              </span>
            </>
          ) : (
            'Start typing to search for users.'
          )}
        </div>
      )}

      {!loading && results.length > 0 && (
        <>
          <div className="section-label">
            <span>Results</span>
            <span className="count">{results.length} found</span>
          </div>
          {results.map((user) => (
            <div className="contact-row" key={user.user_id}>
              <div className="avatar" style={avatarStyle(user.avatar_color)}>
                <span>{initialOf(user.display_name)}</span>
              </div>
              <div className="contact-row-info">
                <div className="contact-row-name">{user.display_name}</div>
                <div className="contact-row-sub">{user.email}</div>
              </div>
              <div className="contact-row-action">
                <button
                  className="btn btn-secondary btn-sm"
                  style={{ padding: '8px 16px' }}
                  disabled={pendingId === user.user_id}
                  onClick={() => sendRequest(user)}
                >
                  {pendingId === user.user_id ? (
                    <Loader2 size={16} className="spin" />
                  ) : (
                    <UserPlus size={16} />
                  )}
                  Add
                </button>
              </div>
            </div>
          ))}
        </>
      )}

      {!searched && !loading && (
        <div className="empty-state">
          <div className="empty-state-icon">
            <Search size={28} />
          </div>
          Search for people who are already on SecuCall.
          <br />
          <span className="faint" style={{ fontSize: 12 }}>
            Type a name or email to find them.
          </span>
        </div>
      )}
    </div>
  );
}
