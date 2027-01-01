import { useState, useEffect, useCallback } from 'react';
import {
  Activity,
  Database,
  Server,
  RefreshCw,
  ArrowLeft,
  AlertTriangle,
  Info,
} from 'lucide-react';
import { status as statusApi } from '../lib/api';

function formatUptime(seconds) {
  if (seconds == null) return '—';
  const d = Math.floor(seconds / 86400);
  const h = Math.floor((seconds % 86400) / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  const s = seconds % 60;
  if (d > 0) return `${d}d ${h}h ${m}m`;
  if (h > 0) return `${h}h ${m}m ${s}s`;
  if (m > 0) return `${m}m ${s}s`;
  return `${s}s`;
}

function formatTime(ts) {
  if (!ts) return '—';
  try {
    return new Date(ts * 1000).toLocaleString();
  } catch {
    return '—';
  }
}

const severityColor = {
  info: '#38bdf8',
  warning: '#fbbf5e',
  error: '#fb5e7e',
};

const severityIcon = {
  info: Info,
  warning: AlertTriangle,
  error: AlertTriangle,
};

export default function StatusPage({ onBack }) {
  const [data, setData] = useState(null);
  const [dbData, setDbData] = useState(null);
  const [incidents, setIncidents] = useState([]);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(true);
  const [autoRefresh, setAutoRefresh] = useState(true);

  const fetchStatus = useCallback(async () => {
    try {
      const [overview, db, inc] = await Promise.all([
        statusApi.overview(),
        statusApi.database(),
        statusApi.incidents(50),
      ]);
      setData(overview);
      setDbData(db);
      setIncidents(inc?.incidents || []);
      setError(null);
    } catch (e) {
      setError(e.message || 'Failed to load status');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchStatus();
    const interval = autoRefresh ? setInterval(fetchStatus, 10000) : null;
    return () => { if (interval) clearInterval(interval); };
  }, [fetchStatus, autoRefresh]);

  const serverStatus =
    (typeof data?.server === 'object' ? data.server.status : data?.server) || 'unknown';
  const dbStatus = dbData?.database || data?.database || 'unknown';
  const overall = data?.overall || (dbStatus === 'up' ? 'operational' : 'degraded');

  return (
    <div className="content">
      <div className="topbar">
        <button className="icon-btn" onClick={onBack} title="Back">
          <ArrowLeft size={20} />
        </button>
        <div className="topbar-title"><span className="brand-dot" />System Status</div>
        <div style={{ width: 40 }} />
      </div>

      <div className="status-page">
        {/* Overall banner */}
        <div className={`status-hero ${overall === 'operational' ? 'operational' : 'degraded'}`}>
          <div className="status-hero-icon">
            {overall === 'operational' ? '✓' : '!'}
          </div>
          <div style={{ flex: 1 }}>
            <div style={{ fontSize: 18, fontWeight: 700 }}>
              {overall === 'operational' ? 'All systems operational' : 'Degraded performance'}
            </div>
            <div className="text-sm muted">Last updated: {formatTime(data?.timestamp)}</div>
          </div>
        </div>

        {loading && (
          <div className="row" style={{ justifyContent: 'center', padding: 20 }}>
            <RefreshCw size={22} className="spin" style={{ color: 'var(--accent)' }} />
          </div>
        )}

        {error && (
          <div className="status-hero degraded" style={{ marginBottom: 16 }}>
            <div className="status-hero-icon" style={{ background: 'var(--danger)' }}>!</div>
            <div>
              <div style={{ fontSize: 15, fontWeight: 700 }}>Error</div>
              <div className="text-sm muted">{error}</div>
            </div>
          </div>
        )}

        {/* Status cards */}
        <div className="status-grid">
          <div className="status-card">
            <div className="status-card-title">
              <Server size={13} /> Server
            </div>
            <div className="status-card-value" style={{
              color: serverStatus === 'up' ? 'var(--success)' : 'var(--danger)',
            }}>
              {serverStatus === 'up' ? 'Online' : serverStatus}
            </div>
            <div className="status-card-sub">
              Uptime {formatUptime(data?.uptime_seconds)}
            </div>
          </div>
          <div className="status-card">
            <div className="status-card-title">
              <Database size={13} /> Database
            </div>
            <div className="status-card-value" style={{
              color: dbStatus === 'up' ? 'var(--success)' : 'var(--danger)',
            }}>
              {dbStatus === 'up' ? 'Connected' : dbStatus}
            </div>
            <div className="status-card-sub">
              Checked {formatTime(dbData?.timestamp)}
            </div>
          </div>
          <div className="status-card">
            <div className="status-card-title">
              <Activity size={13} /> Active Calls
            </div>
            <div className="status-card-value">{data?.active_calls ?? 0}</div>
            <div className="status-card-sub">In progress</div>
          </div>
          <div className="status-card">
            <div className="status-card-title">
              <Info size={13} /> Incidents
            </div>
            <div className="status-card-value">{incidents.length}</div>
            <div className="status-card-sub">Recent (200 max)</div>
          </div>
        </div>

        {/* Auto-refresh toggle */}
        <div className="row" style={{ justifyContent: 'space-between', marginBottom: 18 }}>
          <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 13, color: 'var(--text-dim)' }}>
            <input
              type="checkbox"
              checked={autoRefresh}
              onChange={(e) => setAutoRefresh(e.target.checked)}
            />
            Auto-refresh (10s)
          </label>
          <button className="btn btn-secondary btn-sm" onClick={fetchStatus} style={{ width: 'auto', padding: '7px 14px' }}>
            <RefreshCw size={15} /> Refresh
          </button>
        </div>

        {/* Incidents */}
        <div className="section-label">
          <span>Incidents & Issues</span>
          <span className="count">{incidents.length}</span>
        </div>
        <p className="text-sm muted" style={{ marginBottom: 12 }}>
          Auto-generated by the server. No sensitive data is included.
        </p>

        {incidents.length === 0 ? (
          <div className="card" style={{ padding: 24, textAlign: 'center' }}>
            <div className="empty-state" style={{ padding: 0 }}>
              No incidents recorded. All systems normal.
            </div>
          </div>
        ) : (
          incidents.map((inc) => {
            const Icon = severityIcon[inc.severity] || Info;
            return (
              <div className="incident-row" key={inc.id}>
                <div className="incident-bar" style={{ background: severityColor[inc.severity] || '#6b7090' }} />
                <div style={{ flex: 1 }}>
                  <div style={{ display: 'flex', gap: 8, alignItems: 'center', marginBottom: 4 }}>
                    <span
                      style={{
                        fontSize: 10,
                        fontWeight: 700,
                        padding: '2px 8px',
                        borderRadius: 4,
                        color: '#fff',
                        background: severityColor[inc.severity] || '#6b7090',
                        textTransform: 'uppercase',
                      }}
                    >
                      {inc.severity}
                    </span>
                    <Icon size={13} style={{ color: 'var(--text-dim)' }} />
                    <span style={{ fontSize: 13, fontWeight: 600 }}>{inc.type_name}</span>
                  </div>
                  <div className="text-sm muted">{inc.message}</div>
                </div>
                <div className="text-xs faint" style={{ whiteSpace: 'nowrap' }}>
                  {formatTime(inc.timestamp)}
                </div>
              </div>
            );
          })
        )}
      </div>
    </div>
  );
}
