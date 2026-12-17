import React, { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Lock,
  RefreshCw,
  ShieldAlert,
  UserCheck,
  Users,
  XCircle,
} from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Line,
  LineChart,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import api, { extractErrorMessage } from '../services/api';
import { ErrorState, LoadingState } from '../components/StateFeedback';
import { SeverityBadge, StatusBadge, formatUtcTimestamp } from '../components/StatusBadge';

const SEVERITY_COLORS = {
  Low: '#2E7D32',
  Medium: '#D97706',
  High: '#C62828',
  Critical: '#7F1D1D',
};

const INCIDENT_COLORS = {
  Open: '#C62828',
  'Under Investigation': '#D97706',
  'In Progress': '#795548',
  Resolved: '#2E7D32',
  Closed: '#757575',
};

export default function DashboardPage() {
  const [range, setRange] = useState('7d');
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const fetchStats = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const res = await api.get('/dashboard/stats', { params: { range } });
      setData(res.data);
    } catch (err) {
      setError(extractErrorMessage(err, 'Unable to load dashboard statistics.'));
    } finally {
      setLoading(false);
    }
  }, [range]);

  useEffect(() => {
    fetchStats();
  }, [fetchStats]);

  if (loading && !data) return <LoadingState message="Loading SOC security telemetry..." />;
  if (error && !data) return <ErrorState message={error} onRetry={fetchStats} />;

  const summary = data?.summary || {};
  const charts = data?.charts || {};
  const feeds = data?.feeds || {};

  const cards = [
    { label: 'Total Registered Users', value: summary.total_users ?? 0, icon: Users, tone: '' },
    { label: 'Active Users', value: summary.active_users ?? 0, icon: UserCheck, tone: 'success' },
    {
      label: 'Disabled / Restricted',
      value: summary.disabled_or_restricted_users ?? 0,
      icon: Lock,
      tone: 'warning',
    },
    { label: 'Successful Logins', value: summary.successful_logins ?? 0, icon: CheckCircle2, tone: 'success' },
    { label: 'Failed Login Attempts', value: summary.failed_logins ?? 0, icon: XCircle, tone: 'critical' },
    { label: 'Total Security Alerts', value: summary.total_alerts ?? 0, icon: AlertTriangle, tone: 'warning' },
    { label: 'Open Incidents', value: summary.open_incidents ?? 0, icon: ShieldAlert, tone: 'critical' },
    { label: 'Resolved Incidents', value: summary.resolved_incidents ?? 0, icon: Activity, tone: 'success' },
  ];

  const nonZeroSeverity = (charts.severity_distribution || []).filter((item) => item.value > 0);
  const nonZeroIncidents = (charts.incident_status_distribution || []).filter((item) => item.value > 0);

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Security Operations Overview</h1>
          <p className="page-subtitle">
            Real-time IAM identity health, authentication telemetry, and threat detection metrics
          </p>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <select
            className="select"
            value={range}
            onChange={(e) => setRange(e.target.value)}
            aria-label="Date range filter"
          >
            <option value="24h">Last 24 Hours</option>
            <option value="7d">Last 7 Days</option>
            <option value="30d">Last 30 Days</option>
            <option value="all">All Time</option>
          </select>
          <button type="button" className="btn btn-secondary" onClick={fetchStats} disabled={loading}>
            <RefreshCw size={15} /> Refresh
          </button>
        </div>
      </div>

      {error && <ErrorState message={error} onRetry={fetchStats} />}

      <div className="stats-grid">
        {cards.map((card) => {
          const Icon = card.icon;
          return (
            <div key={card.label} className="stat-card">
              <div>
                <div className="stat-label">{card.label}</div>
                <div className="stat-value">{card.value}</div>
              </div>
              <div className={`stat-icon ${card.tone}`}>
                <Icon size={21} />
              </div>
            </div>
          );
        })}
      </div>

      <div className="charts-grid">
        <div className="card">
          <div className="card-header">
            <h2 className="card-title">Successful vs Failed Login Attempts</h2>
          </div>
          <div style={{ width: '100%', height: 270 }}>
            <ResponsiveContainer>
              <BarChart data={charts.login_comparison || []}>
                <CartesianGrid strokeDasharray="3 3" stroke="#E5E7EB" />
                <XAxis dataKey="label" tick={{ fontSize: 11, fill: '#757575' }} />
                <YAxis allowDecimals={false} tick={{ fontSize: 11, fill: '#757575' }} />
                <Tooltip />
                <Legend />
                <Bar dataKey="successful" name="Successful" fill="#795548" radius={[4, 4, 0, 0]} />
                <Bar dataKey="failed" name="Failed / Blocked" fill="#303030" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="card">
          <div className="card-header">
            <h2 className="card-title">Security Event Trends</h2>
          </div>
          <div style={{ width: '100%', height: 270 }}>
            <ResponsiveContainer>
              <LineChart data={charts.event_trends || []}>
                <CartesianGrid strokeDasharray="3 3" stroke="#E5E7EB" />
                <XAxis dataKey="label" tick={{ fontSize: 11, fill: '#757575' }} />
                <YAxis allowDecimals={false} tick={{ fontSize: 11, fill: '#757575' }} />
                <Tooltip />
                <Legend />
                <Line
                  type="monotone"
                  dataKey="total_events"
                  name="Total Events"
                  stroke="#4E342E"
                  strokeWidth={2.5}
                  dot={{ r: 3 }}
                />
                <Line
                  type="monotone"
                  dataKey="high_severity"
                  name="High/Critical Events"
                  stroke="#757575"
                  strokeWidth={2}
                  strokeDasharray="4 4"
                />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="card">
          <div className="card-header">
            <h2 className="card-title">Threat Severity Distribution</h2>
          </div>
          <div style={{ width: '100%', height: 270 }}>
            {nonZeroSeverity.length === 0 ? (
              <div style={{ height: '100%', display: 'flex', alignItems: 'center', justifyContent: 'center', color: '#757575' }}>
                No threat alerts in selected range.
              </div>
            ) : (
              <ResponsiveContainer>
                <PieChart>
                  <Pie
                    data={nonZeroSeverity}
                    dataKey="value"
                    nameKey="name"
                    cx="50%"
                    cy="50%"
                    innerRadius={55}
                    outerRadius={92}
                    paddingAngle={3}
                  >
                    {nonZeroSeverity.map((entry) => (
                      <Cell key={entry.name} fill={SEVERITY_COLORS[entry.name] || '#757575'} />
                    ))}
                  </Pie>
                  <Tooltip />
                  <Legend />
                </PieChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>

        <div className="card">
          <div className="card-header">
            <h2 className="card-title">Incident Status Distribution</h2>
          </div>
          <div style={{ width: '100%', height: 270 }}>
            {nonZeroIncidents.length === 0 ? (
              <div style={{ height: '100%', display: 'flex', alignItems: 'center', justifyContent: 'center', color: '#757575' }}>
                No incidents recorded in selected range.
              </div>
            ) : (
              <ResponsiveContainer>
                <PieChart>
                  <Pie
                    data={nonZeroIncidents}
                    dataKey="value"
                    nameKey="name"
                    cx="50%"
                    cy="50%"
                    outerRadius={92}
                  >
                    {nonZeroIncidents.map((entry) => (
                      <Cell key={entry.name} fill={INCIDENT_COLORS[entry.name] || '#757575'} />
                    ))}
                  </Pie>
                  <Tooltip />
                  <Legend />
                </PieChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>
      </div>

      <div className="feeds-grid">
        <div className="card">
          <div className="card-header">
            <h2 className="card-title">Recent Security Alerts</h2>
            <Link to="/alerts" style={{ fontSize: '0.8rem', fontWeight: 600 }}>
              View all
            </Link>
          </div>
          {(feeds.recent_alerts || []).length === 0 ? (
            <p style={{ fontSize: '0.85rem', color: '#757575' }}>No recent alerts.</p>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              {feeds.recent_alerts.map((alert) => (
                <div
                  key={alert.alert_id}
                  style={{ borderBottom: '1px solid #F0F0F0', paddingBottom: 8 }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6 }}>
                    <strong style={{ fontSize: '0.85rem' }}>{alert.threat_type}</strong>
                    <SeverityBadge severity={alert.severity} />
                  </div>
                  <div style={{ fontSize: '0.78rem', color: '#757575', marginTop: 2 }}>
                    User: {alert.username} · {alert.ip_address}
                  </div>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: 4 }}>
                    <StatusBadge status={alert.status} />
                    <span style={{ fontSize: '0.73rem', color: '#757575' }}>
                      {formatUtcTimestamp(alert.created_at)}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="card">
          <div className="card-header">
            <h2 className="card-title">Latest Login Activities</h2>
            <Link to="/security-logs" style={{ fontSize: '0.8rem', fontWeight: 600 }}>
              View logs
            </Link>
          </div>
          {(feeds.latest_logins || []).length === 0 ? (
            <p style={{ fontSize: '0.85rem', color: '#757575' }}>No recent login activities.</p>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              {feeds.latest_logins.map((log) => (
                <div key={log.log_id} style={{ borderBottom: '1px solid #F0F0F0', paddingBottom: 8 }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <strong style={{ fontSize: '0.85rem' }}>{log.attempted_username}</strong>
                    <StatusBadge status={log.status} />
                  </div>
                  <div style={{ fontSize: '0.78rem', color: '#757575', marginTop: 2 }}>
                    {log.event_type} · {log.ip_address}
                  </div>
                  <div style={{ fontSize: '0.73rem', color: '#757575', marginTop: 2 }}>
                    {formatUtcTimestamp(log.timestamp)}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="card">
          <div className="card-header">
            <h2 className="card-title">Recent Incident Updates</h2>
            <Link to="/incidents" style={{ fontSize: '0.8rem', fontWeight: 600 }}>
              Manage
            </Link>
          </div>
          {(feeds.recent_incident_updates || []).length === 0 ? (
            <p style={{ fontSize: '0.85rem', color: '#757575' }}>No incident updates yet.</p>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              {feeds.recent_incident_updates.map((upd) => (
                <div key={upd.update_id} style={{ borderBottom: '1px solid #F0F0F0', paddingBottom: 8 }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6 }}>
                    <strong style={{ fontSize: '0.84rem' }}>{upd.incident_title}</strong>
                    <StatusBadge status={upd.updated_status} />
                  </div>
                  <p style={{ fontSize: '0.79rem', color: '#303030', marginTop: 3 }}>{upd.notes}</p>
                  <div style={{ fontSize: '0.73rem', color: '#757575', marginTop: 2 }}>
                    By {upd.analyst_name} · {formatUtcTimestamp(upd.timestamp)}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
