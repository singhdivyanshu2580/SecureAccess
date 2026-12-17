import React, { useCallback, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { AlertOctagon, Check, Eye, RefreshCw, Search, ShieldAlert, X } from 'lucide-react';
import api, { extractErrorMessage } from '../services/api';
import { useAuth } from '../context/AuthContext';
import { EmptyState, ErrorState, LoadingState } from '../components/StateFeedback';
import { SeverityBadge, StatusBadge, formatUtcTimestamp } from '../components/StatusBadge';

export default function ThreatAlertsPage() {
  const { refreshNotifications } = useAuth();
  const navigate = useNavigate();

  const [alerts, setAlerts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [feedback, setFeedback] = useState('');

  const [search, setSearch] = useState('');
  const [severity, setSeverity] = useState('');
  const [status, setStatus] = useState('');

  const [selectedDetail, setSelectedDetail] = useState(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [alertStatusInput, setAlertStatusInput] = useState('');
  const [alertNotesInput, setAlertNotesInput] = useState('');
  const [escalateTitle, setEscalateTitle] = useState('');
  const [saving, setSaving] = useState(false);

  const fetchAlerts = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const res = await api.get('/alerts', {
        params: {
          search: search || undefined,
          severity: severity || undefined,
          status: status || undefined,
        },
      });
      setAlerts(res.data.alerts || []);
    } catch (err) {
      setError(extractErrorMessage(err, 'Unable to load threat alerts.'));
    } finally {
      setLoading(false);
    }
  }, [search, severity, status]);

  useEffect(() => {
    fetchAlerts();
  }, [fetchAlerts]);

  const openAlertDetail = async (alertId) => {
    setDetailLoading(true);
    setError('');
    try {
      const res = await api.get(`/alerts/${alertId}`);
      setSelectedDetail(res.data);
      setAlertStatusInput(res.data.alert.status);
      setAlertNotesInput(res.data.alert.investigation_notes || '');
      setEscalateTitle(`Incident: ${res.data.alert.threat_type} (Alert #${res.data.alert.alert_id})`);
    } catch (err) {
      setError(extractErrorMessage(err, 'Unable to load alert details.'));
    } finally {
      setDetailLoading(false);
    }
  };

  const quickUpdateStatus = async (alertId, newStatus) => {
    setSaving(true);
    setFeedback('');
    try {
      await api.patch(`/alerts/${alertId}/status`, { status: newStatus });
      setFeedback(`Alert #${alertId} marked as ${newStatus}.`);
      await fetchAlerts();
      await refreshNotifications();
      if (selectedDetail?.alert?.alert_id === alertId) {
        await openAlertDetail(alertId);
      }
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to update alert status.'));
    } finally {
      setSaving(false);
    }
  };

  const saveAlertUpdate = async (e) => {
    e.preventDefault();
    if (!selectedDetail) return;
    setSaving(true);
    setFeedback('');
    try {
      await api.patch(`/alerts/${selectedDetail.alert.alert_id}/status`, {
        status: alertStatusInput,
        investigation_notes: alertNotesInput,
      });
      setFeedback(`Alert #${selectedDetail.alert.alert_id} updated.`);
      await fetchAlerts();
      await refreshNotifications();
      await openAlertDetail(selectedDetail.alert.alert_id);
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to update alert.'));
    } finally {
      setSaving(false);
    }
  };

  const handleEscalate = async () => {
    if (!selectedDetail) return;
    setSaving(true);
    try {
      const res = await api.post(`/alerts/${selectedDetail.alert.alert_id}/escalate`, {
        title: escalateTitle,
      });
      setSelectedDetail(null);
      setFeedback(`Alert escalated to Incident #${res.data.incident.incident_id}.`);
      await fetchAlerts();
      await refreshNotifications();
      navigate('/incidents');
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to escalate alert.'));
    } finally {
      setSaving(false);
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Threat Alert Management</h1>
          <p className="page-subtitle">
            Investigate rule-based suspicious activity alerts, review correlated logs, and escalate incidents
          </p>
        </div>
        <button type="button" className="btn btn-secondary" onClick={fetchAlerts}>
          <RefreshCw size={15} /> Refresh
        </button>
      </div>

      {feedback && <div className="alert-banner success">{feedback}</div>}
      {error && <ErrorState message={error} onRetry={fetchAlerts} />}

      <div className="card">
        <div className="filter-bar">
          <div className="search-input-wrap">
            <Search size={16} />
            <input
              type="text"
              className="input"
              placeholder="Search threat type, IP, or description..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
          <select className="select" value={severity} onChange={(e) => setSeverity(e.target.value)}>
            <option value="">All Severities</option>
            <option value="Low">Low</option>
            <option value="Medium">Medium</option>
            <option value="High">High</option>
            <option value="Critical">Critical</option>
          </select>
          <select className="select" value={status} onChange={(e) => setStatus(e.target.value)}>
            <option value="">All Statuses</option>
            <option value="New">New</option>
            <option value="Acknowledged">Acknowledged</option>
            <option value="Under Investigation">Under Investigation</option>
            <option value="False Positive">False Positive</option>
            <option value="Resolved">Resolved</option>
          </select>
        </div>

        {loading ? (
          <LoadingState message="Loading threat alerts..." />
        ) : alerts.length === 0 ? (
          <EmptyState title="No threat alerts found" subtitle="Rule-based detection alerts appear here when triggered." />
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Alert ID</th>
                  <th>Threat Type</th>
                  <th>Associated User</th>
                  <th>Source IP</th>
                  <th>Severity</th>
                  <th>Status</th>
                  <th>Detection Time</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {alerts.map((alert) => (
                  <tr key={alert.alert_id}>
                    <td>#{alert.alert_id}</td>
                    <td style={{ fontWeight: 600 }}>{alert.threat_type}</td>
                    <td>{alert.username}</td>
                    <td>{alert.ip_address}</td>
                    <td><SeverityBadge severity={alert.severity} /></td>
                    <td><StatusBadge status={alert.status} /></td>
                    <td style={{ whiteSpace: 'nowrap' }}>{formatUtcTimestamp(alert.created_at)}</td>
                    <td>
                      <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                        <button
                          type="button"
                          className="btn btn-secondary btn-sm"
                          onClick={() => openAlertDetail(alert.alert_id)}
                        >
                          <Eye size={13} /> Investigate
                        </button>
                        {alert.status === 'New' && (
                          <button
                            type="button"
                            className="btn btn-primary btn-sm"
                            disabled={saving}
                            onClick={() => quickUpdateStatus(alert.alert_id, 'Acknowledged')}
                          >
                            <Check size={13} /> Acknowledge
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Alert Detail & Investigation Modal */}
      {(selectedDetail || detailLoading) && (
        <div className="modal-backdrop">
          <div className="modal-card wide">
            <div className="modal-header">
              <h3>
                {detailLoading
                  ? 'Loading Alert Details...'
                  : `Threat Alert #${selectedDetail.alert.alert_id}: ${selectedDetail.alert.threat_type}`}
              </h3>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => setSelectedDetail(null)}
              >
                <X size={16} />
              </button>
            </div>

            {detailLoading ? (
              <div className="modal-body">
                <LoadingState message="Fetching correlated security logs..." />
              </div>
            ) : (
              <div className="modal-body">
                <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', marginBottom: 14 }}>
                  <SeverityBadge severity={selectedDetail.alert.severity} />
                  <StatusBadge status={selectedDetail.alert.status} />
                  <span className="badge badge-neutral">User: {selectedDetail.alert.username}</span>
                  <span className="badge badge-neutral">IP: {selectedDetail.alert.ip_address}</span>
                </div>

                <p style={{ fontSize: '0.9rem', marginBottom: 16, background: '#FAF8F7', padding: 12, borderRadius: 6, border: '1px solid #E5E7EB' }}>
                  {selectedDetail.alert.description}
                </p>

                <form onSubmit={saveAlertUpdate} style={{ marginBottom: 20 }}>
                  <div style={{ display: 'grid', gridTemplateColumns: '1fr 2fr', gap: 12 }}>
                    <div className="form-group">
                      <label className="form-label">Alert Status</label>
                      <select
                        className="select"
                        value={alertStatusInput}
                        onChange={(e) => setAlertStatusInput(e.target.value)}
                      >
                        <option value="New">New</option>
                        <option value="Acknowledged">Acknowledged</option>
                        <option value="Under Investigation">Under Investigation</option>
                        <option value="False Positive">False Positive</option>
                        <option value="Resolved">Resolved</option>
                      </select>
                    </div>
                    <div className="form-group">
                      <label className="form-label">Investigation Notes</label>
                      <input
                        className="input"
                        placeholder="Record analyst triage findings..."
                        value={alertNotesInput}
                        onChange={(e) => setAlertNotesInput(e.target.value)}
                      />
                    </div>
                  </div>
                  <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                    <button type="submit" className="btn btn-primary btn-sm" disabled={saving}>
                      Save Alert Update
                    </button>
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      disabled={saving}
                      onClick={() => quickUpdateStatus(selectedDetail.alert.alert_id, 'False Positive')}
                    >
                      <AlertOctagon size={14} /> Mark False Positive
                    </button>
                  </div>
                </form>

                <div style={{ borderTop: '1px solid #E5E7EB', paddingTop: 14, marginBottom: 18 }}>
                  <h4 style={{ fontSize: '0.9rem', fontWeight: 700, marginBottom: 8 }}>Escalate to Security Incident</h4>
                  <div style={{ display: 'flex', gap: 10 }}>
                    <input
                      className="input"
                      value={escalateTitle}
                      onChange={(e) => setEscalateTitle(e.target.value)}
                      placeholder="Incident title"
                    />
                    <button
                      type="button"
                      className="btn btn-danger"
                      style={{ whiteSpace: 'nowrap' }}
                      disabled={saving}
                      onClick={handleEscalate}
                    >
                      <ShieldAlert size={15} /> Escalate to Incident
                    </button>
                  </div>
                </div>

                <div>
                  <h4 style={{ fontSize: '0.9rem', fontWeight: 700, marginBottom: 8 }}>
                    Related Security Logs ({selectedDetail.related_logs.length})
                  </h4>
                  {selectedDetail.related_logs.length === 0 ? (
                    <p style={{ fontSize: '0.84rem', color: '#757575' }}>No correlated logs in window.</p>
                  ) : (
                    <div className="table-wrap" style={{ maxHeight: 220, overflowY: 'auto' }}>
                      <table className="data-table">
                        <thead>
                          <tr>
                            <th>Event</th>
                            <th>IP</th>
                            <th>Status</th>
                            <th>Time</th>
                          </tr>
                        </thead>
                        <tbody>
                          {selectedDetail.related_logs.map((l) => (
                            <tr key={l.log_id}>
                              <td>{l.event_type}</td>
                              <td>{l.ip_address}</td>
                              <td><StatusBadge status={l.status} /></td>
                              <td>{formatUtcTimestamp(l.timestamp)}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
