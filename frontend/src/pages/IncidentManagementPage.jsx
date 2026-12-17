import React, { useCallback, useEffect, useState } from 'react';
import { Download, Eye, Plus, RefreshCw, Search, ShieldOff, X } from 'lucide-react';
import api, { extractErrorMessage } from '../services/api';
import { useAuth } from '../context/AuthContext';
import ConfirmModal from '../components/ConfirmModal';
import { EmptyState, ErrorState, LoadingState } from '../components/StateFeedback';
import { SeverityBadge, StatusBadge, formatUtcTimestamp } from '../components/StatusBadge';

const LIFECYCLE_STEPS = ['Open', 'Under Investigation', 'In Progress', 'Resolved', 'Closed'];

export default function IncidentManagementPage() {
  const { user: currentUser } = useAuth();

  const [incidents, setIncidents] = useState([]);
  const [analysts, setAnalysts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [feedback, setFeedback] = useState('');

  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [severityFilter, setSeverityFilter] = useState('');

  const [showCreateModal, setShowCreateModal] = useState(false);
  const [createForm, setCreateForm] = useState({
    title: '',
    threat_category: 'Brute Force / Credential Abuse',
    severity: 'High',
    description: '',
    assigned_to: '',
  });

  const [detailData, setDetailData] = useState(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [editForm, setEditForm] = useState({
    status: 'Open',
    severity: 'Medium',
    assigned_to: '',
    response_actions: '',
    resolution: '',
    notes: '',
  });
  const [noteText, setNoteText] = useState('');
  const [saving, setSaving] = useState(false);
  const [confirmDisable, setConfirmDisable] = useState(false);

  const fetchIncidents = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const [incRes, anaRes] = await Promise.all([
        api.get('/incidents', {
          params: {
            search: search || undefined,
            status: statusFilter || undefined,
            severity: severityFilter || undefined,
          },
        }),
        api.get('/users/analysts'),
      ]);
      setIncidents(incRes.data.incidents || []);
      setAnalysts(anaRes.data.analysts || []);
    } catch (err) {
      setError(extractErrorMessage(err, 'Unable to load incidents.'));
    } finally {
      setLoading(false);
    }
  }, [search, statusFilter, severityFilter]);

  useEffect(() => {
    fetchIncidents();
  }, [fetchIncidents]);

  const openDetail = async (incidentId) => {
    setDetailLoading(true);
    setError('');
    try {
      const res = await api.get(`/incidents/${incidentId}`);
      const inc = res.data.incident;
      setDetailData(res.data);
      setEditForm({
        status: inc.status,
        severity: inc.severity,
        assigned_to: inc.assigned_to || '',
        response_actions: inc.response_actions || '',
        resolution: inc.resolution || '',
        notes: '',
      });
    } catch (err) {
      setError(extractErrorMessage(err, 'Unable to load incident details.'));
    } finally {
      setDetailLoading(false);
    }
  };

  const handleCreate = async (e) => {
    e.preventDefault();
    setSaving(true);
    setFeedback('');
    try {
      await api.post('/incidents', {
        ...createForm,
        assigned_to: createForm.assigned_to ? Number(createForm.assigned_to) : undefined,
      });
      setShowCreateModal(false);
      setCreateForm({
        title: '',
        threat_category: 'Brute Force / Credential Abuse',
        severity: 'High',
        description: '',
        assigned_to: '',
      });
      setFeedback('New security incident created.');
      await fetchIncidents();
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to create incident.'));
    } finally {
      setSaving(false);
    }
  };

  const handleSaveIncident = async (e) => {
    e.preventDefault();
    if (!detailData) return;
    setSaving(true);
    setFeedback('');
    try {
      await api.put(`/incidents/${detailData.incident.incident_id}`, {
        ...editForm,
        assigned_to: editForm.assigned_to ? Number(editForm.assigned_to) : null,
      });
      setFeedback(`Incident #${detailData.incident.incident_id} updated.`);
      await fetchIncidents();
      await openDetail(detailData.incident.incident_id);
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to update incident.'));
    } finally {
      setSaving(false);
    }
  };

  const handleAddNote = async (e) => {
    e.preventDefault();
    if (!detailData || !noteText.trim()) return;
    setSaving(true);
    try {
      await api.post(`/incidents/${detailData.incident.incident_id}/notes`, { notes: noteText.trim() });
      setNoteText('');
      await openDetail(detailData.incident.incident_id);
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to add investigation note.'));
    } finally {
      setSaving(false);
    }
  };

  const handleDisableAffectedAccount = async () => {
    if (!detailData) return;
    setSaving(true);
    try {
      const res = await api.post(`/incidents/${detailData.incident.incident_id}/disable-account`);
      setFeedback(res.data.message);
      setConfirmDisable(false);
      await openDetail(detailData.incident.incident_id);
      await fetchIncidents();
    } catch (err) {
      setError(extractErrorMessage(err, 'Containment action failed.'));
      setConfirmDisable(false);
    } finally {
      setSaving(false);
    }
  };

  const handleExportReport = async (incidentId) => {
    try {
      const res = await api.get(`/incidents/${incidentId}/export`, { responseType: 'blob' });
      const url = window.URL.createObjectURL(new Blob([res.data]));
      const link = document.createElement('a');
      link.href = url;
      link.setAttribute('download', `incident_${incidentId}_report.txt`);
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.URL.revokeObjectURL(url);
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to export incident report.'));
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Incident Management</h1>
          <p className="page-subtitle">
            Coordinate threat investigations, containment actions, and incident resolution lifecycle
          </p>
        </div>
        <div style={{ display: 'flex', gap: 10 }}>
          <button type="button" className="btn btn-secondary" onClick={fetchIncidents}>
            <RefreshCw size={15} /> Refresh
          </button>
          <button type="button" className="btn btn-primary" onClick={() => setShowCreateModal(true)}>
            <Plus size={16} /> New Incident
          </button>
        </div>
      </div>

      {feedback && <div className="alert-banner success">{feedback}</div>}
      {error && <ErrorState message={error} onRetry={fetchIncidents} />}

      <div className="card">
        <div className="filter-bar">
          <div className="search-input-wrap">
            <Search size={16} />
            <input
              type="text"
              className="input"
              placeholder="Search title, threat category, or description..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
          <select className="select" value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)}>
            <option value="">All Statuses</option>
            {LIFECYCLE_STEPS.map((st) => (
              <option key={st} value={st}>{st}</option>
            ))}
          </select>
          <select className="select" value={severityFilter} onChange={(e) => setSeverityFilter(e.target.value)}>
            <option value="">All Severities</option>
            <option value="Low">Low</option>
            <option value="Medium">Medium</option>
            <option value="High">High</option>
            <option value="Critical">Critical</option>
          </select>
        </div>

        {loading ? (
          <LoadingState message="Loading security incidents..." />
        ) : incidents.length === 0 ? (
          <EmptyState title="No incidents found" subtitle="Create an incident or escalate one from Threat Alerts." />
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Title</th>
                  <th>Threat Category</th>
                  <th>Affected Account</th>
                  <th>Severity</th>
                  <th>Assigned Analyst</th>
                  <th>Status</th>
                  <th>Created</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {incidents.map((inc) => (
                  <tr key={inc.incident_id}>
                    <td>#{inc.incident_id}</td>
                    <td style={{ fontWeight: 600 }}>{inc.title}</td>
                    <td>{inc.threat_category}</td>
                    <td>{inc.affected_account}</td>
                    <td><SeverityBadge severity={inc.severity} /></td>
                    <td>{inc.assigned_analyst}</td>
                    <td><StatusBadge status={inc.status} /></td>
                    <td style={{ whiteSpace: 'nowrap' }}>{formatUtcTimestamp(inc.created_at)}</td>
                    <td>
                      <div style={{ display: 'flex', gap: 6 }}>
                        <button
                          type="button"
                          className="btn btn-secondary btn-sm"
                          onClick={() => openDetail(inc.incident_id)}
                        >
                          <Eye size={13} /> Manage
                        </button>
                        <button
                          type="button"
                          className="btn btn-secondary btn-sm"
                          onClick={() => handleExportReport(inc.incident_id)}
                          title="Export incident report"
                        >
                          <Download size={13} />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Create Incident Modal */}
      {showCreateModal && (
        <div className="modal-backdrop">
          <div className="modal-card">
            <div className="modal-header">
              <h3>Create Security Incident</h3>
              <button type="button" className="btn btn-secondary btn-sm" onClick={() => setShowCreateModal(false)}>
                <X size={16} />
              </button>
            </div>
            <form onSubmit={handleCreate}>
              <div className="modal-body">
                <div className="form-group">
                  <label className="form-label">Incident Title</label>
                  <input
                    className="input"
                    value={createForm.title}
                    onChange={(e) => setCreateForm({ ...createForm, title: e.target.value })}
                    required
                  />
                </div>
                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12 }}>
                  <div className="form-group">
                    <label className="form-label">Threat Category</label>
                    <input
                      className="input"
                      value={createForm.threat_category}
                      onChange={(e) => setCreateForm({ ...createForm, threat_category: e.target.value })}
                      required
                    />
                  </div>
                  <div className="form-group">
                    <label className="form-label">Severity</label>
                    <select
                      className="select"
                      value={createForm.severity}
                      onChange={(e) => setCreateForm({ ...createForm, severity: e.target.value })}
                    >
                      <option value="Low">Low</option>
                      <option value="Medium">Medium</option>
                      <option value="High">High</option>
                      <option value="Critical">Critical</option>
                    </select>
                  </div>
                </div>
                <div className="form-group">
                  <label className="form-label">Assign Analyst</label>
                  <select
                    className="select"
                    value={createForm.assigned_to}
                    onChange={(e) => setCreateForm({ ...createForm, assigned_to: e.target.value })}
                  >
                    <option value="">Assign to me</option>
                    {analysts.map((a) => (
                      <option key={a.user_id} value={a.user_id}>
                        {a.username} ({a.role})
                      </option>
                    ))}
                  </select>
                </div>
                <div className="form-group">
                  <label className="form-label">Description</label>
                  <textarea
                    className="textarea"
                    rows={3}
                    value={createForm.description}
                    onChange={(e) => setCreateForm({ ...createForm, description: e.target.value })}
                    required
                  />
                </div>
              </div>
              <div className="modal-footer">
                <button type="button" className="btn btn-secondary" onClick={() => setShowCreateModal(false)}>
                  Cancel
                </button>
                <button type="submit" className="btn btn-primary" disabled={saving}>
                  {saving ? 'Creating...' : 'Create Incident'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Incident Detail Modal */}
      {(detailData || detailLoading) && (
        <div className="modal-backdrop">
          <div className="modal-card wide">
            <div className="modal-header">
              <h3>
                {detailLoading
                  ? 'Loading Incident...'
                  : `Incident #${detailData.incident.incident_id}: ${detailData.incident.title}`}
              </h3>
              <div style={{ display: 'flex', gap: 8 }}>
                {detailData && (
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={() => handleExportReport(detailData.incident.incident_id)}
                  >
                    <Download size={14} /> Export Report
                  </button>
                )}
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  onClick={() => setDetailData(null)}
                >
                  <X size={16} />
                </button>
              </div>
            </div>

            {detailLoading ? (
              <div className="modal-body">
                <LoadingState message="Loading incident details and timeline..." />
              </div>
            ) : (
              <div className="modal-body">
                {/* Lifecycle Progress Indicator */}
                <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginBottom: 14 }}>
                  {LIFECYCLE_STEPS.map((step) => {
                    const active = detailData.incident.status === step;
                    return (
                      <span
                        key={step}
                        className={`badge ${active ? 'badge-brown' : 'badge-neutral'}`}
                        style={active ? { fontWeight: 700, borderWidth: 2 } : {}}
                      >
                        {step}
                      </span>
                    );
                  })}
                </div>

                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(170px, 1fr))', gap: 10, marginBottom: 14, fontSize: '0.84rem' }}>
                  <div><strong>Category:</strong> {detailData.incident.threat_category}</div>
                  <div><strong>Related Alert:</strong> {detailData.incident.alert_id ? `#${detailData.incident.alert_id}` : 'Manual'}</div>
                  <div><strong>Affected Account:</strong> {detailData.incident.affected_account}</div>
                  <div><strong>Resolved:</strong> {detailData.incident.resolved_at ? formatUtcTimestamp(detailData.incident.resolved_at) : 'Pending'}</div>
                </div>

                <p style={{ fontSize: '0.88rem', background: '#FAF8F7', padding: 11, borderRadius: 6, border: '1px solid #E5E7EB', marginBottom: 16 }}>
                  {detailData.incident.description}
                </p>

                {/* Admin-only Containment Action */}
                {currentUser?.role === 'admin' &&
                  detailData.incident.affected_user_id &&
                  detailData.incident.affected_account_status !== 'disabled' && (
                    <div className="alert-banner info" style={{ justifyContent: 'space-between' }}>
                      <span>
                        Containment Action: Disable affected account <strong>{detailData.incident.affected_account}</strong>?
                      </span>
                      <button
                        type="button"
                        className="btn btn-danger btn-sm"
                        onClick={() => setConfirmDisable(true)}
                      >
                        <ShieldOff size={14} /> Disable Account
                      </button>
                    </div>
                  )}

                <form onSubmit={handleSaveIncident} style={{ marginBottom: 18 }}>
                  <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 10 }}>
                    <div className="form-group">
                      <label className="form-label">Status</label>
                      <select
                        className="select"
                        value={editForm.status}
                        onChange={(e) => setEditForm({ ...editForm, status: e.target.value })}
                      >
                        {LIFECYCLE_STEPS.map((st) => (
                          <option key={st} value={st}>{st}</option>
                        ))}
                      </select>
                    </div>
                    <div className="form-group">
                      <label className="form-label">Severity</label>
                      <select
                        className="select"
                        value={editForm.severity}
                        onChange={(e) => setEditForm({ ...editForm, severity: e.target.value })}
                      >
                        <option value="Low">Low</option>
                        <option value="Medium">Medium</option>
                        <option value="High">High</option>
                        <option value="Critical">Critical</option>
                      </select>
                    </div>
                    <div className="form-group">
                      <label className="form-label">Assigned Analyst</label>
                      <select
                        className="select"
                        value={editForm.assigned_to}
                        onChange={(e) => setEditForm({ ...editForm, assigned_to: e.target.value })}
                      >
                        <option value="">Unassigned</option>
                        {analysts.map((a) => (
                          <option key={a.user_id} value={a.user_id}>
                            {a.username} ({a.role})
                          </option>
                        ))}
                      </select>
                    </div>
                  </div>

                  <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
                    <div className="form-group">
                      <label className="form-label">Response &amp; Containment Actions</label>
                      <textarea
                        className="textarea"
                        rows={2}
                        value={editForm.response_actions}
                        onChange={(e) => setEditForm({ ...editForm, response_actions: e.target.value })}
                        placeholder="Document recommended or applied containment..."
                      />
                    </div>
                    <div className="form-group">
                      <label className="form-label">Resolution Summary</label>
                      <textarea
                        className="textarea"
                        rows={2}
                        value={editForm.resolution}
                        onChange={(e) => setEditForm({ ...editForm, resolution: e.target.value })}
                        placeholder="Root cause and closure details..."
                      />
                    </div>
                  </div>

                  <div className="form-group">
                    <label className="form-label">Update Summary Note (optional)</label>
                    <input
                      className="input"
                      value={editForm.notes}
                      onChange={(e) => setEditForm({ ...editForm, notes: e.target.value })}
                      placeholder="Brief note about this status or containment update..."
                    />
                  </div>

                  <button type="submit" className="btn btn-primary" disabled={saving}>
                    {saving ? 'Saving...' : 'Update Incident'}
                  </button>
                </form>

                {/* Add Note & Chronological Timeline */}
                <div style={{ borderTop: '1px solid #E5E7EB', paddingTop: 14, marginBottom: 16 }}>
                  <h4 style={{ fontSize: '0.92rem', fontWeight: 700, marginBottom: 8 }}>
                    Investigation Notes &amp; Timeline
                  </h4>
                  <form onSubmit={handleAddNote} style={{ display: 'flex', gap: 8, marginBottom: 12 }}>
                    <input
                      className="input"
                      placeholder="Add chronological investigation note..."
                      value={noteText}
                      onChange={(e) => setNoteText(e.target.value)}
                    />
                    <button type="submit" className="btn btn-secondary" disabled={saving || !noteText.trim()}>
                      Add Note
                    </button>
                  </form>

                  <div className="timeline">
                    {(detailData.incident.updates || []).map((u) => (
                      <div key={u.update_id} className="timeline-item">
                        <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.78rem', color: '#757575' }}>
                          <strong>{u.analyst_name} · {u.previous_status ? `${u.previous_status} → ` : ''}{u.updated_status}</strong>
                          <span>{formatUtcTimestamp(u.timestamp)}</span>
                        </div>
                        <p style={{ fontSize: '0.85rem', marginTop: 4 }}>{u.notes}</p>
                      </div>
                    ))}
                  </div>
                </div>

                {/* Related Security Logs */}
                {detailData.related_logs?.length > 0 && (
                  <div style={{ borderTop: '1px solid #E5E7EB', paddingTop: 14 }}>
                    <h4 style={{ fontSize: '0.92rem', fontWeight: 700, marginBottom: 8 }}>
                      Related Security Events ({detailData.related_logs.length})
                    </h4>
                    <div className="table-wrap" style={{ maxHeight: 190, overflowY: 'auto' }}>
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
                          {detailData.related_logs.map((l) => (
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
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      )}

      <ConfirmModal
        open={confirmDisable}
        title="Confirm Account Deactivation"
        message={`Disable affected user account '${detailData?.incident?.affected_account}' as an incident containment measure?`}
        confirmLabel="Disable Account"
        confirmVariant="danger"
        loading={saving}
        onConfirm={handleDisableAffectedAccount}
        onCancel={() => setConfirmDisable(false)}
      />
    </div>
  );
}
