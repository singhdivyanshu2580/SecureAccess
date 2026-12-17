import React, { useCallback, useEffect, useState } from 'react';
import { Lock, RefreshCw, Search } from 'lucide-react';
import api, { extractErrorMessage } from '../services/api';
import { EmptyState, ErrorState, LoadingState } from '../components/StateFeedback';
import { formatUtcTimestamp } from '../components/StatusBadge';

export default function AuditLogsPage() {
  const [logs, setLogs] = useState([]);
  const [actions, setActions] = useState([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [pages, setPages] = useState(1);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const [search, setSearch] = useState('');
  const [actionFilter, setActionFilter] = useState('');
  const [startDate, setStartDate] = useState('');
  const [endDate, setEndDate] = useState('');

  const fetchAuditLogs = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const res = await api.get('/audit-logs', {
        params: {
          search: search || undefined,
          action: actionFilter || undefined,
          start_date: startDate || undefined,
          end_date: endDate || undefined,
          page,
          per_page: 25,
        },
      });
      setLogs(res.data.audit_logs || []);
      setTotal(res.data.total || 0);
      setPages(res.data.pages || 1);
      if (res.data.actions) setActions(res.data.actions);
    } catch (err) {
      setError(extractErrorMessage(err, 'Unable to load audit logs.'));
    } finally {
      setLoading(false);
    }
  }, [search, actionFilter, startDate, endDate, page]);

  useEffect(() => {
    fetchAuditLogs();
  }, [fetchAuditLogs]);

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Audit Logs</h1>
          <p className="page-subtitle">
            Read-only compliance trail of administrative changes and SOC incident investigations
          </p>
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <span className="badge badge-brown">
            <Lock size={12} /> Read-Only Trail
          </span>
          <button type="button" className="btn btn-secondary" onClick={fetchAuditLogs}>
            <RefreshCw size={15} /> Refresh
          </button>
        </div>
      </div>

      {error && <ErrorState message={error} onRetry={fetchAuditLogs} />}

      <div className="card">
        <div className="filter-bar">
          <div className="search-input-wrap">
            <Search size={16} />
            <input
              type="text"
              className="input"
              placeholder="Search actor, action, target, or description..."
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                setPage(1);
              }}
            />
          </div>
          <select
            className="select"
            value={actionFilter}
            onChange={(e) => {
              setActionFilter(e.target.value);
              setPage(1);
            }}
          >
            <option value="">All Actions</option>
            {actions.map((act) => (
              <option key={act} value={act}>{act}</option>
            ))}
          </select>
          <input
            type="date"
            className="input"
            value={startDate}
            onChange={(e) => {
              setStartDate(e.target.value);
              setPage(1);
            }}
          />
          <input
            type="date"
            className="input"
            value={endDate}
            onChange={(e) => {
              setEndDate(e.target.value);
              setPage(1);
            }}
          />
        </div>

        {loading ? (
          <LoadingState message="Loading immutable audit logs..." />
        ) : logs.length === 0 ? (
          <EmptyState title="No audit logs found" />
        ) : (
          <>
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Audit ID</th>
                    <th>Performed By</th>
                    <th>Action</th>
                    <th>Affected Resource</th>
                    <th>Previous Value</th>
                    <th>Updated Value</th>
                    <th>Description</th>
                    <th>Timestamp</th>
                  </tr>
                </thead>
                <tbody>
                  {logs.map((entry) => (
                    <tr key={entry.audit_id}>
                      <td>#{entry.audit_id}</td>
                      <td>
                        <div style={{ fontWeight: 600 }}>{entry.performed_by}</div>
                        <div style={{ fontSize: '0.73rem', color: '#757575', textTransform: 'uppercase' }}>
                          {entry.performed_by_role}
                        </div>
                      </td>
                      <td><span className="badge badge-neutral">{entry.action}</span></td>
                      <td style={{ fontWeight: 500 }}>{entry.target}</td>
                      <td style={{ fontSize: '0.8rem', color: '#757575' }}>{entry.previous_value || '—'}</td>
                      <td style={{ fontSize: '0.8rem', color: '#4E342E', fontWeight: 500 }}>
                        {entry.updated_value || '—'}
                      </td>
                      <td style={{ maxWidth: 300 }}>{entry.description}</td>
                      <td style={{ whiteSpace: 'nowrap' }}>{formatUtcTimestamp(entry.timestamp)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="pagination">
              <span>Page {page} of {Math.max(1, pages)} ({total} audit records)</span>
              <div className="pagination-controls">
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  disabled={page <= 1}
                  onClick={() => setPage((p) => p - 1)}
                >
                  Previous
                </button>
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  disabled={page >= pages}
                  onClick={() => setPage((p) => p + 1)}
                >
                  Next
                </button>
              </div>
            </div>
          </>
        )}
      </div>
    </div>
  );
}
