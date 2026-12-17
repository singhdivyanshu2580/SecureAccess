import React, { useCallback, useEffect, useState } from 'react';
import { Download, RefreshCw, Search } from 'lucide-react';
import api, { extractErrorMessage } from '../services/api';
import { EmptyState, ErrorState, LoadingState } from '../components/StateFeedback';
import { SeverityBadge, StatusBadge, formatUtcTimestamp } from '../components/StatusBadge';

export default function SecurityLogsPage() {
  const [logs, setLogs] = useState([]);
  const [eventTypes, setEventTypes] = useState([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [pages, setPages] = useState(1);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const [search, setSearch] = useState('');
  const [eventType, setEventType] = useState('');
  const [severity, setSeverity] = useState('');
  const [status, setStatus] = useState('');
  const [startDate, setStartDate] = useState('');
  const [endDate, setEndDate] = useState('');

  const buildParams = useCallback(() => ({
    search: search || undefined,
    event_type: eventType || undefined,
    severity: severity || undefined,
    status: status || undefined,
    start_date: startDate || undefined,
    end_date: endDate || undefined,
  }), [search, eventType, severity, status, startDate, endDate]);

  const fetchLogs = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const res = await api.get('/logs', {
        params: { ...buildParams(), page, per_page: 20 },
      });
      setLogs(res.data.logs || []);
      setTotal(res.data.total || 0);
      setPages(res.data.pages || 1);
      if (res.data.event_types) {
        setEventTypes(res.data.event_types);
      }
    } catch (err) {
      setError(extractErrorMessage(err, 'Unable to load security logs.'));
    } finally {
      setLoading(false);
    }
  }, [buildParams, page]);

  useEffect(() => {
    fetchLogs();
  }, [fetchLogs]);

  const handleExportCsv = async () => {
    try {
      const res = await api.get('/logs/export', {
        params: buildParams(),
        responseType: 'blob',
      });
      const url = window.URL.createObjectURL(new Blob([res.data]));
      const link = document.createElement('a');
      link.href = url;
      link.setAttribute('download', 'secureaccess_security_logs.csv');
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.URL.revokeObjectURL(url);
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to export CSV.'));
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Security Log Monitoring</h1>
          <p className="page-subtitle">
            Inspect authentication attempts, access violations, and account lifecycle events
          </p>
        </div>
        <div style={{ display: 'flex', gap: 10 }}>
          <button type="button" className="btn btn-secondary" onClick={fetchLogs}>
            <RefreshCw size={15} /> Refresh
          </button>
          <button type="button" className="btn btn-primary" onClick={handleExportCsv}>
            <Download size={15} /> Export CSV
          </button>
        </div>
      </div>

      {error && <ErrorState message={error} onRetry={fetchLogs} />}

      <div className="card">
        <div className="filter-bar">
          <div className="search-input-wrap">
            <Search size={16} />
            <input
              type="text"
              className="input"
              placeholder="Search username, IP address, or description..."
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                setPage(1);
              }}
            />
          </div>
          <select
            className="select"
            value={eventType}
            onChange={(e) => {
              setEventType(e.target.value);
              setPage(1);
            }}
          >
            <option value="">All Event Types</option>
            {eventTypes.map((et) => (
              <option key={et} value={et}>{et}</option>
            ))}
          </select>
          <select
            className="select"
            value={severity}
            onChange={(e) => {
              setSeverity(e.target.value);
              setPage(1);
            }}
          >
            <option value="">All Severities</option>
            <option value="Low">Low</option>
            <option value="Medium">Medium</option>
            <option value="High">High</option>
            <option value="Critical">Critical</option>
          </select>
          <select
            className="select"
            value={status}
            onChange={(e) => {
              setStatus(e.target.value);
              setPage(1);
            }}
          >
            <option value="">All Statuses</option>
            <option value="Success">Success</option>
            <option value="Failure">Failure</option>
            <option value="Blocked">Blocked</option>
            <option value="Warning">Warning</option>
          </select>
          <input
            type="date"
            className="input"
            value={startDate}
            onChange={(e) => {
              setStartDate(e.target.value);
              setPage(1);
            }}
            title="Start Date"
          />
          <input
            type="date"
            className="input"
            value={endDate}
            onChange={(e) => {
              setEndDate(e.target.value);
              setPage(1);
            }}
            title="End Date"
          />
        </div>

        {loading ? (
          <LoadingState message="Loading security logs..." />
        ) : logs.length === 0 ? (
          <EmptyState title="No security logs match filters" />
        ) : (
          <>
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Log ID</th>
                    <th>User / Attempted</th>
                    <th>Event Type</th>
                    <th>Source IP</th>
                    <th>Status</th>
                    <th>Severity</th>
                    <th>Description</th>
                    <th>Timestamp</th>
                  </tr>
                </thead>
                <tbody>
                  {logs.map((log) => (
                    <tr key={log.log_id}>
                      <td>#{log.log_id}</td>
                      <td>
                        <div style={{ fontWeight: 600 }}>{log.attempted_username}</div>
                        {log.username && log.username !== log.attempted_username && (
                          <div style={{ fontSize: '0.75rem', color: '#757575' }}>Account: {log.username}</div>
                        )}
                      </td>
                      <td style={{ fontWeight: 500 }}>{log.event_type}</td>
                      <td>{log.ip_address}</td>
                      <td><StatusBadge status={log.status} /></td>
                      <td><SeverityBadge severity={log.severity} /></td>
                      <td style={{ maxWidth: 340 }}>{log.description}</td>
                      <td style={{ whiteSpace: 'nowrap' }}>{formatUtcTimestamp(log.timestamp)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="pagination">
              <span>Showing page {page} of {Math.max(1, pages)} ({total} total events)</span>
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
