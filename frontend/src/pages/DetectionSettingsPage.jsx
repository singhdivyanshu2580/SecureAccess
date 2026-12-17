import React, { useCallback, useEffect, useState } from 'react';
import { Save, Sliders } from 'lucide-react';
import api, { extractErrorMessage } from '../services/api';
import { ErrorState, LoadingState } from '../components/StateFeedback';
import { SeverityBadge, formatUtcTimestamp } from '../components/StatusBadge';

export default function DetectionSettingsPage() {
  const [rules, setRules] = useState([]);
  const [loading, setLoading] = useState(true);
  const [savingId, setSavingId] = useState(null);
  const [error, setError] = useState('');
  const [feedback, setFeedback] = useState('');

  const fetchRules = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const res = await api.get('/settings/rules');
      setRules(res.data.rules || []);
    } catch (err) {
      setError(extractErrorMessage(err, 'Unable to load threat detection rules.'));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchRules();
  }, [fetchRules]);

  const updateLocalRule = (ruleId, field, value) => {
    setRules((prev) =>
      prev.map((rule) => (rule.rule_id === ruleId ? { ...rule, [field]: value } : rule))
    );
  };

  const handleSaveRule = async (rule) => {
    setSavingId(rule.rule_id);
    setError('');
    setFeedback('');
    try {
      const res = await api.put(`/settings/rules/${rule.rule_id}`, {
        threshold: Number(rule.threshold),
        time_window: Number(rule.time_window),
        severity: rule.severity,
        enabled: Boolean(rule.enabled),
      });
      setRules((prev) =>
        prev.map((r) => (r.rule_id === rule.rule_id ? res.data.rule : r))
      );
      setFeedback(`Updated rule '${rule.rule_name}'. Changes recorded in audit logs.`);
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to save detection rule.'));
    } finally {
      setSavingId(null);
    }
  };

  if (loading) return <LoadingState message="Loading rule-based detection engine configuration..." />;

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Detection Engine Settings</h1>
          <p className="page-subtitle">
            Configure thresholds, time windows, and severities for SecureAccess rule-based threat detection
          </p>
        </div>
      </div>

      {feedback && <div className="alert-banner success">{feedback}</div>}
      {error && <ErrorState message={error} onRetry={fetchRules} />}

      <div className="alert-banner info">
        <Sliders size={17} />
        <span>
          Rule matches flag suspicious activity for analyst review rather than automatically classifying events as confirmed attacks.
        </span>
      </div>

      <div style={{ display: 'grid', gap: 16 }}>
        {rules.map((rule) => (
          <div key={rule.rule_id} className="card">
            <div className="card-header">
              <div>
                <h2 className="card-title">{rule.rule_name}</h2>
                <p style={{ fontSize: '0.83rem', color: '#757575', marginTop: 2 }}>{rule.description}</p>
              </div>
              <SeverityBadge severity={rule.severity} />
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(170px, 1fr))', gap: 14, alignItems: 'end' }}>
              <div className="form-group" style={{ marginBottom: 0 }}>
                <label className="form-label">Threshold (events)</label>
                <input
                  type="number"
                  min={1}
                  max={1000}
                  className="input"
                  value={rule.threshold}
                  onChange={(e) => updateLocalRule(rule.rule_id, 'threshold', e.target.value)}
                />
              </div>

              <div className="form-group" style={{ marginBottom: 0 }}>
                <label className="form-label">Time Window (seconds)</label>
                <input
                  type="number"
                  min={10}
                  max={86400}
                  className="input"
                  value={rule.time_window}
                  onChange={(e) => updateLocalRule(rule.rule_id, 'time_window', e.target.value)}
                />
              </div>

              <div className="form-group" style={{ marginBottom: 0 }}>
                <label className="form-label">Alert Severity</label>
                <select
                  className="select"
                  value={rule.severity}
                  onChange={(e) => updateLocalRule(rule.rule_id, 'severity', e.target.value)}
                >
                  <option value="Low">Low</option>
                  <option value="Medium">Medium</option>
                  <option value="High">High</option>
                  <option value="Critical">Critical</option>
                </select>
              </div>

              <div className="form-group" style={{ marginBottom: 0 }}>
                <label className="form-label">Rule Status</label>
                <select
                  className="select"
                  value={rule.enabled ? 'enabled' : 'disabled'}
                  onChange={(e) => updateLocalRule(rule.rule_id, 'enabled', e.target.value === 'enabled')}
                >
                  <option value="enabled">Enabled</option>
                  <option value="disabled">Disabled</option>
                </select>
              </div>

              <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={savingId === rule.rule_id}
                  onClick={() => handleSaveRule(rule)}
                >
                  <Save size={15} />
                  {savingId === rule.rule_id ? 'Saving...' : 'Save Rule'}
                </button>
              </div>
            </div>

            <div style={{ fontSize: '0.75rem', color: '#757575', marginTop: 10 }}>
              Last updated: {formatUtcTimestamp(rule.updated_at)}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
