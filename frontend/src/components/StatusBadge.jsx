import React from 'react';

export function SeverityBadge({ severity }) {
  const map = {
    Low: 'badge-success',
    Medium: 'badge-warning',
    High: 'badge-critical',
    Critical: 'badge-critical',
  };
  return <span className={`badge ${map[severity] || 'badge-neutral'}`}>{severity || 'Unknown'}</span>;
}

export function StatusBadge({ status }) {
  const normalized = (status || '').toLowerCase();
  let cls = 'badge-neutral';

  if (['active', 'success', 'resolved', 'closed'].includes(normalized)) {
    cls = 'badge-success';
  } else if (
    ['restricted', 'warning', 'under investigation', 'in progress', 'acknowledged', 'open'].includes(normalized)
  ) {
    cls = 'badge-warning';
  } else if (['disabled', 'failure', 'blocked', 'new'].includes(normalized)) {
    cls = 'badge-critical';
  } else if (normalized === 'false positive') {
    cls = 'badge-neutral';
  }

  return <span className={`badge ${cls}`}>{status}</span>;
}

export function RoleBadge({ role }) {
  const labels = {
    admin: 'Administrator',
    analyst: 'Security Analyst',
    user: 'Normal User',
  };
  const cls = role === 'admin' ? 'badge-brown' : role === 'analyst' ? 'badge-warning' : 'badge-neutral';
  return <span className={`badge ${cls}`}>{labels[role] || role}</span>;
}

export function formatUtcTimestamp(isoStr) {
  if (!isoStr) return 'Never';
  const date = new Date(isoStr);
  if (Number.isNaN(date.getTime())) return isoStr;
  return date.toLocaleString();
}
