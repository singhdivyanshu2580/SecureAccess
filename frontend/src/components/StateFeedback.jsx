import React from 'react';
import { AlertCircle, Inbox, Loader2 } from 'lucide-react';

export function LoadingState({ message = 'Loading security data...' }) {
  return (
    <div className="card" style={{ textAlign: 'center', padding: '40px 20px', color: '#757575' }}>
      <Loader2 size={28} style={{ animation: 'spin 1s linear infinite', marginBottom: 10 }} />
      <p style={{ fontSize: '0.9rem' }}>{message}</p>
      <style>{`@keyframes spin { from { transform: rotate(0deg); } to { transform: rotate(360deg); } }`}</style>
    </div>
  );
}

export function ErrorState({ message, onRetry }) {
  return (
    <div className="alert-banner error" style={{ justifyContent: 'space-between' }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
        <AlertCircle size={18} />
        <span>{message || 'Failed to load data.'}</span>
      </div>
      {onRetry && (
        <button type="button" className="btn btn-secondary btn-sm" onClick={onRetry}>
          Retry
        </button>
      )}
    </div>
  );
}

export function EmptyState({ title = 'No records found', subtitle = 'Try adjusting your search or filter criteria.' }) {
  return (
    <div style={{ textAlign: 'center', padding: '36px 16px', color: '#757575' }}>
      <Inbox size={32} style={{ marginBottom: 8, opacity: 0.7 }} />
      <div style={{ fontWeight: 600, fontSize: '0.95rem', color: '#303030' }}>{title}</div>
      <div style={{ fontSize: '0.84rem', marginTop: 4 }}>{subtitle}</div>
    </div>
  );
}
