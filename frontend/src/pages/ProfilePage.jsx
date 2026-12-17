import React, { useCallback, useEffect, useState } from 'react';
import { KeyRound, ShieldCheck, UserCheck } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import api, { extractErrorMessage } from '../services/api';
import { RoleBadge, SeverityBadge, StatusBadge, formatUtcTimestamp } from '../components/StatusBadge';
import { EmptyState, ErrorState, LoadingState } from '../components/StateFeedback';

export default function ProfilePage() {
  const { user, updateLocalUser } = useAuth();

  const [username, setUsername] = useState(user?.username || '');
  const [email, setEmail] = useState(user?.email || '');
  const [profileMsg, setProfileMsg] = useState('');
  const [profileErr, setProfileErr] = useState('');
  const [savingProfile, setSavingProfile] = useState(false);

  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmNewPassword, setConfirmNewPassword] = useState('');
  const [pwMsg, setPwMsg] = useState('');
  const [pwErr, setPwErr] = useState('');
  const [savingPw, setSavingPw] = useState(false);

  const [history, setHistory] = useState([]);
  const [loadingHistory, setLoadingHistory] = useState(true);
  const [historyErr, setHistoryErr] = useState('');

  useEffect(() => {
    if (user) {
      setUsername(user.username || '');
      setEmail(user.email || '');
    }
  }, [user]);

  const fetchHistory = useCallback(async () => {
    setLoadingHistory(true);
    setHistoryErr('');
    try {
      const res = await api.get('/auth/login-history');
      setHistory(res.data.logs || []);
    } catch (err) {
      setHistoryErr(extractErrorMessage(err, 'Failed to load login history.'));
    } finally {
      setLoadingHistory(false);
    }
  }, []);

  useEffect(() => {
    fetchHistory();
  }, [fetchHistory]);

  const handleProfileSave = async (e) => {
    e.preventDefault();
    setProfileMsg('');
    setProfileErr('');
    setSavingProfile(true);
    try {
      const res = await api.put('/auth/profile', { username: username.trim(), email: email.trim() });
      updateLocalUser(res.data.user);
      setProfileMsg('Profile updated successfully.');
    } catch (err) {
      setProfileErr(extractErrorMessage(err, 'Could not update profile.'));
    } finally {
      setSavingProfile(false);
    }
  };

  const handlePasswordChange = async (e) => {
    e.preventDefault();
    setPwMsg('');
    setPwErr('');
    if (newPassword !== confirmNewPassword) {
      setPwErr('New password and confirmation do not match.');
      return;
    }
    setSavingPw(true);
    try {
      await api.put('/auth/change-password', {
        current_password: currentPassword,
        new_password: newPassword,
      });
      setPwMsg('Password changed successfully.');
      setCurrentPassword('');
      setNewPassword('');
      setConfirmNewPassword('');
      fetchHistory();
    } catch (err) {
      setPwErr(extractErrorMessage(err, 'Could not update password.'));
    } finally {
      setSavingPw(false);
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>My Profile &amp; Account Security</h1>
          <p className="page-subtitle">Manage your identity details, credentials, and personal authentication log</p>
        </div>
      </div>

      <div className="card" style={{ marginBottom: 20 }}>
        <div className="card-header">
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <ShieldCheck size={18} color="#4E342E" />
            <h2 className="card-title">Account Security Status</h2>
          </div>
          <StatusBadge status={user?.account_status || 'active'} />
        </div>
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: 14 }}>
          <div>
            <div className="stat-label">User ID</div>
            <div style={{ fontWeight: 600, marginTop: 3 }}>#{user?.user_id}</div>
          </div>
          <div>
            <div className="stat-label">Assigned Role</div>
            <div style={{ marginTop: 4 }}>
              <RoleBadge role={user?.role} />
            </div>
          </div>
          <div>
            <div className="stat-label">Last Login</div>
            <div style={{ fontWeight: 500, fontSize: '0.88rem', marginTop: 3 }}>
              {formatUtcTimestamp(user?.last_login)}
            </div>
          </div>
          <div>
            <div className="stat-label">Member Since</div>
            <div style={{ fontWeight: 500, fontSize: '0.88rem', marginTop: 3 }}>
              {formatUtcTimestamp(user?.created_at)}
            </div>
          </div>
        </div>
      </div>

      <div className="charts-grid">
        <div className="card">
          <div className="card-header">
            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <UserCheck size={18} color="#4E342E" />
              <h2 className="card-title">Personal Information</h2>
            </div>
          </div>
          {profileMsg && <div className="alert-banner success">{profileMsg}</div>}
          {profileErr && <div className="alert-banner error">{profileErr}</div>}

          <form onSubmit={handleProfileSave}>
            <div className="form-group">
              <label className="form-label" htmlFor="prof-username">Username</label>
              <input
                id="prof-username"
                className="input"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                required
              />
            </div>
            <div className="form-group">
              <label className="form-label" htmlFor="prof-email">Email Address</label>
              <input
                id="prof-email"
                type="email"
                className="input"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                required
              />
            </div>
            <button type="submit" className="btn btn-primary" disabled={savingProfile}>
              {savingProfile ? 'Saving...' : 'Update Profile'}
            </button>
          </form>
        </div>

        <div className="card">
          <div className="card-header">
            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <KeyRound size={18} color="#4E342E" />
              <h2 className="card-title">Change Password</h2>
            </div>
          </div>
          {pwMsg && <div className="alert-banner success">{pwMsg}</div>}
          {pwErr && <div className="alert-banner error">{pwErr}</div>}

          <form onSubmit={handlePasswordChange}>
            <div className="form-group">
              <label className="form-label" htmlFor="curr-pw">Current Password</label>
              <input
                id="curr-pw"
                type="password"
                className="input"
                value={currentPassword}
                onChange={(e) => setCurrentPassword(e.target.value)}
                required
              />
            </div>
            <div className="form-group">
              <label className="form-label" htmlFor="new-pw">New Password</label>
              <input
                id="new-pw"
                type="password"
                className="input"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                required
              />
            </div>
            <div className="form-group">
              <label className="form-label" htmlFor="conf-pw">Confirm New Password</label>
              <input
                id="conf-pw"
                type="password"
                className="input"
                value={confirmNewPassword}
                onChange={(e) => setConfirmNewPassword(e.target.value)}
                required
              />
            </div>
            <button type="submit" className="btn btn-primary" disabled={savingPw}>
              {savingPw ? 'Updating...' : 'Change Password'}
            </button>
          </form>
        </div>
      </div>

      <div className="card">
        <div className="card-header">
          <h2 className="card-title">Personal Login &amp; Security History</h2>
        </div>

        {loadingHistory ? (
          <LoadingState message="Loading login history..." />
        ) : historyErr ? (
          <ErrorState message={historyErr} onRetry={fetchHistory} />
        ) : history.length === 0 ? (
          <EmptyState title="No login history yet" subtitle="Your authentication events will appear here." />
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Event Type</th>
                  <th>Source IP</th>
                  <th>Status</th>
                  <th>Severity</th>
                  <th>Description</th>
                  <th>Timestamp</th>
                </tr>
              </thead>
              <tbody>
                {history.map((item) => (
                  <tr key={item.log_id}>
                    <td style={{ fontWeight: 600 }}>{item.event_type}</td>
                    <td>{item.ip_address}</td>
                    <td><StatusBadge status={item.status} /></td>
                    <td><SeverityBadge severity={item.severity} /></td>
                    <td>{item.description}</td>
                    <td>{formatUtcTimestamp(item.timestamp)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
