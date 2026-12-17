import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Edit3, KeyRound, LockOpen, Plus, Search, ShieldOff, UserCheck, X } from 'lucide-react';
import api, { extractErrorMessage } from '../services/api';
import { useAuth } from '../context/AuthContext';
import ConfirmModal from '../components/ConfirmModal';
import { EmptyState, ErrorState, LoadingState } from '../components/StateFeedback';
import { RoleBadge, StatusBadge, formatUtcTimestamp } from '../components/StatusBadge';

export default function UserManagementPage() {
  const { user: currentUser } = useAuth();

  const [users, setUsers] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [feedback, setFeedback] = useState('');

  const [search, setSearch] = useState('');
  const [roleFilter, setRoleFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [sortField, setSortField] = useState('user_id');
  const [sortAsc, setSortAsc] = useState(true);

  const [showAddModal, setShowAddModal] = useState(false);
  const [addForm, setAddForm] = useState({ username: '', email: '', password: '', role: 'user', account_status: 'active' });

  const [editingUser, setEditingUser] = useState(null);
  const [editForm, setEditForm] = useState({ username: '', email: '', role: 'user' });

  const [resetTarget, setResetTarget] = useState(null);
  const [resetPassword, setResetPassword] = useState('');

  const [confirmAction, setConfirmAction] = useState(null);
  const [submitting, setSubmitting] = useState(false);

  const fetchUsers = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const res = await api.get('/users', {
        params: {
          search: search || undefined,
          role: roleFilter || undefined,
          status: statusFilter || undefined,
        },
      });
      setUsers(res.data.users || []);
    } catch (err) {
      setError(extractErrorMessage(err, 'Unable to load users.'));
    } finally {
      setLoading(false);
    }
  }, [search, roleFilter, statusFilter]);

  useEffect(() => {
    fetchUsers();
  }, [fetchUsers]);

  const sortedUsers = useMemo(() => {
    return [...users].sort((a, b) => {
      const valA = a[sortField] ?? '';
      const valB = b[sortField] ?? '';
      if (valA < valB) return sortAsc ? -1 : 1;
      if (valA > valB) return sortAsc ? 1 : -1;
      return 0;
    });
  }, [users, sortField, sortAsc]);

  const toggleSort = (field) => {
    if (sortField === field) {
      setSortAsc((prev) => !prev);
    } else {
      setSortField(field);
      setSortAsc(true);
    }
  };

  const handleAddUser = async (e) => {
    e.preventDefault();
    setSubmitting(true);
    setError('');
    setFeedback('');
    try {
      await api.post('/users', addForm);
      setShowAddModal(false);
      setAddForm({ username: '', email: '', password: '', role: 'user', account_status: 'active' });
      setFeedback('New user account created successfully.');
      await fetchUsers();
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to create user.'));
    } finally {
      setSubmitting(false);
    }
  };

  const handleEditSubmit = async (e) => {
    e.preventDefault();
    if (!editingUser) return;
    setSubmitting(true);
    setError('');
    setFeedback('');
    try {
      await api.put(`/users/${editingUser.user_id}`, editForm);
      setEditingUser(null);
      setFeedback('User details updated successfully.');
      await fetchUsers();
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to update user.'));
    } finally {
      setSubmitting(false);
    }
  };

  const handlePasswordReset = async (e) => {
    e.preventDefault();
    if (!resetTarget) return;
    setSubmitting(true);
    setError('');
    setFeedback('');
    try {
      const res = await api.post(`/users/${resetTarget.user_id}/reset-password`, {
        new_password: resetPassword,
      });
      setResetTarget(null);
      setResetPassword('');
      setFeedback(res.data.message);
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to reset password.'));
    } finally {
      setSubmitting(false);
    }
  };

  const executeConfirmedAction = async () => {
    if (!confirmAction) return;
    setSubmitting(true);
    setError('');
    setFeedback('');
    try {
      if (confirmAction.type === 'status') {
        const res = await api.patch(`/users/${confirmAction.user.user_id}/status`, {
          account_status: confirmAction.targetStatus,
        });
        setFeedback(res.data.message);
      } else if (confirmAction.type === 'unrestrict') {
        const res = await api.patch(`/users/${confirmAction.user.user_id}/unrestrict`);
        setFeedback(res.data.message);
      }
      setConfirmAction(null);
      await fetchUsers();
    } catch (err) {
      setError(extractErrorMessage(err, 'Action failed.'));
      setConfirmAction(null);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>User Management</h1>
          <p className="page-subtitle">Manage identities, RBAC roles, account status, and temporary restrictions</p>
        </div>
        <button type="button" className="btn btn-primary" onClick={() => setShowAddModal(true)}>
          <Plus size={16} /> Add User
        </button>
      </div>

      {feedback && <div className="alert-banner success">{feedback}</div>}
      {error && <ErrorState message={error} onRetry={fetchUsers} />}

      <div className="card">
        <div className="filter-bar">
          <div className="search-input-wrap">
            <Search size={16} />
            <input
              type="text"
              className="input"
              placeholder="Search by username or email..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
          <select className="select" value={roleFilter} onChange={(e) => setRoleFilter(e.target.value)}>
            <option value="">All Roles</option>
            <option value="admin">Administrator</option>
            <option value="analyst">Security Analyst</option>
            <option value="user">Normal User</option>
          </select>
          <select className="select" value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)}>
            <option value="">All Statuses</option>
            <option value="active">Active</option>
            <option value="disabled">Disabled</option>
            <option value="restricted">Restricted</option>
          </select>
        </div>

        {loading ? (
          <LoadingState message="Loading user accounts..." />
        ) : sortedUsers.length === 0 ? (
          <EmptyState title="No matching users" subtitle="Adjust your search or filter selections." />
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th className="sortable" onClick={() => toggleSort('user_id')}>User ID</th>
                  <th className="sortable" onClick={() => toggleSort('username')}>Username</th>
                  <th className="sortable" onClick={() => toggleSort('email')}>Email</th>
                  <th className="sortable" onClick={() => toggleSort('role')}>Role</th>
                  <th className="sortable" onClick={() => toggleSort('account_status')}>Account Status</th>
                  <th className="sortable" onClick={() => toggleSort('last_login')}>Last Login</th>
                  <th className="sortable" onClick={() => toggleSort('created_at')}>Registration Date</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {sortedUsers.map((u) => {
                  const isSelf = u.user_id === currentUser?.user_id;
                  return (
                    <tr key={u.user_id}>
                      <td>#{u.user_id}</td>
                      <td style={{ fontWeight: 600 }}>{u.username}</td>
                      <td>{u.email}</td>
                      <td><RoleBadge role={u.role} /></td>
                      <td><StatusBadge status={u.account_status} /></td>
                      <td>{formatUtcTimestamp(u.last_login)}</td>
                      <td>{formatUtcTimestamp(u.created_at)}</td>
                      <td>
                        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                          <button
                            type="button"
                            className="btn btn-secondary btn-sm"
                            title="Edit user or role"
                            onClick={() => {
                              setEditingUser(u);
                              setEditForm({ username: u.username, email: u.email, role: u.role });
                            }}
                          >
                            <Edit3 size={13} /> Edit
                          </button>

                          {u.account_status === 'restricted' && (
                            <button
                              type="button"
                              className="btn btn-secondary btn-sm"
                              title="Remove temporary restriction"
                              onClick={() =>
                                setConfirmAction({
                                  type: 'unrestrict',
                                  user: u,
                                  title: 'Remove Temporary Restriction',
                                  message: `Restore login access for '${u.username}' by removing the temporary restriction?`,
                                  confirmLabel: 'Restore Account',
                                  confirmVariant: 'primary',
                                })
                              }
                            >
                              <LockOpen size={13} /> Unlock
                            </button>
                          )}

                          {u.account_status !== 'disabled' ? (
                            <button
                              type="button"
                              className="btn btn-danger btn-sm"
                              disabled={isSelf}
                              title={isSelf ? 'Cannot disable your own account' : 'Disable account'}
                              onClick={() =>
                                setConfirmAction({
                                  type: 'status',
                                  user: u,
                                  targetStatus: 'disabled',
                                  title: 'Confirm Account Deactivation',
                                  message: `Deactivate account '${u.username}'? The user will be unable to sign in, while audit history is preserved.`,
                                  confirmLabel: 'Disable Account',
                                  confirmVariant: 'danger',
                                })
                              }
                            >
                              <ShieldOff size={13} /> Disable
                            </button>
                          ) : (
                            <button
                              type="button"
                              className="btn btn-primary btn-sm"
                              onClick={() =>
                                setConfirmAction({
                                  type: 'status',
                                  user: u,
                                  targetStatus: 'active',
                                  title: 'Activate Account',
                                  message: `Re-activate account '${u.username}' and allow login access?`,
                                  confirmLabel: 'Activate Account',
                                  confirmVariant: 'primary',
                                })
                              }
                            >
                              <UserCheck size={13} /> Activate
                            </button>
                          )}

                          <button
                            type="button"
                            className="btn btn-secondary btn-sm"
                            title="Reset password"
                            onClick={() => {
                              setResetTarget(u);
                              setResetPassword('');
                            }}
                          >
                            <KeyRound size={13} /> Reset PW
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Add User Modal */}
      {showAddModal && (
        <div className="modal-backdrop">
          <div className="modal-card">
            <div className="modal-header">
              <h3>Add New User</h3>
              <button type="button" className="btn btn-secondary btn-sm" onClick={() => setShowAddModal(false)}>
                <X size={16} />
              </button>
            </div>
            <form onSubmit={handleAddUser}>
              <div className="modal-body">
                <div className="form-group">
                  <label className="form-label">Username</label>
                  <input
                    className="input"
                    value={addForm.username}
                    onChange={(e) => setAddForm({ ...addForm, username: e.target.value })}
                    required
                  />
                </div>
                <div className="form-group">
                  <label className="form-label">Email</label>
                  <input
                    type="email"
                    className="input"
                    value={addForm.email}
                    onChange={(e) => setAddForm({ ...addForm, email: e.target.value })}
                    required
                  />
                </div>
                <div className="form-group">
                  <label className="form-label">Initial Password</label>
                  <input
                    type="password"
                    className="input"
                    value={addForm.password}
                    onChange={(e) => setAddForm({ ...addForm, password: e.target.value })}
                    required
                  />
                </div>
                <div className="form-group">
                  <label className="form-label">Role</label>
                  <select
                    className="select"
                    value={addForm.role}
                    onChange={(e) => setAddForm({ ...addForm, role: e.target.value })}
                  >
                    <option value="user">Normal User</option>
                    <option value="analyst">Security Analyst</option>
                    <option value="admin">Administrator</option>
                  </select>
                </div>
              </div>
              <div className="modal-footer">
                <button type="button" className="btn btn-secondary" onClick={() => setShowAddModal(false)}>
                  Cancel
                </button>
                <button type="submit" className="btn btn-primary" disabled={submitting}>
                  {submitting ? 'Creating...' : 'Create User'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Edit User Modal */}
      {editingUser && (
        <div className="modal-backdrop">
          <div className="modal-card">
            <div className="modal-header">
              <h3>Edit User: {editingUser.username}</h3>
              <button type="button" className="btn btn-secondary btn-sm" onClick={() => setEditingUser(null)}>
                <X size={16} />
              </button>
            </div>
            <form onSubmit={handleEditSubmit}>
              <div className="modal-body">
                <div className="form-group">
                  <label className="form-label">Username</label>
                  <input
                    className="input"
                    value={editForm.username}
                    onChange={(e) => setEditForm({ ...editForm, username: e.target.value })}
                    required
                  />
                </div>
                <div className="form-group">
                  <label className="form-label">Email</label>
                  <input
                    type="email"
                    className="input"
                    value={editForm.email}
                    onChange={(e) => setEditForm({ ...editForm, email: e.target.value })}
                    required
                  />
                </div>
                <div className="form-group">
                  <label className="form-label">Assigned Role</label>
                  <select
                    className="select"
                    value={editForm.role}
                    onChange={(e) => setEditForm({ ...editForm, role: e.target.value })}
                  >
                    <option value="user">Normal User</option>
                    <option value="analyst">Security Analyst</option>
                    <option value="admin">Administrator</option>
                  </select>
                </div>
              </div>
              <div className="modal-footer">
                <button type="button" className="btn btn-secondary" onClick={() => setEditingUser(null)}>
                  Cancel
                </button>
                <button type="submit" className="btn btn-primary" disabled={submitting}>
                  {submitting ? 'Saving...' : 'Save Changes'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Password Reset Modal */}
      {resetTarget && (
        <div className="modal-backdrop">
          <div className="modal-card">
            <div className="modal-header">
              <h3>Reset Password: {resetTarget.username}</h3>
              <button type="button" className="btn btn-secondary btn-sm" onClick={() => setResetTarget(null)}>
                <X size={16} />
              </button>
            </div>
            <form onSubmit={handlePasswordReset}>
              <div className="modal-body">
                <div className="alert-banner info">
                  Password must be at least 8 characters with uppercase, lowercase, digit, and special character.
                </div>
                <div className="form-group">
                  <label className="form-label">New Password</label>
                  <input
                    type="password"
                    className="input"
                    value={resetPassword}
                    onChange={(e) => setResetPassword(e.target.value)}
                    required
                  />
                </div>
              </div>
              <div className="modal-footer">
                <button type="button" className="btn btn-secondary" onClick={() => setResetTarget(null)}>
                  Cancel
                </button>
                <button type="submit" className="btn btn-primary" disabled={submitting}>
                  {submitting ? 'Resetting...' : 'Reset Password'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      <ConfirmModal
        open={Boolean(confirmAction)}
        title={confirmAction?.title}
        message={confirmAction?.message}
        confirmLabel={confirmAction?.confirmLabel}
        confirmVariant={confirmAction?.confirmVariant}
        loading={submitting}
        onConfirm={executeConfirmedAction}
        onCancel={() => setConfirmAction(null)}
      />
    </div>
  );
}
