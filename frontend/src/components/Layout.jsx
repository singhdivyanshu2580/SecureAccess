import React, { useState } from 'react';
import { NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom';
import {
  Activity,
  AlertTriangle,
  Bell,
  ChevronDown,
  ClipboardList,
  FileText,
  LayoutDashboard,
  LogOut,
  Menu,
  PanelLeftClose,
  PanelLeftOpen,
  Settings,
  Shield,
  UserCheck,
  Users,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { SeverityBadge } from './StatusBadge';

const NAV_ITEMS = [
  { label: 'Dashboard', path: '/dashboard', icon: LayoutDashboard, roles: ['admin', 'analyst'] },
  { label: 'User Management', path: '/users', icon: Users, roles: ['admin'] },
  { label: 'Security Logs', path: '/security-logs', icon: FileText, roles: ['admin', 'analyst'] },
  { label: 'Threat Alerts', path: '/alerts', icon: AlertTriangle, roles: ['admin', 'analyst'] },
  { label: 'Incident Management', path: '/incidents', icon: Activity, roles: ['admin', 'analyst'] },
  { label: 'Audit Logs', path: '/audit-logs', icon: ClipboardList, roles: ['admin', 'analyst'] },
  { label: 'Detection Settings', path: '/settings', icon: Settings, roles: ['admin'] },
  { label: 'My Profile', path: '/profile', icon: UserCheck, roles: ['admin', 'analyst', 'user'] },
];

export default function Layout() {
  const { user, logout, newAlertsCount, newAlertsPreview } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();

  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [showNotifs, setShowNotifs] = useState(false);
  const [showProfileMenu, setShowProfileMenu] = useState(false);

  const visibleNav = NAV_ITEMS.filter((item) => item.roles.includes(user?.role));
  const currentTitle =
    visibleNav.find((item) => location.pathname.startsWith(item.path))?.label || 'SecureAccess';

  const handleLogout = async () => {
    await logout();
    navigate('/login');
  };

  return (
    <div className="app-shell">
      <aside className={`sidebar ${collapsed ? 'collapsed' : ''} ${mobileOpen ? 'mobile-open' : ''}`}>
        <div className="sidebar-brand">
          <div className="brand-icon-wrap">
            <Shield size={20} />
          </div>
          {!collapsed && (
            <div className="brand-text">
              <span className="brand-name">SecureAccess</span>
              <span className="brand-subtitle">IAM &amp; Threat Detection</span>
            </div>
          )}
        </div>

        <nav className="sidebar-nav" aria-label="Main navigation">
          {visibleNav.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.path}
                to={item.path}
                onClick={() => setMobileOpen(false)}
                className={({ isActive }) => `nav-item ${isActive ? 'active' : ''}`}
                title={collapsed ? item.label : undefined}
              >
                <Icon size={18} />
                {!collapsed && <span>{item.label}</span>}
              </NavLink>
            );
          })}
        </nav>

        <div className="sidebar-footer">
          <button
            type="button"
            className="nav-item"
            onClick={handleLogout}
            title={collapsed ? 'Logout' : undefined}
          >
            <LogOut size={18} />
            {!collapsed && <span>Logout</span>}
          </button>
        </div>
      </aside>

      <div className={`main-area ${collapsed ? 'sidebar-collapsed' : ''}`}>
        <header className="topbar">
          <div className="topbar-left">
            <button
              type="button"
              className="icon-btn"
              onClick={() => setCollapsed((prev) => !prev)}
              aria-label="Toggle sidebar collapse"
              title="Collapse/Expand sidebar"
            >
              {collapsed ? <PanelLeftOpen size={18} /> : <PanelLeftClose size={18} />}
            </button>
            <button
              type="button"
              className="icon-btn"
              onClick={() => setMobileOpen((prev) => !prev)}
              aria-label="Open mobile navigation"
              style={{ display: window.innerWidth <= 900 ? 'inline-flex' : 'none' }}
            >
              <Menu size={18} />
            </button>
            <span className="topbar-title">{currentTitle}</span>
            <span className="soc-scope-pill">Academic SOC Simulation</span>
          </div>

          <div className="topbar-right">
            {['admin', 'analyst'].includes(user?.role) && (
              <div style={{ position: 'relative' }}>
                <button
                  type="button"
                  className="icon-btn"
                  aria-label="New threat alerts"
                  onClick={() => {
                    setShowNotifs((prev) => !prev);
                    setShowProfileMenu(false);
                  }}
                >
                  <Bell size={18} />
                  {newAlertsCount > 0 && <span className="notif-badge">{newAlertsCount}</span>}
                </button>

                {showNotifs && (
                  <div className="dropdown-panel">
                    <div className="dropdown-header">
                      <span>New Threat Alerts ({newAlertsCount})</span>
                      <button
                        type="button"
                        className="btn btn-secondary btn-sm"
                        onClick={() => {
                          setShowNotifs(false);
                          navigate('/alerts');
                        }}
                      >
                        View All
                      </button>
                    </div>
                    <div style={{ maxHeight: 280, overflowY: 'auto' }}>
                      {newAlertsPreview.length === 0 ? (
                        <div style={{ padding: 16, fontSize: '0.84rem', color: '#757575', textAlign: 'center' }}>
                          No unread threat alerts.
                        </div>
                      ) : (
                        newAlertsPreview.map((alert) => (
                          <button
                            key={alert.alert_id}
                            type="button"
                            className="dropdown-item-btn"
                            style={{ flexDirection: 'column', alignItems: 'flex-start', borderBottom: '1px solid #F2F2F2' }}
                            onClick={() => {
                              setShowNotifs(false);
                              navigate('/alerts');
                            }}
                          >
                            <div style={{ display: 'flex', justifyContent: 'space-between', width: '100%', alignItems: 'center' }}>
                              <strong style={{ fontSize: '0.82rem' }}>{alert.threat_type}</strong>
                              <SeverityBadge severity={alert.severity} />
                            </div>
                            <span style={{ fontSize: '0.76rem', color: '#757575' }}>
                              User: {alert.username} · IP: {alert.ip_address}
                            </span>
                          </button>
                        ))
                      )}
                    </div>
                  </div>
                )}
              </div>
            )}

            <div style={{ position: 'relative' }}>
              <button
                type="button"
                className="profile-trigger"
                onClick={() => {
                  setShowProfileMenu((prev) => !prev);
                  setShowNotifs(false);
                }}
              >
                <div className="profile-avatar">
                  {(user?.username || 'U').charAt(0).toUpperCase()}
                </div>
                <div className="profile-meta">
                  <span className="profile-name">{user?.username}</span>
                  <span className="profile-role">{user?.role}</span>
                </div>
                <ChevronDown size={15} />
              </button>

              {showProfileMenu && (
                <div className="dropdown-panel profile-menu">
                  <button
                    type="button"
                    className="dropdown-item-btn"
                    onClick={() => {
                      setShowProfileMenu(false);
                      navigate('/profile');
                    }}
                  >
                    <UserCheck size={16} /> My Profile
                  </button>
                  <button
                    type="button"
                    className="dropdown-item-btn"
                    style={{ color: '#C62828' }}
                    onClick={handleLogout}
                  >
                    <LogOut size={16} /> Logout
                  </button>
                </div>
              )}
            </div>
          </div>
        </header>

        <main className="page-content">
          <Outlet />
        </main>

        <footer className="app-footer">
          <span>SecureAccess IAM &amp; Threat Detection Dashboard</span>
          <span>Monitors internal application security events only (Academic SOC Simulation).</span>
        </footer>
      </div>
    </div>
  );
}
