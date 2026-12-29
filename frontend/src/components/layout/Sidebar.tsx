import { NavLink } from "react-router-dom";
import { useAuth } from "../../auth/AuthContext";

const USE_MOCK = import.meta.env.VITE_USE_MOCK === "true";

const items = [
  { to: "/", label: "DASHBOARD" },
  { to: "/projects", label: "PROJECTS" },
  { to: "/targets", label: "TARGETS" },
  { to: "/authorization", label: "AUTHORIZATION" },
  { to: "/scans", label: "SCANS" },
  { to: "/coverage", label: "COVERAGE MAP" },
  { to: "/findings", label: "ALL FINDINGS" },
  { to: "/reports", label: "REPORTS" },
  { to: "/settings", label: "SETTINGS" },
];

const reviewerItems = [
  { to: "/", label: "DASHBOARD" },
  { to: "/authorization", label: "AUTHORIZATION" },
  { to: "/coverage", label: "COVERAGE MAP" },
  { to: "/reports", label: "REPORTS" },
  { to: "/settings", label: "SETTINGS" },
];

export default function Sidebar() {
  const { user, isReviewer, logout } = useAuth();
  const visibleItems = user?.role === "reviewer" ? reviewerItems : items;

  return (
    <aside className="sidebar">
      <div className="brand">PENTURION</div>
      <nav className="sidebar-nav">
        {visibleItems.map(({ to, label }) => (
          <NavLink
            key={to}
            to={to}
            end={to === "/"}
            className={({ isActive }) => `nav-link${isActive ? " active" : ""}`}
          >
            {label}
          </NavLink>
        ))}
      </nav>
      <div className="sidebar-footer">
        <div className="sidebar-meta">
          <span className="mode-text">{USE_MOCK ? "Sample data" : "Live API"}</span>
          {user && (
            <button type="button" className="sidebar-logout" onClick={logout} title="Sign out">
              Sign out
            </button>
          )}
        </div>
        {user && (
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6 }}>
            <div className="sidebar-user" title={user.email}>
              {user.email}
            </div>
            {isReviewer && (
              <span className="pill" style={{ fontSize: "0.68rem", padding: "1px 6px", textTransform: "capitalize" }}>
                {user.role}
              </span>
            )}
          </div>
        )}
      </div>
    </aside>
  );
}
