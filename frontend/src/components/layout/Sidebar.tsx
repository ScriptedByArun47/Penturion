import { NavLink } from "react-router-dom";
import { useAuth } from "../../auth/AuthContext";

const USE_MOCK = import.meta.env.VITE_USE_MOCK === "true";

const items = [
  { to: "/", label: "Dashboard" },
  { to: "/projects", label: "Projects" },
  { to: "/targets", label: "Targets" },
  { to: "/authorization", label: "Authorization" },
  { to: "/scans", label: "Scans" },
  { to: "/coverage", label: "Coverage map" },
  { to: "/findings", label: "All findings" },
  { to: "/reports", label: "Reports" },
  { to: "/settings", label: "Settings" },
];

const reviewerItems = [
  { to: "/", label: "Dashboard" },
  { to: "/coverage", label: "Coverage map" },
  { to: "/reports", label: "Scan report" },
];

const adminItems = [
  { to: "/admin", label: "Dashboard" },
  { to: "/admin/inspector", label: "Agent inspector" },
  { to: "/admin/data-flow", label: "Data flow" },
  { to: "/admin/users", label: "Users and roles" },
  { to: "/admin/audit-log", label: "Audit log" },
];

export default function Sidebar() {
  const { user, isReviewer, logout } = useAuth();
  const isAdmin = user?.role === "admin";
  const isSimpleSidebar = user?.role === "reviewer" || isAdmin;
  const visibleItems = isAdmin ? adminItems : user?.role === "reviewer" ? reviewerItems : items;

  return (
    <aside className="sidebar">
      <div className="brand">PENTURION</div>
      {user?.role === "reviewer" && (
        <span className="sidebar-role-badge">Reviewer account</span>
      )}
      {isAdmin && (
        <span className="sidebar-role-badge">Admin account</span>
      )}
      <nav className="sidebar-nav">
        {visibleItems.map(({ to, label }) => (
          <NavLink
            key={to}
            to={to}
            end={to === "/" || to === "/admin"}
            className={({ isActive }) => `nav-link${isActive ? " active" : ""}`}
          >
            {label}
          </NavLink>
        ))}
        {isSimpleSidebar && (
          <button
            type="button"
            className="nav-link nav-link-btn"
            onClick={logout}
          >
            Sign out
          </button>
        )}
      </nav>
      {!isSimpleSidebar && (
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
      )}
    </aside>
  );
}
