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

export default function Sidebar() {
  const { user, logout } = useAuth();

  return (
    <aside className="sidebar">
      <div className="brand">PENTURION</div>
      <nav className="sidebar-nav">
        {items.map(({ to, label }) => (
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
          <div className="sidebar-user" title={user.email}>
            {user.email}
          </div>
        )}
      </div>
    </aside>
  );
}
