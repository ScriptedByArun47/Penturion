import { NavLink } from "react-router-dom";
import { useAuth } from "../../auth/AuthContext";

const USE_MOCK = import.meta.env.VITE_USE_MOCK === "true";

const items = [
  { to: "/", label: "Overview" },
  { to: "/projects", label: "Projects" },
  { to: "/targets", label: "Targets" },
  { to: "/authorization", label: "Authorization" },
  { to: "/scans", label: "Scans" },
  { to: "/findings", label: "Findings" },
  { to: "/reports", label: "Reports" },
  { to: "/settings", label: "Settings" },
];

export default function Sidebar() {
  const { user, logout } = useAuth();

  return (
    <aside className="sidebar">
      <div className="brand">Penturion</div>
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
          <span className="pill">{USE_MOCK ? "Sample data" : "Live API"}</span>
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
