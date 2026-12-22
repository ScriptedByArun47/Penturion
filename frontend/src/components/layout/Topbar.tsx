import { useLocation } from "react-router-dom";
import { LogOut, Shield } from "lucide-react";
import { useAuth } from "../../auth/AuthContext";

const USE_MOCK = import.meta.env.VITE_USE_MOCK === "true";

export default function Topbar() {
  const { pathname } = useLocation();
  const { user, logout } = useAuth();
  const title =
    pathname === "/"
      ? "Security Overview"
      : pathname.slice(1).replace(/^./, (c) => c.toUpperCase());

  return (
    <header className="topbar">
      <div className="topbar-title">
        <Shield size={18} style={{ color: "var(--accent)" }} />
        <h1>{title}</h1>
      </div>
      <div className="topbar-right">
        <span className={`pill ${USE_MOCK ? "pill-warn" : "pill-live"}`}>
          {USE_MOCK ? "Mock mode" : "Live API"}
        </span>
        {user && (
          <>
            <span className="user-info">
              {user.email} <span className="pill">{user.role}</span>
            </span>
            <button className="btn-ghost" onClick={logout}>
              <LogOut size={16} /> Logout
            </button>
          </>
        )}
      </div>
    </header>
  );
}
