import { useState, type FormEvent } from "react";
import { Link, Navigate, useLocation, useNavigate } from "react-router-dom";
import { FileText, Share2, ShieldCheck } from "lucide-react";
import { useAuth } from "../auth/AuthContext";

export default function Login() {
  const { user, login } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const from = (location.state as { from?: string } | null)?.from ?? "/";

  const [roleTab, setRoleTab] = useState<"tester" | "reviewer" | "admin">("tester");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  if (user) return <Navigate to={user.role === "admin" ? "/admin" : "/"} replace />;

  const onSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const signedIn = await login(email.trim(), password);
      const target = signedIn.role === "admin" ? "/admin" : from;
      navigate(target, { replace: true });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Login failed.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="auth-wrap">
      <div className="auth-split-card">
        <div className="auth-split-left">
          <div className="brand">PENTURION</div>
          <h1 className="auth-hero-title">Web security testing, with permission built in.</h1>
          <div className="auth-features">
            <div className="auth-feature-item">
              <span className="auth-feature-icon" aria-hidden="true">
                <ShieldCheck size={16} />
              </span>
              <div>
                <div className="auth-feature-title">Approved targets only</div>
                <div className="auth-feature-desc">A reviewer signs off before any scan starts.</div>
              </div>
            </div>
            <div className="auth-feature-item">
              <span className="auth-feature-icon" aria-hidden="true">
                <Share2 size={16} />
              </span>
              <div>
                <div className="auth-feature-title">See every agent</div>
                <div className="auth-feature-desc">Follow all 16 agents live, with their findings.</div>
              </div>
            </div>
            <div className="auth-feature-item">
              <span className="auth-feature-icon" aria-hidden="true">
                <FileText size={16} />
              </span>
              <div>
                <div className="auth-feature-title">Reports ready to share</div>
                <div className="auth-feature-desc">Evidence, impact and fixes in one document.</div>
              </div>
            </div>
          </div>
        </div>

        <form className="auth-split-right" onSubmit={onSubmit}>
          <h2 style={{ margin: 0, fontSize: "1.25rem", fontWeight: 700 }}>Sign in</h2>

          <div className="auth-role-tabs" role="tablist" aria-label="Account role">
            <button
              type="button"
              role="tab"
              aria-selected={roleTab === "tester"}
              className={`auth-role-tab${roleTab === "tester" ? " active" : ""}`}
              onClick={() => setRoleTab("tester")}
            >
              Tester
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={roleTab === "reviewer"}
              className={`auth-role-tab${roleTab === "reviewer" ? " active" : ""}`}
              onClick={() => setRoleTab("reviewer")}
            >
              Reviewer
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={roleTab === "admin"}
              className={`auth-role-tab${roleTab === "admin" ? " active" : ""}`}
              onClick={() => setRoleTab("admin")}
            >
              Admin
            </button>
          </div>

          <label className="field">
            <span>Email</span>
            <input
              type="email"
              placeholder="you@company.com"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              autoComplete="username"
              required
            />
          </label>

          <label className="field">
            <span>Password</span>
            <div style={{ display: "flex", gap: 8 }}>
              <input
                type={showPassword ? "text" : "password"}
                placeholder="Password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                autoComplete="current-password"
                required
                style={{ flex: 1 }}
              />
              <button
                type="button"
                className="btn-ghost btn-sm"
                onClick={() => setShowPassword((v) => !v)}
              >
                {showPassword ? "Hide" : "Show"}
              </button>
            </div>
          </label>

          {error && <div className="error" role="alert">{error}</div>}

          <button type="submit" className="btn-primary btn-block" disabled={submitting}>
            {submitting
              ? "Signing in..."
              : roleTab === "admin"
                ? "Sign in as admin"
                : roleTab === "reviewer"
                  ? "Sign in as reviewer"
                  : "Sign in as tester"}
          </button>

          <p className="muted" style={{ fontSize: "0.78rem", margin: 0 }}>
            {roleTab === "admin"
              ? "No public admin signup. Admin accounts are provisioned via server CLI."
              : (
                <>
                  Test only systems you have written permission to assess.{" "}
                  <Link to="/register">Create account</Link>
                </>
              )}
          </p>
        </form>
      </div>
    </div>
  );
}