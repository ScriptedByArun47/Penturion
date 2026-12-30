import { useState, type FormEvent } from "react";
import { Link, Navigate, useNavigate } from "react-router-dom";
import { FileText, Share2, ShieldCheck } from "lucide-react";
import { register as registerRequest } from "../api/auth";
import { useAuth } from "../auth/AuthContext";

const MIN_PASSWORD = 12; // matches the backend rule

export default function Register() {
  const { user, login } = useAuth();
  const navigate = useNavigate();

  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  if (user) return <Navigate to="/" replace />;

  const onSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);

    if (password.length < MIN_PASSWORD) {
      setError(`Password must be at least ${MIN_PASSWORD} characters.`);
      return;
    }
    if (password !== confirm) {
      setError("Passwords do not match.");
      return;
    }

    setSubmitting(true);
    try {
      await registerRequest({ email: email.trim(), password });
      await login(email.trim(), password);
      navigate("/", { replace: true });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Registration failed.");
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
          <h2 style={{ margin: 0, fontSize: "1.25rem", fontWeight: 700 }}>Create account</h2>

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
            <span>Password (min {MIN_PASSWORD} characters)</span>
            <input
              type="password"
              placeholder="Password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              autoComplete="new-password"
              required
            />
          </label>

          <label className="field">
            <span>Confirm password</span>
            <input
              type="password"
              placeholder="Confirm password"
              value={confirm}
              onChange={(e) => setConfirm(e.target.value)}
              autoComplete="new-password"
              required
            />
          </label>

          {error && <div className="error" role="alert">{error}</div>}

          <button type="submit" className="btn-primary btn-block" disabled={submitting}>
            {submitting ? "Creating account..." : "Create account"}
          </button>

          <p className="muted" style={{ fontSize: "0.78rem", margin: 0 }}>
            Already have an account? <Link to="/login">Sign in</Link>
          </p>
        </form>
      </div>
    </div>
  );
}