import { useEffect, useState, type FormEvent } from "react";
import {
  inviteAdminUser,
  listAdminUsers,
  updateAdminUserRole,
  updateAdminUserStatus,
} from "../../api/admin";
import ThemeToggle from "../../components/common/ThemeToggle";
import type { AdminUserItem } from "../../types";

function toUiRole(role: string): "tester" | "reviewer" | "admin" {
  if (role === "admin") return "admin";
  if (role === "reviewer") return "reviewer";
  return "tester";
}

const PERMISSION_MATRIX = [
  { label: "Create targets and run approved scans", tester: true, reviewer: false, admin: false },
  { label: "Approve targets", tester: false, reviewer: true, admin: false },
  { label: "View coverage map and report", tester: true, reviewer: true, admin: true },
  { label: "View raw agent requests and responses", tester: false, reviewer: false, admin: true },
  { label: "View data passed between agents", tester: false, reviewer: false, admin: true },
  { label: "Manage users and roles", tester: false, reviewer: false, admin: true },
  { label: "Read the audit log", tester: false, reviewer: false, admin: true },
];

export default function UsersRoles() {
  const [users, setUsers] = useState<AdminUserItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [inviteEmail, setInviteEmail] = useState("");
  const [inviteRole, setInviteRole] = useState<"tester" | "reviewer" | "admin">("tester");
  const [invitePassword, setInvitePassword] = useState("");
  const [inviting, setInviting] = useState(false);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const res = await listAdminUsers(1, 100);
        if (!cancelled) setUsers(res.items);
      } catch (err) {
        if (!cancelled) setError(err instanceof Error ? err.message : "Failed to load users.");
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  const onInvite = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    setInviting(true);
    try {
      const created = await inviteAdminUser({
        email: inviteEmail.trim(),
        role: inviteRole,
        password: invitePassword,
      });
      setUsers((prev) => [created, ...prev]);
      setInviteEmail("");
      setInvitePassword("");
      setNotice(`Invited ${created.email} as ${inviteRole}.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to invite user.");
    } finally {
      setInviting(false);
    }
  };

  const onChangeRole = async (userId: string, role: "tester" | "reviewer" | "admin") => {
    setError(null);
    setNotice(null);
    try {
      const updated = await updateAdminUserRole(userId, role);
      setUsers((prev) => prev.map((u) => (u.id === userId ? updated : u)));
      setNotice(`Updated role for ${updated.email}.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update role.");
    }
  };

  const onToggleStatus = async (user: AdminUserItem) => {
    setError(null);
    setNotice(null);
    try {
      const updated = await updateAdminUserStatus(user.id, !user.is_active);
      setUsers((prev) => prev.map((u) => (u.id === user.id ? updated : u)));
      setNotice(`${updated.email} ${updated.is_active ? "enabled" : "disabled"}.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update user status.");
    }
  };

  return (
    <div style={{ display: "grid", gap: 18 }}>
      <header className="page-header" style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start" }}>
        <div>
          <h1 style={{ margin: 0 }}>Users and roles</h1>
          <p className="muted" style={{ margin: "4px 0 0" }}>
            Who can do what in Penturion
          </p>
        </div>
        <ThemeToggle />
      </header>

      {error && <div className="error" role="alert">{error}</div>}
      {notice && (
        <div
          className="card"
          style={{ borderColor: "var(--accent, #9CBE83)", padding: "10px 14px", fontSize: "0.88rem" }}
        >
          {notice}
        </div>
      )}

      <section className="card" style={{ display: "grid", gap: 10 }}>
        <h2 style={{ margin: 0, fontSize: "1rem" }}>Invite a user</h2>
        <form className="toolbar" onSubmit={onInvite} style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
          <input
            type="email"
            placeholder="name@company.com"
            value={inviteEmail}
            onChange={(e) => setInviteEmail(e.target.value)}
            required
            disabled={inviting}
            style={{ flex: 2, minWidth: 220 }}
          />
          <input
            type="password"
            placeholder="Temporary password (min 8 chars)"
            value={invitePassword}
            onChange={(e) => setInvitePassword(e.target.value)}
            minLength={8}
            required
            disabled={inviting}
            style={{ flex: 1, minWidth: 180 }}
          />
          <select
            aria-label="Invite role"
            value={inviteRole}
            onChange={(e) => setInviteRole(e.target.value as "tester" | "reviewer" | "admin")}
            disabled={inviting}
          >
            <option value="tester">Tester</option>
            <option value="reviewer">Reviewer</option>
            <option value="admin">Admin</option>
          </select>
          <button type="submit" className="btn-primary" disabled={inviting}>
            {inviting ? "Inviting..." : "Send invite"}
          </button>
        </form>
        <div className="muted" style={{ fontSize: "0.78rem" }}>
          There is no public admin sign up. The first admin is created with a server command.
        </div>
      </section>

      <section className="card">
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 12 }}>
          <h2 style={{ margin: 0, fontSize: "1rem" }}>Users</h2>
          <span className="muted" style={{ fontSize: "0.78rem" }}>{users.length} accounts</span>
        </div>

        {loading ? (
          <div className="empty">Loading users...</div>
        ) : users.length === 0 ? (
          <div className="empty">No users found.</div>
        ) : (
          <div style={{ overflowX: "auto" }}>
            <table className="table">
              <thead>
                <tr>
                  <th>User</th>
                  <th>Role</th>
                  <th>Status</th>
                  <th>Last active</th>
                  <th>Access</th>
                </tr>
              </thead>
              <tbody>
                {users.map((u) => (
                  <tr key={u.id}>
                    <td>{u.email}</td>
                    <td>
                      <select
                        aria-label={`Role for ${u.email}`}
                        value={toUiRole(u.role)}
                        onChange={(e) =>
                          onChangeRole(u.id, e.target.value as "tester" | "reviewer" | "admin")
                        }
                      >
                        <option value="tester">Tester</option>
                        <option value="reviewer">Reviewer</option>
                        <option value="admin">Admin</option>
                      </select>
                    </td>
                    <td>
                      <span className="pill">{u.is_active ? "Active" : "Disabled"}</span>
                    </td>
                    <td className="muted">
                      {u.last_active_at
                        ? new Date(u.last_active_at).toLocaleDateString()
                        : "Never"}
                    </td>
                    <td>
                      <button
                        type="button"
                        className="btn-ghost btn-sm"
                        onClick={() => onToggleStatus(u)}
                      >
                        {u.is_active ? "Disable" : "Enable"}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="card">
        <h2 style={{ margin: "0 0 12px", fontSize: "1rem" }}>What each role can do</h2>
        <div style={{ overflowX: "auto" }}>
          <table className="table">
            <thead>
              <tr>
                <th>Permission</th>
                <th>Tester</th>
                <th>Reviewer</th>
                <th>Admin</th>
              </tr>
            </thead>
            <tbody>
              {PERMISSION_MATRIX.map((row) => (
                <tr key={row.label}>
                  <td>{row.label}</td>
                  <td>{row.tester ? <span className="pill">Allowed</span> : <span className="muted">No</span>}</td>
                  <td>{row.reviewer ? <span className="pill">Allowed</span> : <span className="muted">No</span>}</td>
                  <td>{row.admin ? <span className="pill">Allowed</span> : <span className="muted">No</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
