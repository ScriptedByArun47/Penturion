import { lazy, Suspense } from "react";
import { Navigate, Route, Routes } from "react-router-dom";
import AppLayout from "./components/layout/AppLayout";
import ProtectedRoute, { AdminRoute } from "./auth/ProtectedRoute";
import { useAuth } from "./auth/AuthContext";
import { ThemeProvider } from "./theme/ThemeContext";

const Login = lazy(() => import("./pages/Login"));
const Register = lazy(() => import("./pages/Register"));
const Overview = lazy(() => import("./pages/Overview"));
const Projects = lazy(() => import("./pages/Projects"));
const Targets = lazy(() => import("./pages/Targets"));
const Authorization = lazy(() => import("./pages/Authorization"));
const Scans = lazy(() => import("./pages/Scans"));
const CoverageMap = lazy(() => import("./pages/CoverageMap"));
const Findings = lazy(() => import("./pages/Findings"));
const Reports = lazy(() => import("./pages/Reports"));
const Settings = lazy(() => import("./pages/Settings"));
const AdminDashboard = lazy(() => import("./pages/admin/AdminDashboard"));
const AgentInspector = lazy(() => import("./pages/admin/AgentInspector"));
const DataFlow = lazy(() => import("./pages/admin/DataFlow"));
const UsersRoles = lazy(() => import("./pages/admin/UsersRoles"));
const AuditLog = lazy(() => import("./pages/admin/AuditLog"));

function HomeRoute() {
  const { user } = useAuth();
  if (user?.role === "admin") {
    return <Navigate to="/admin" replace />;
  }
  return <Overview />;
}

function PageFallback() {
  return (
    <div className="card">
      <div className="empty">Loading...</div>
    </div>
  );
}

export default function App() {
  return (
    <ThemeProvider>
      <Suspense fallback={<PageFallback />}>
        <Routes>
          <Route path="/login" element={<Login />} />
          <Route path="/register" element={<Register />} />
          <Route element={<ProtectedRoute />}>
            <Route element={<AppLayout />}>
              <Route index element={<HomeRoute />} />
              <Route path="projects" element={<Projects />} />
              <Route path="targets" element={<Targets />} />
              <Route path="authorization" element={<Authorization />} />
              <Route path="scans" element={<Scans />} />
              <Route path="coverage" element={<CoverageMap />} />
              <Route path="findings" element={<Findings />} />
              <Route path="reports" element={<Reports />} />
              <Route path="settings" element={<Settings />} />
              <Route element={<AdminRoute />}>
                <Route path="admin" element={<AdminDashboard />} />
                <Route path="admin/inspector" element={<AgentInspector />} />
                <Route path="admin/data-flow" element={<DataFlow />} />
                <Route path="admin/users" element={<UsersRoles />} />
                <Route path="admin/audit-log" element={<AuditLog />} />
              </Route>
            </Route>
          </Route>
        </Routes>
      </Suspense>
    </ThemeProvider>
  );
}
