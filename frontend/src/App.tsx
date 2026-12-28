import { lazy, Suspense } from "react";
import { Route, Routes } from "react-router-dom";
import AppLayout from "./components/layout/AppLayout";
import ProtectedRoute from "./auth/ProtectedRoute";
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
              <Route index element={<Overview />} />
              <Route path="projects" element={<Projects />} />
              <Route path="targets" element={<Targets />} />
              <Route path="authorization" element={<Authorization />} />
              <Route path="scans" element={<Scans />} />
              <Route path="coverage" element={<CoverageMap />} />
              <Route path="findings" element={<Findings />} />
              <Route path="reports" element={<Reports />} />
              <Route path="settings" element={<Settings />} />
            </Route>
          </Route>
        </Routes>
      </Suspense>
    </ThemeProvider>
  );
}
