import { lazy, Suspense } from "react";
import { Navigate, Route, Routes } from "react-router-dom";
import { LoadingBlock } from "@/components/common";
import { useAuth } from "@/hooks/useAuth";
import { LiveProvider } from "@/hooks/useLiveEvents";
import { AppLayout } from "@/layouts/AppLayout";
import Login from "@/pages/Login";

// Route-level code splitting keeps the initial bundle small.
const LiveOps = lazy(() => import("@/pages/LiveOps"));
const Dashboard = lazy(() => import("@/pages/Dashboard"));
const Alerts = lazy(() => import("@/pages/Alerts"));
const Cases = lazy(() => import("@/pages/Cases"));
const CaseWorkspace = lazy(() => import("@/pages/CaseWorkspace"));
const Assistant = lazy(() => import("@/pages/Assistant"));
const Reports = lazy(() => import("@/pages/Reports"));
const ReportViewer = lazy(() => import("@/pages/ReportViewer"));
const Knowledge = lazy(() => import("@/pages/Knowledge"));
const AuditLog = lazy(() => import("@/pages/AuditLog"));
const SettingsPage = lazy(() => import("@/pages/Settings"));

function Protected({ children }: { children: JSX.Element }) {
  const { user, loading } = useAuth();
  if (loading) return <LoadingBlock label="Restoring session…" />;
  if (!user) return <Navigate to="/login" replace />;
  return children;
}

const page = (el: JSX.Element) => <Suspense fallback={<LoadingBlock />}>{el}</Suspense>;

export default function App() {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route
        element={
          <Protected>
            <LiveProvider>
              <AppLayout />
            </LiveProvider>
          </Protected>
        }
      >
        <Route index element={page(<Dashboard />)} />
        <Route path="live" element={page(<LiveOps />)} />
        <Route path="alerts" element={page(<Alerts />)} />
        <Route path="cases" element={page(<Cases />)} />
        <Route path="cases/:caseId" element={page(<CaseWorkspace />)} />
        <Route path="assistant" element={page(<Assistant />)} />
        <Route path="assistant/:caseId" element={page(<Assistant />)} />
        <Route path="reports" element={page(<Reports />)} />
        <Route path="reports/:reportId" element={page(<ReportViewer />)} />
        <Route path="knowledge" element={page(<Knowledge />)} />
        <Route path="audit" element={page(<AuditLog />)} />
        <Route path="settings" element={page(<SettingsPage />)} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  );
}
