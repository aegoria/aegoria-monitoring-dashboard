import type { ReactNode } from "react";
import { BrowserRouter, Navigate, Route, Routes, useLocation } from "react-router-dom";

import Shell from "./components/Shell";
import { AuthProvider, useAuth } from "./lib/auth";
import Account from "./pages/Account";
import AddressDetail from "./pages/AddressDetail";
import Addresses from "./pages/Addresses";
import Alerts from "./pages/Alerts";
import Attack from "./pages/Attack";
import CaseDetail from "./pages/CaseDetail";
import Cases from "./pages/Cases";
import GroupDetail from "./pages/GroupDetail";
import Groups from "./pages/Groups";
import Library from "./pages/Library";
import SoftwareDetail from "./pages/SoftwareDetail";
import Devices from "./pages/Devices";
import IncidentDetail from "./pages/IncidentDetail";
import Incidents from "./pages/Incidents";
import Login from "./pages/Login";
import Logs from "./pages/Logs";
import Overview from "./pages/Overview";
import ReportDetail from "./pages/ReportDetail";
import Reports from "./pages/Reports";
import System from "./pages/System";
import NotFound from "./pages/NotFound";
import Team from "./pages/Team";
import Technique from "./pages/Technique";
import Webhooks from "./pages/Webhooks";
import Welcome from "./pages/Welcome";

// nothing behind the shell renders until the server has confirmed the session
function RequireAuth({ children }: { children: ReactNode }) {
  const { user, checking } = useAuth();
  const location = useLocation();
  if (checking) return null;
  if (!user) return <Navigate to="/login" replace state={{ from: location.pathname + location.search }} />;
  return children;
}

// other people's accounts do not exist for whoever may not see them
function RequireAdmin({ children }: { children: ReactNode }) {
  return useAuth().can("admin") ? children : <NotFound />;
}

export default function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Routes>
          <Route path="/login" element={<Login />} />
          <Route path="/welcome" element={<Welcome />} />
          <Route
            element={
              <RequireAuth>
                <Shell />
              </RequireAuth>
            }
          >
            <Route index element={<Overview />} />
            <Route path="incidents" element={<Incidents />} />
            <Route path="incidents/:id" element={<IncidentDetail />} />
            <Route path="attack" element={<Attack />} />
            <Route path="attack/:id" element={<Technique />} />
            <Route path="cases" element={<Cases />} />
            <Route path="cases/:id" element={<CaseDetail />} />
            <Route path="groups" element={<Groups />} />
            <Route path="groups/:id" element={<GroupDetail />} />
            <Route path="software/:id" element={<SoftwareDetail />} />
            <Route path="library" element={<Library />} />
            <Route path="addresses" element={<Addresses />} />
            <Route path="addresses/:ip" element={<AddressDetail />} />
            <Route path="alerts" element={<Alerts />} />
            <Route path="logs" element={<Logs />} />
            <Route path="devices" element={<Devices />} />
            <Route path="reports" element={<Reports />} />
            <Route path="reports/:id" element={<ReportDetail />} />
            <Route path="system" element={<System />} />
            <Route path="team" element={<RequireAdmin><Team /></RequireAdmin>} />
            <Route path="webhooks" element={<RequireAdmin><Webhooks /></RequireAdmin>} />
            <Route path="account" element={<Account />} />
            <Route path="*" element={<NotFound />} />
          </Route>
        </Routes>
      </BrowserRouter>
    </AuthProvider>
  );
}
