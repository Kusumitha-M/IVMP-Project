import { Navigate, Route, Routes } from "react-router-dom";
import Layout from "./components/Layout";
import { useAuth } from "./lib/auth";
import Account from "./pages/Account";
import Admin from "./pages/Admin";
import AssetDetail from "./pages/AssetDetail";
import CveExplorer from "./pages/CveExplorer";
import Assets from "./pages/Assets";
import FindingDetail from "./pages/FindingDetail";
import Findings from "./pages/Findings";
import FixFirst from "./pages/FixFirst";
import Intel from "./pages/Intel";
import Login from "./pages/Login";
import MlModel from "./pages/MlModel";
import Notifications from "./pages/Notifications";
import Overview from "./pages/Overview";
import RemediationDetail from "./pages/RemediationDetail";
import RemediationWorkflow from "./pages/RemediationWorkflow";
import Remediations from "./pages/Remediations";
import Reports from "./pages/Reports";
import RiskAcceptances from "./pages/RiskAcceptances";
import Scans from "./pages/Scans";
import Sla from "./pages/Sla";
import Verification from "./pages/Verification";

export default function App() {
  const { user } = useAuth();
  if (!user) return <Routes><Route path="*" element={<Login />} /></Routes>;
  return (
    <Routes>
      <Route element={<Layout />}>
        <Route index element={<Overview />} />
        <Route path="fix-first" element={<FixFirst />} />
        <Route path="findings" element={<Findings />} />
        <Route path="findings/:id" element={<FindingDetail />} />
        <Route path="assets" element={<Assets />} />
        <Route path="assets/:id" element={<AssetDetail />} />
        <Route path="scans" element={<Scans />} />
        <Route path="remediations" element={<Remediations />} />
        <Route path="remediations/:id" element={<RemediationDetail />} />
        <Route path="remediation-workflow" element={<RemediationWorkflow />} />
        <Route path="verification" element={<Verification />} />
        <Route path="cves" element={<CveExplorer />} />
        <Route path="acceptances" element={<RiskAcceptances />} />
        <Route path="sla" element={<Sla />} />
        <Route path="intel" element={<Intel />} />
        <Route path="ml" element={<MlModel />} />
        <Route path="reports" element={<Reports />} />
        <Route path="notifications" element={<Notifications />} />
        <Route path="account" element={<Account />} />
        <Route path="admin/*" element={<Admin />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  );
}
