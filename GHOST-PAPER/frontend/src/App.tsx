import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { AuthProvider } from "./context/AuthContext";
import { RoleGuard } from "./components/RoleGuard";
import { LandingPage } from "./pages/LandingPage";
import { LoginPage } from "./pages/LoginPage";
import { RegisterPage } from "./pages/RegisterPage";
import { ForgotPasswordPage } from "./pages/ForgotPasswordPage";
import { SuperAdminPortalPage } from "./pages/SuperAdminPortalPage";
import { UnauthorizedPage } from "./pages/UnauthorizedPage";
import { ControllerDashboardPage } from "./pages/ControllerDashboardPage";
import { QuestionSetterPage } from "./pages/QuestionSetterPage";
import { TrusteeApprovalPage } from "./pages/TrusteeApprovalPage";
import { ExaminationCentrePage } from "./pages/ExaminationCentrePage";
import { InvestigationDashboardPage } from "./pages/InvestigationDashboardPage";
import { USER_ROLES } from "./types/roles";

export function AppRoutes() {
  return (
    <Routes>
      <Route path="/" element={<LandingPage />} />
      <Route path="/login" element={<LoginPage />} />
      <Route path="/super-admin" element={<SuperAdminPortalPage />} />
      <Route path="/register" element={<RegisterPage />} />
      <Route path="/forgot-password" element={<ForgotPasswordPage />} />
      <Route path="/unauthorized" element={<UnauthorizedPage />} />
      <Route
        path="/controller"
        element={
          <RoleGuard allowedRoles={[USER_ROLES.SUPER_ADMIN]}>
            <ControllerDashboardPage />
          </RoleGuard>
        }
      />
      <Route
        path="/setter"
        element={
          <RoleGuard allowedRoles={[USER_ROLES.QUESTION_SETTER, USER_ROLES.SUPER_ADMIN]}>
            <QuestionSetterPage />
          </RoleGuard>
        }
      />
      <Route
        path="/trustee"
        element={
          <RoleGuard allowedRoles={[USER_ROLES.TRUSTEE, USER_ROLES.SUPER_ADMIN]}>
            <TrusteeApprovalPage />
          </RoleGuard>
        }
      />
      <Route
        path="/centre"
        element={
          <RoleGuard allowedRoles={[USER_ROLES.EXAMINATION_CENTRE, USER_ROLES.SUPER_ADMIN]}>
            <ExaminationCentrePage />
          </RoleGuard>
        }
      />
      <Route
        path="/investigation"
        element={
          <RoleGuard allowedRoles={[USER_ROLES.INVESTIGATION_TEAM, USER_ROLES.SUPER_ADMIN]}>
            <InvestigationDashboardPage />
          </RoleGuard>
        }
      />
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}

export function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <AppRoutes />
      </BrowserRouter>
    </AuthProvider>
  );
}

export default App;
