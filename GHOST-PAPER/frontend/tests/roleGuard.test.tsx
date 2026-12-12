import "@testing-library/jest-dom";
import { render, screen } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { RoleGuard } from "../src/components/RoleGuard";
import * as AuthModule from "../src/context/AuthContext";
import { USER_ROLES, type UserRole } from "../src/types/roles";

function mockAuthState(role: UserRole | null, authenticated = true) {
  vi.spyOn(AuthModule, "useAuth").mockReturnValue({
    user: authenticated
      ? {
          uid: "u1",
          email: "user@example.com",
          role,
          centreId: role === USER_ROLES.EXAMINATION_CENTRE ? "CENTRE-001" : null,
        }
      : null,
    loading: false,
    isConfigured: true,
    error: null,
    sessionRemainingSeconds: 600,
    sessionExpiredNotice: null,
    clearSessionExpiredNotice: () => {},
    signIn: async () => {},
    superAdminSignIn: async () => {},
    register: async () => {},
    resetPassword: async () => {},
    refreshClaims: async () => {},
    signOut: async () => {},
    getIdToken: async () => "token",
  });
}

describe("RoleGuard", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("renders protected content when the user has an allowed role", () => {
    mockAuthState(USER_ROLES.TRUSTEE);

    render(
      <MemoryRouter initialEntries={["/trustee"]}>
        <Routes>
          <Route
            path="/trustee"
            element={
              <RoleGuard allowedRoles={[USER_ROLES.TRUSTEE]}>
                <div>Trustee Protected Content</div>
              </RoleGuard>
            }
          />
        </Routes>
      </MemoryRouter>
    );

    expect(screen.getByText("Trustee Protected Content")).toBeInTheDocument();
  });

  it("blocks access when the user has a different role", () => {
    mockAuthState(USER_ROLES.QUESTION_SETTER);

    render(
      <MemoryRouter initialEntries={["/trustee"]}>
        <Routes>
          <Route
            path="/trustee"
            element={
              <RoleGuard allowedRoles={[USER_ROLES.TRUSTEE]}>
                <div>Trustee Protected Content</div>
              </RoleGuard>
            }
          />
        </Routes>
      </MemoryRouter>
    );

    expect(screen.queryByText("Trustee Protected Content")).not.toBeInTheDocument();
    expect(screen.getByText("Access Restricted")).toBeInTheDocument();
  });

  it("shows Role Claim Pending when authenticated without a role claim", () => {
    mockAuthState(null);

    render(
      <MemoryRouter initialEntries={["/controller"]}>
        <Routes>
          <Route
            path="/controller"
            element={
              <RoleGuard allowedRoles={[USER_ROLES.SUPER_ADMIN]}>
                <div>Admin Content</div>
              </RoleGuard>
            }
          />
        </Routes>
      </MemoryRouter>
    );

    expect(screen.queryByText("Admin Content")).not.toBeInTheDocument();
    expect(screen.getByText("Role Claim Pending")).toBeInTheDocument();
  });

  it("redirects unauthenticated users to /login", () => {
    mockAuthState(null, false);

    render(
      <MemoryRouter initialEntries={["/centre"]}>
        <Routes>
          <Route path="/login" element={<div>Login Screen</div>} />
          <Route
            path="/centre"
            element={
              <RoleGuard allowedRoles={[USER_ROLES.EXAMINATION_CENTRE]}>
                <div>Centre Content</div>
              </RoleGuard>
            }
          />
        </Routes>
      </MemoryRouter>
    );

    expect(screen.queryByText("Centre Content")).not.toBeInTheDocument();
    expect(screen.getByText("Login Screen")).toBeInTheDocument();
  });
});
