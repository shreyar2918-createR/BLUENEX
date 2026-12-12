import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import {
  createUserWithEmailAndPassword,
  onIdTokenChanged,
  sendPasswordResetEmail,
  signInWithEmailAndPassword,
  signOut as firebaseSignOut,
  type User,
} from "firebase/auth";
import { firebaseAuth, isFirebaseConfigured } from "../config/firebase";
import { authApi } from "../services/authApi";
import { setUnauthorizedHandler } from "../services/apiClient";
import { isValidUserRole, type UserRole } from "../types/roles";

const SESSION_TOKEN_KEY = "gp_access_token";
const SESSION_EXPIRES_AT_KEY = "gp_session_expires_at";
const MAX_SESSION_MS = 10 * 60 * 1000;

export interface AuthUser {
  uid: string;
  email: string | null;
  role: UserRole | null;
  centreId: string | null;
  adminSlot?: number | null;
}

export interface AuthContextValue {
  user: AuthUser | null;
  loading: boolean;
  isConfigured: boolean;
  error: string | null;
  sessionRemainingSeconds: number | null;
  sessionExpiredNotice: string | null;
  clearSessionExpiredNotice: () => void;
  signIn: (email: string, password: string) => Promise<void>;
  superAdminSignIn: (email: string, password: string, adminCode: string) => Promise<void>;
  register: (email: string, password: string, fullName?: string) => Promise<void>;
  resetPassword: (email: string) => Promise<void>;
  refreshClaims: () => Promise<void>;
  signOut: () => Promise<void>;
  getIdToken: (forceRefresh?: boolean) => Promise<string | null>;
}

const AuthContext = createContext<AuthContextValue | undefined>(undefined);

async function mapFirebaseUser(fbUser: User, forceRefresh = false): Promise<AuthUser> {
  const tokenResult = await fbUser.getIdTokenResult(forceRefresh);
  const rawRole = tokenResult.claims.role;
  const rawCentreId = tokenResult.claims.centre_id;

  return {
    uid: fbUser.uid,
    email: fbUser.email,
    role: isValidUserRole(rawRole) ? rawRole : null,
    centreId: typeof rawCentreId === "string" ? rawCentreId : null,
  };
}

function readStoredToken(): string | null {
  try {
    return globalThis.sessionStorage?.getItem(SESSION_TOKEN_KEY) ?? null;
  } catch {
    return null;
  }
}

function writeStoredToken(token: string | null, expiresAtMs: number | null = null): void {
  try {
    if (!globalThis.sessionStorage) return;
    if (token) {
      globalThis.sessionStorage.setItem(SESSION_TOKEN_KEY, token);
      if (expiresAtMs !== null) {
        globalThis.sessionStorage.setItem(SESSION_EXPIRES_AT_KEY, String(expiresAtMs));
      }
    } else {
      globalThis.sessionStorage.removeItem(SESSION_TOKEN_KEY);
      globalThis.sessionStorage.removeItem(SESSION_EXPIRES_AT_KEY);
    }
  } catch {
    // Ignore storage restriction errors; HttpOnly cookie remains active when available.
  }
}

function readStoredExpiryMs(): number | null {
  try {
    const raw = globalThis.sessionStorage?.getItem(SESSION_EXPIRES_AT_KEY);
    if (!raw) return null;
    const parsed = Number(raw);
    return Number.isFinite(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function clampExpiryMs(expiresIso?: string | null): number {
  const cap = Date.now() + MAX_SESSION_MS;
  if (!expiresIso) return cap;
  const parsed = Date.parse(expiresIso);
  if (Number.isNaN(parsed)) return cap;
  return Math.min(parsed, cap);
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<AuthUser | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [sessionExpiresAtMs, setSessionExpiresAtMs] = useState<number | null>(null);
  const [sessionRemainingSeconds, setSessionRemainingSeconds] = useState<number | null>(null);
  const [sessionExpiredNotice, setSessionExpiredNotice] = useState<string | null>(null);

  const getBackendToken = useCallback(async (): Promise<string | null> => {
    return readStoredToken();
  }, []);

  const clearSessionExpiredNotice = useCallback(() => {
    setSessionExpiredNotice(null);
  }, []);

  const handleSessionExpired = useCallback(
    async (customMessage?: string) => {
      const tokenSnapshot = readStoredToken();
      writeStoredToken(null);
      setSessionExpiresAtMs(null);
      setSessionRemainingSeconds(null);
      setUser(null);
      setSessionExpiredNotice(
        customMessage || "Your 10-minute authentication session has expired. Please sign in again."
      );
      if (isFirebaseConfigured && firebaseAuth?.currentUser) {
        try {
          await firebaseSignOut(firebaseAuth);
        } catch {
          // Ignore sign-out failures during expiry cleanup
        }
      } else if (tokenSnapshot) {
        try {
          await authApi.logout(async () => tokenSnapshot);
        } catch {
          // Session may already be expired/revoked on backend
        }
      }
    },
    []
  );

  useEffect(() => {
    setUnauthorizedHandler((reason) => {
      if (readStoredToken() || (isFirebaseConfigured && firebaseAuth?.currentUser)) {
        void handleSessionExpired(reason || "Session expired or revoked by backend.");
      }
    });
    return () => setUnauthorizedHandler(null);
  }, [handleSessionExpired]);

  useEffect(() => {
    if (!user || sessionExpiresAtMs === null) {
      setSessionRemainingSeconds(null);
      return;
    }

    const updateCountdown = () => {
      const remainingMs = sessionExpiresAtMs - Date.now();
      if (remainingMs <= 0) {
        void handleSessionExpired(
          "Your 10-minute session limit expired automatically. Please sign in again."
        );
        return;
      }
      setSessionRemainingSeconds(Math.ceil(remainingMs / 1000));
    };

    updateCountdown();
    const intervalId = globalThis.setInterval(updateCountdown, 1000);
    return () => globalThis.clearInterval(intervalId);
  }, [user, sessionExpiresAtMs, handleSessionExpired]);

  useEffect(() => {
    if (isFirebaseConfigured && firebaseAuth) {
      const unsubscribe = onIdTokenChanged(firebaseAuth, async (fbUser) => {
        try {
          if (fbUser) {
            const tokenRes = await fbUser.getIdTokenResult();
            const authTimeMs = Date.parse(tokenRes.authTime);
            const effectiveExp = Number.isNaN(authTimeMs)
              ? clampExpiryMs(tokenRes.expirationTime)
              : Math.min(authTimeMs + MAX_SESSION_MS, Date.parse(tokenRes.expirationTime) || Date.now() + MAX_SESSION_MS);
            if (effectiveExp <= Date.now()) {
              await handleSessionExpired(
                "Your 10-minute Firebase session exceeded maximum duration. Please sign in again."
              );
              return;
            }
            const mapped = await mapFirebaseUser(fbUser);
            setSessionExpiresAtMs(effectiveExp);
            setUser(mapped);
          } else {
            setUser(null);
            setSessionExpiresAtMs(null);
          }
          setError(null);
        } catch (err) {
          setError(err instanceof Error ? err.message : "Failed to load user session");
          setUser(null);
          setSessionExpiresAtMs(null);
        } finally {
          setLoading(false);
        }
      });

      return () => unsubscribe();
    }

    // Backend session restoration (never reads or trusts roles from localStorage)
    let active = true;
    const token = readStoredToken();
    if (!token) {
      setLoading(false);
      return;
    }

    const storedExp = readStoredExpiryMs();
    if (storedExp !== null && storedExp <= Date.now()) {
      writeStoredToken(null);
      setSessionExpiredNotice("Your 10-minute security session has expired. Please sign in again.");
      setLoading(false);
      return;
    }

    authApi
      .me(getBackendToken)
      .then((profile) => {
        if (!active) return;
        const resolvedExp = storedExp ?? clampExpiryMs(profile.expires_at_utc);
        if (resolvedExp <= Date.now()) {
          void handleSessionExpired("Your 10-minute session has expired. Please sign in again.");
          return;
        }
        setSessionExpiresAtMs(resolvedExp);
        setUser({
          uid: profile.uid,
          email: profile.email,
          role: profile.role,
          centreId: profile.centre_id ?? null,
          adminSlot: profile.admin_slot ?? null,
        });
      })
      .catch(() => {
        if (!active) return;
        writeStoredToken(null);
        setUser(null);
        setSessionExpiresAtMs(null);
      })
      .finally(() => {
        if (active) setLoading(false);
      });

    return () => {
      active = false;
    };
  }, [getBackendToken, handleSessionExpired]);

  const signIn = useCallback(async (email: string, password: string) => {
    setError(null);
    setSessionExpiredNotice(null);
    if (isFirebaseConfigured && firebaseAuth) {
      const cred = await signInWithEmailAndPassword(firebaseAuth, email, password);
      const tokenRes = await cred.user.getIdTokenResult();
      const mapped = await mapFirebaseUser(cred.user);
      setSessionExpiresAtMs(clampExpiryMs(tokenRes.expirationTime));
      setUser(mapped);
      return;
    }
    const session = await authApi.login({ email, password });
    const expMs = clampExpiryMs(session.expires_at_utc);
    writeStoredToken(session.access_token ?? null, expMs);
    setSessionExpiresAtMs(expMs);
    setUser({
      uid: session.user.uid,
      email: session.user.email,
      role: session.user.role,
      centreId: session.user.centre_id ?? null,
      adminSlot: session.user.admin_slot ?? null,
    });
  }, []);

  const superAdminSignIn = useCallback(async (email: string, password: string, adminCode: string) => {
    setError(null);
    setSessionExpiredNotice(null);
    const session = await authApi.superAdminLogin({ email, password, admin_code: adminCode });
    const expMs = clampExpiryMs(session.expires_at_utc);
    writeStoredToken(session.access_token ?? null, expMs);
    setSessionExpiresAtMs(expMs);
    setUser({
      uid: session.user.uid,
      email: session.user.email,
      role: session.user.role,
      centreId: session.user.centre_id ?? null,
      adminSlot: session.user.admin_slot ?? null,
    });
  }, []);

  const register = useCallback(async (email: string, password: string, fullName?: string) => {
    setError(null);
    setSessionExpiredNotice(null);
    if (isFirebaseConfigured && firebaseAuth) {
      await createUserWithEmailAndPassword(firebaseAuth, email, password);
      return;
    }
    const session = await authApi.register({
      email,
      password,
      full_name: fullName ?? null,
    });
    const expMs = clampExpiryMs(session.expires_at_utc);
    writeStoredToken(session.access_token ?? null, expMs);
    setSessionExpiresAtMs(expMs);
    setUser({
      uid: session.user.uid,
      email: session.user.email,
      role: session.user.role,
      centreId: session.user.centre_id ?? null,
    });
  }, []);

  const resetPassword = useCallback(async (email: string) => {
    if (!firebaseAuth) {
      throw new Error("Password reset requires Firebase Authentication configuration in frontend/.env.");
    }
    setError(null);
    await sendPasswordResetEmail(firebaseAuth, email);
  }, []);

  const refreshClaims = useCallback(async () => {
    if (isFirebaseConfigured && firebaseAuth?.currentUser) {
      const mapped = await mapFirebaseUser(firebaseAuth.currentUser, true);
      setUser(mapped);
      return;
    }
    const profile = await authApi.me(getBackendToken);
    setUser({
      uid: profile.uid,
      email: profile.email,
      role: profile.role,
      centreId: profile.centre_id ?? null,
      adminSlot: profile.admin_slot ?? null,
    });
  }, [getBackendToken]);

  const signOut = useCallback(async () => {
    setSessionExpiresAtMs(null);
    setSessionRemainingSeconds(null);
    if (isFirebaseConfigured && firebaseAuth) {
      try {
        const fbToken = firebaseAuth.currentUser
          ? await firebaseAuth.currentUser.getIdToken()
          : null;
        if (fbToken) {
          await authApi.logout(async () => fbToken);
        }
      } catch {
        // Proceed with client Firebase sign-out even if backend revocation request fails.
      } finally {
        await firebaseSignOut(firebaseAuth);
        writeStoredToken(null);
        setUser(null);
      }
      return;
    }
    try {
      await authApi.logout(getBackendToken);
    } finally {
      writeStoredToken(null);
      setUser(null);
    }
  }, [getBackendToken]);

  const getIdToken = useCallback(
    async (forceRefresh = false): Promise<string | null> => {
      if (isFirebaseConfigured && firebaseAuth?.currentUser) {
        return firebaseAuth.currentUser.getIdToken(forceRefresh);
      }
      return readStoredToken();
    },
    []
  );

  const value = useMemo<AuthContextValue>(
    () => ({
      user,
      loading,
      isConfigured: isFirebaseConfigured,
      error,
      sessionRemainingSeconds,
      sessionExpiredNotice,
      clearSessionExpiredNotice,
      signIn,
      superAdminSignIn,
      register,
      resetPassword,
      refreshClaims,
      signOut,
      getIdToken,
    }),
    [
      user,
      loading,
      error,
      sessionRemainingSeconds,
      sessionExpiredNotice,
      clearSessionExpiredNotice,
      signIn,
      superAdminSignIn,
      register,
      resetPassword,
      refreshClaims,
      signOut,
      getIdToken,
    ]
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error("useAuth must be used inside an AuthProvider");
  }
  return ctx;
}
