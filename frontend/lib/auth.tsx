"use client";

import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useState,
} from "react";
import { useRouter } from "next/navigation";
import { clearToken, demoLogin, getMe, getToken, login as loginRequest, loginMfa, logoutRequest, setToken, ssoExchange } from "./api";
import { forgetModules } from "./modules_api";
import { useSessionRenewal } from "./session_renewal";
import { certifySession, getSession, revocation, type SessionState } from "./signing";
import type { User } from "./types";

interface AuthContextValue {
  user: User | null;
  loading: boolean;
  /** Resolves with an mfaToken when a second factor is due (then call completeMfa). */
  login: (orgSlug: string, email: string, password: string) => Promise<{ mfaToken?: string }>;
  completeMfa: (mfaToken: string, code: string) => Promise<void>;
  /** One click into the public demo (the welcome page). */
  enterDemo: () => Promise<void>;
  /** The one-time code single sign-on hands back (/login/sso). */
  completeSso: (code: string) => Promise<void>;
  logout: () => void;
  /** This sign-in, for a person who signs (administrator, approver); null otherwise. */
  session: SessionState | null;
  /** Re-read the session (and, once it is let in, the user). */
  refreshSession: () => Promise<SessionState | null>;
}

const AuthContext = createContext<AuthContextValue | undefined>(undefined);

/** Where a sign-in continues: the page that sent the visitor to /login
 * (?next=/inventory), when it is a path of this site; the dashboard otherwise. */
export function nextAfterLogin(): string {
  if (typeof window === "undefined") return "/dashboard";
  const next = new URLSearchParams(window.location.search).get("next") || "";
  // a path here only: not //host, not /\host, not back to the sign-in itself
  if (!/^\/(?![\/\\])/.test(next) || next.startsWith("/login")) return "/dashboard";
  return next;
}

/** /login, remembering the page to come back to. */
export function loginUrl(): string {
  if (typeof window === "undefined") return "/login";
  const here = window.location.pathname + window.location.search;
  return here === "/" || here.startsWith("/login") ? "/login" : `/login?next=${encodeURIComponent(here)}`;
}

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [loading, setLoading] = useState(true);
  const [session, setSession] = useState<SessionState | null>(null);
  const router = useRouter();

  const loadUser = useCallback(async () => {
    const token = getToken();
    if (!token) {
      setLoading(false);
      return;
    }
    try {
      const s = await getSession();
      setSession(s);
      // a blocked sign-in has no user yet: it waits on the sign-in page
      setUser(s.status === "blocked" ? null : await getMe());
    } catch {
      clearToken();
      setUser(null);
      setSession(null);
    } finally {
      setLoading(false);
    }
  }, []);

  const refreshSession = useCallback(async () => {
    try {
      const s = await getSession();
      setSession(s);
      if (s.status === "active" && !user) setUser(await getMe());
      return s;
    } catch (err) {
      // the session ended meanwhile (refused, taken over, expired): start over
      if ((err as { response?: { status?: number } })?.response?.status === 401) {
        clearToken();
        setUser(null);
        setSession(null);
        // eslint-disable-next-line @next/next/no-location-assign-relative-destination -- the session ended: a full load leaves nothing of it in memory
        if (typeof window !== "undefined") window.location.href = "/login?ended=1";
      }
      return null;
    }
  }, [user]);

  useEffect(() => {
    loadUser();
  }, [loadUser]);

  // the sign-in stays alive while its person works (30 minutes idle ends it, 8 hours in any case)
  useSessionRenewal(!!user);

  const enter = useCallback(
    async (accessToken: string) => {
      setToken(accessToken);
      forgetModules();
      const s = await getSession();
      setSession(s);
      if (s.status === "blocked") return; // the sign-in page shows the wait
      const me = await getMe();
      setUser(me);
      // one PIN prompt per sign-in; if it is cancelled, the app offers it again
      if (s.signing && s.has_passkey && !s.certified) {
        try {
          await certifySession(s);
          setSession(await getSession());
        } catch {
          // not now: the banner in the app asks again
        }
      }
      // back to the page that asked for a sign-in (?next=), else the dashboard
      router.push(nextAfterLogin());
    },
    [router]
  );

  const login = useCallback(
    async (orgSlug: string, email: string, password: string) => {
      const result = await loginRequest(orgSlug, email, password);
      if (result.mfa_required && result.mfa_token) return { mfaToken: result.mfa_token };
      await enter(result.access_token as string);
      return {};
    },
    [enter]
  );

  const completeMfa = useCallback(
    async (mfaToken: string, code: string) => {
      const { access_token } = await loginMfa(mfaToken, code);
      await enter(access_token);
    },
    [enter]
  );

  const enterDemo = useCallback(async () => {
    const { access_token } = await demoLogin();
    await enter(access_token);
  }, [enter]);

  const completeSso = useCallback(
    async (code: string) => {
      const { access_token } = await ssoExchange(code);
      await enter(access_token);
    },
    [enter]
  );

  const logout = useCallback(() => {
    const token = getToken();
    const sid = session?.session_id ?? null;
    clearToken(); // forgotten here at once; the server revokes it in the background
    // the session key signs its own revocation and is deleted from this browser
    void revocation(sid).then((r) => logoutRequest(token, r));
    setUser(null);
    setSession(null);
    router.push("/login");
  }, [router, session]);

  return (
    <AuthContext.Provider value={{ user, loading, login, enterDemo, completeMfa, completeSso, logout, session, refreshSession }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used within AuthProvider");
  return ctx;
}


