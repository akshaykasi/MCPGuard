"use client";

import { useRouter } from "next/navigation";
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { api } from "@/lib/api";
import type { RoleName, User } from "@/lib/types";

interface AuthContextValue {
  user: User | null;
  loading: boolean;
  error: string | null;
  login: (email: string, password: string) => Promise<User>;
  logout: () => Promise<void>;
  refresh: () => Promise<void>;
  hasPermission: (permission: string) => boolean;
  role: RoleName | null;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const router = useRouter();
  const handledUnauthorized = useRef(false);

  const refresh = useCallback(async () => {
    try {
      const profile = await api.auth.me();
      setUser(profile);
      setError(null);
    } catch (cause) {
      setUser(null);
      if (!(cause instanceof Error && /401|unauthor/i.test(cause.message))) {
        setError(cause instanceof Error ? cause.message : "Unable to verify the session.");
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    let active = true;
    api.auth
      .me()
      .then((profile) => {
        if (!active) return;
        setUser(profile);
        setError(null);
      })
      .catch((cause) => {
        if (!active) return;
        setUser(null);
        if (!(cause instanceof Error && /401|unauthor/i.test(cause.message))) {
          setError(cause instanceof Error ? cause.message : "Unable to verify the session.");
        }
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    const handleUnauthorized = () => {
      if (handledUnauthorized.current) return;
      handledUnauthorized.current = true;
      setUser(null);
      // The landing page and sign-in page are public: an anonymous /auth/me
      // probe that returns 401 must not bounce a visitor away from them.
      const publicPage =
        window.location.pathname === "/" || window.location.pathname === "/login";
      if (!publicPage) {
        void fetch("/api/auth/logout", { method: "POST" }).finally(() => {
          window.location.replace("/login");
        });
      } else {
        handledUnauthorized.current = false;
      }
    };
    window.addEventListener("mcpguard:unauthorized", handleUnauthorized);
    return () => window.removeEventListener("mcpguard:unauthorized", handleUnauthorized);
  }, []);

  const login = useCallback(async (email: string, password: string) => {
    const response = await fetch("/api/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email, password }),
    });
    const payload = await response.json().catch(() => null);
    if (!response.ok) {
      throw new Error(payload?.detail || "Unable to sign in.");
    }
    setUser(payload.user as User);
    setError(null);
    handledUnauthorized.current = false;
    return payload.user as User;
  }, []);

  const logout = useCallback(async () => {
    try {
      await fetch("/api/auth/logout", { method: "POST" });
    } finally {
      setUser(null);
      router.replace("/login");
      router.refresh();
    }
  }, [router]);

  const hasPermission = useCallback(
    (permission: string) => {
      const permissions = user?.permissions || [];
      return permissions.includes("*") || permissions.includes(permission);
    },
    [user],
  );

  const value = useMemo<AuthContextValue>(
    () => ({
      user,
      loading,
      error,
      login,
      logout,
      refresh,
      hasPermission,
      role: user?.role || null,
    }),
    [user, loading, error, login, logout, refresh, hasPermission],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error("useAuth must be used inside AuthProvider");
  }
  return context;
}
