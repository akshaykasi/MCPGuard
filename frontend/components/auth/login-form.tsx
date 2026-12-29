"use client";

import { useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { motion } from "framer-motion";
import {
  ArrowLeft,
  ArrowRight,
  Eye,
  EyeOff,
  Fingerprint,
  KeyRound,
  Loader2,
  LockKeyhole,
  Radar,
  ScanSearch,
  ShieldCheck,
  ShieldQuestion,
  TerminalSquare,
  Workflow,
} from "lucide-react";
import { useAuth } from "@/lib/auth-context";
import { useApiQuery } from "@/lib/use-api-query";
import type { HealthResponse } from "@/lib/types";
import { Logo } from "@/components/layout/logo";
import { Button } from "@/components/ui/button";
import { Input, Label } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";

const capabilities = [
  { icon: ScanSearch, title: "Hybrid detection", detail: "Lexical rules, a local semantic classifier, graph sequences and behavioral baselines inspect sanitized calls." },
  { icon: ShieldQuestion, title: "Deny-overrides policy", detail: "Block beats approval; approval beats allow. Higher priority runs first, and explicit violations override scores." },
  { icon: Fingerprint, title: "Exact-argument approvals", detail: "Human decisions bind one tool and argument fingerprint, once, with expiry." },
  { icon: LockKeyhole, title: "Least-privilege tools", detail: "Per-role, per-client ACLs, rate limits, argument constraints and integrity baselines." },
];

export function LoginForm() {
  const { login } = useAuth();
  const router = useRouter();
  const { data: health } = useApiQuery<HealthResponse>("/health", { pollMs: 20_000 });
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      await login(email.trim(), password);
      router.replace("/overview");
      router.refresh();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to sign in.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="grid-surface relative min-h-screen overflow-hidden">
      <div className="pointer-events-none absolute inset-0 bg-[radial-gradient(900px_500px_at_15%_0%,rgba(52,211,153,0.11),transparent_60%),radial-gradient(700px_420px_at_100%_20%,rgba(56,189,248,0.08),transparent_55%)]" />
      <div className="relative mx-auto grid min-h-screen max-w-6xl grid-cols-1 items-center gap-10 px-5 py-10 lg:grid-cols-[1.1fr_0.9fr] lg:px-8">
        <motion.section
          initial={{ opacity: 0, y: 12 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.45, ease: [0.16, 1, 0.3, 1] }}
          className="hidden lg:block"
        >
          <Logo />
          <p className="mt-10 text-[10px] font-semibold uppercase tracking-[0.2em] text-emerald-300/80">
            Intelligent security gateway
          </p>
          <h1 className="mt-3 max-w-xl text-[38px] font-semibold leading-[1.08] tracking-[-0.02em] text-[#f1f7ff]">
            Control what your agents can do, not just what they say.
          </h1>
          <p className="mt-4 max-w-lg text-[13px] leading-relaxed text-[#93a4bb]">
            MCPGuard sits on the Model Context Protocol path and inspects real JSON-RPC traffic
            before a tool call reaches an upstream server. Every metric shown in this console is
            derived from evaluated requests, configuration or the labelled Security Lab — never
            fabricated.
          </p>

          <div className="mt-8 grid max-w-xl grid-cols-2 gap-3">
            {capabilities.map((capability) => {
              const Icon = capability.icon;
              return (
                <div key={capability.title} className="rounded-lg border border-line/80 bg-white/[0.018] p-3.5">
                  <Icon className="h-4 w-4 text-emerald-300/90" />
                  <p className="mt-2 text-[12px] font-medium text-[#dce7f5]">{capability.title}</p>
                  <p className="mt-1 text-[10.5px] leading-relaxed text-[#7d8fa7]">{capability.detail}</p>
                </div>
              );
            })}
          </div>

          <div className="mt-8 max-w-xl rounded-xl border border-line/80 bg-[#080f1a]/70 p-4">
            <p className="mb-3 text-[9px] font-semibold uppercase tracking-[0.16em] text-[#5f7189]">
              Request path
            </p>
            <div className="flex flex-wrap items-center gap-2 text-[10.5px]">
              <span className="flex items-center gap-1.5 rounded-md border border-line bg-white/[0.03] px-2 py-1.5 text-[#b7c6da]">
                <TerminalSquare className="h-3.5 w-3.5 text-sky-300" /> MCP client
              </span>
              <ArrowRight className="h-3 w-3 text-[#43546b]" />
              <span className="flex items-center gap-1.5 rounded-md border border-emerald-500/25 bg-emerald-500/[0.07] px-2 py-1.5 text-emerald-200">
                <Radar className="h-3.5 w-3.5" /> Inspect · authorize · approve · redact
              </span>
              <ArrowRight className="h-3 w-3 text-[#43546b]" />
              <span className="flex items-center gap-1.5 rounded-md border border-line bg-white/[0.03] px-2 py-1.5 text-[#b7c6da]">
                <Workflow className="h-3.5 w-3.5 text-violet-300" /> Upstream tools
              </span>
            </div>
          </div>

          <p className="mt-8 max-w-lg text-[9.5px] leading-relaxed text-[#52647b]">
            Research build. Detection combines lexical rules, a local semantic classifier, graph
            sequence analysis and behavioral baselines; risk scores are configurable indicators, not
            calibrated probabilities. Neither the classifier nor the behavior model authorizes alone.
            Security Lab and benchmark data are synthetic and isolated from live traffic.
          </p>
        </motion.section>

        <motion.section
          initial={{ opacity: 0, y: 16 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.45, delay: 0.08, ease: [0.16, 1, 0.3, 1] }}
          className="mx-auto w-full max-w-[420px]"
        >
          <div className="mb-6 flex items-center justify-between gap-3">
            <div className="lg:hidden">
              <Logo />
            </div>
            <Link
              href="/"
              className="ml-auto inline-flex items-center gap-1.5 text-[10.5px] text-[#6d7f97] transition-colors hover:text-[#c6d3e4]"
            >
              <ArrowLeft className="h-3 w-3" /> Back to overview
            </Link>
          </div>
          <div className="panel overflow-hidden">
            <div className="border-b border-line/70 px-6 pb-5 pt-6">
              <div className="flex items-center justify-between gap-3">
                <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-emerald-500/25 bg-emerald-500/10">
                  <ShieldCheck className="h-[18px] w-[18px] text-emerald-300" />
                </div>
                <Badge tone={health?.status === "ok" ? "success" : health ? "danger" : "neutral"}>
                  <span
                    className={`h-1.5 w-1.5 rounded-full ${
                      health?.status === "ok" ? "bg-emerald-400" : health ? "bg-red-400" : "bg-slate-400"
                    }`}
                  />
                  {health?.status === "ok" ? "Gateway online" : health ? "Gateway unavailable" : "Checking gateway"}
                </Badge>
              </div>
              <h2 className="mt-4 text-lg font-semibold tracking-tight text-[#f0f6ff]">Sign in to the console</h2>
              <p className="mt-1 text-[11.5px] leading-relaxed text-muted">
                Use the credential created by the local setup script. Sessions are HttpOnly and every
                action is re-authorised by the API.
              </p>
            </div>

            <form onSubmit={submit} className="space-y-4 px-6 py-5">
              <div className="space-y-1.5">
                <Label htmlFor="email">Email</Label>
                <div className="relative">
                  <Input
                    id="email"
                    type="email"
                    autoComplete="username"
                    required
                    value={email}
                    onChange={(event) => setEmail(event.target.value)}
                    placeholder="admin@mcpguard.dev"
                    className="pl-9"
                  />
                  <KeyRound className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#5d6f87]" />
                </div>
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="password">Password</Label>
                <div className="relative">
                  <Input
                    id="password"
                    type={showPassword ? "text" : "password"}
                    autoComplete="current-password"
                    required
                    value={password}
                    onChange={(event) => setPassword(event.target.value)}
                    placeholder="Enter your password"
                    className="pl-9 pr-10"
                  />
                  <LockKeyhole className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#5d6f87]" />
                  <button
                    type="button"
                    onClick={() => setShowPassword((value) => !value)}
                    className="absolute right-2 top-1/2 -translate-y-1/2 rounded p-1 text-[#6d7f97] hover:text-[#c6d3e4]"
                    aria-label={showPassword ? "Hide password" : "Show password"}
                  >
                    {showPassword ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                  </button>
                </div>
              </div>

              {error ? (
                <div className="rounded-lg border border-red-500/25 bg-red-500/[0.07] px-3 py-2 text-[11.5px] leading-relaxed text-red-200">
                  {error}
                </div>
              ) : null}

              <Button type="submit" className="w-full" disabled={busy}>
                {busy ? <Loader2 className="animate-spin" /> : <ShieldCheck />}
                {busy ? "Authenticating…" : "Open security console"}
              </Button>

              <p className="text-center text-[9.5px] leading-relaxed text-[#5d6f87]">
                Credentials and JWT secrets are generated locally and stored in the git-ignored{" "}
                <code className="mono text-[#7d8fa7]">.env</code>. MCPGuard never prints or returns them.
              </p>
            </form>
          </div>

          <div className="mt-4 flex items-center justify-between px-1 text-[9.5px] text-[#52647b]">
            <span>Local-first research deployment</span>
            <span className="mono">v{health?.version || "0.1.0"}</span>
          </div>
        </motion.section>
      </div>
    </div>
  );
}
