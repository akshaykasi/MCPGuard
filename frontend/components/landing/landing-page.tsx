import Link from "next/link";
import {
  ArrowRight,
  ArrowUpRight,
  BarChart3,
  BookOpen,
  BrainCircuit,
  Code2,
  FileSearch,
  Fingerprint,
  FlaskConical,
  KeyRound,
  LockKeyhole,
  Network,
  Radar,
  Scale,
  ScanSearch,
  ScrollText,
  ShieldCheck,
  TerminalSquare,
  Workflow,
} from "lucide-react";
import { Logo } from "@/components/layout/logo";
import { PublicHealthBadge } from "@/components/landing/public-health-badge";
import { Button } from "@/components/ui/button";

const PIPELINE = [
  {
    icon: TerminalSquare,
    title: "MCP client",
    detail: "Agents authenticate to one Streamable HTTP endpoint with per-client API keys.",
  },
  {
    icon: KeyRound,
    title: "Tool ACL & schema",
    detail: "Role, client, rate-limit, argument constraints and tool-integrity baselines are checked first.",
  },
  {
    icon: ScanSearch,
    title: "Hybrid detection",
    detail: "Lexical rules, a local semantic classifier and graph sequence patterns inspect sanitized arguments.",
  },
  {
    icon: Scale,
    title: "Deny-overrides policy",
    detail: "Block beats approval and approval beats allow; flagged calls can pause for exact-argument human approval.",
  },
  {
    icon: ShieldCheck,
    title: "Upstream MCP server",
    detail: "Only allowed calls are forwarded. Sensitive data is redacted or blocked by policy, and every decision is audited.",
  },
];

const CAPABILITIES = [
  {
    icon: Radar,
    title: "Hybrid prompt-injection detection",
    detail:
      "Deterministic rules catch known patterns, while a local semantic classifier flags paraphrased injections. The classifier adds evidence; it is never the sole authorization mechanism and never blocks on its own.",
    href: "/threats",
    linkLabel: "Threat intelligence",
  },
  {
    icon: Network,
    title: "Graph threat intelligence",
    detail:
      "Recorded events are projected into a client → tool → server → threat graph with suspicious paths and sequence analysis for cross-server or sensitive-resource abuse. NetworkX is the source of truth; Neo4j sync is optional and explicit.",
    href: "/graph",
    linkLabel: "Threat graph",
  },
  {
    icon: BrainCircuit,
    title: "Behavioral baselines",
    detail:
      "Per-client Isolation Forest baselines learn only from live, allowed, completed requests. Profiles stay fail-safe in cold_start until enough history exists, and anomalies never block autonomously.",
    href: "/behavior",
    linkLabel: "Agent behavior",
  },
  {
    icon: Fingerprint,
    title: "Exact-argument approvals",
    detail:
      "A human decision binds one tool and one canonical argument fingerprint, is single-use and expires. Approval is no blanket grant.",
    href: "/approvals",
    linkLabel: "Approval queue",
  },
  {
    icon: FileSearch,
    title: "Incidents, evidence & sanitized replay",
    detail:
      "Link request events as evidence, reconstruct a chronological timeline and re-evaluate decisions in memory against a policy snapshot. Replay never calls an upstream server or changes gateway state.",
    href: "/incidents",
    linkLabel: "Investigations",
  },
  {
    icon: FlaskConical,
    title: "MCPBench-Security evaluation lab",
    detail:
      "A versioned, labelled scenario corpus runs against five cumulative baselines — from rules-only to full MCPGuard — with accuracy, FPR, attack success rate and latency reported honestly, including missed targets.",
    href: "/evaluations",
    linkLabel: "Evaluation lab",
  },
];

const LIFECYCLE = [
  { icon: ScrollText, label: "Audit trail", detail: "Every configuration change, approval decision, replay and export is recorded." },
  { icon: BarChart3, label: "Reports", detail: "Executive, incident and evaluation summaries generated on demand as JSON, Markdown or CSV." },
  { icon: BookOpen, label: "Model inventory", detail: "Classifier and behavioral artifacts, checksums and evaluation highlights in one read-only view." },
];

export function LandingPage({ githubUrl }: { githubUrl?: string | null }) {
  return (
    <div className="grid-surface relative min-h-screen overflow-hidden">
      <div className="pointer-events-none absolute inset-0 bg-[radial-gradient(1000px_540px_at_10%_-5%,rgba(52,211,153,0.12),transparent_60%),radial-gradient(760px_440px_at_100%_10%,rgba(56,189,248,0.09),transparent_55%)]" />

      <header className="relative z-10 mx-auto flex w-full max-w-6xl items-center justify-between gap-4 px-5 py-5 lg:px-8">
        <Link href="/" aria-label="MCPGuard home">
          <Logo />
        </Link>
        <nav className="hidden items-center gap-6 text-[12px] text-[#93a4bb] md:flex" aria-label="Landing">
          <a href="#pipeline" className="transition-colors hover:text-[#dbe6f5]">Request path</a>
          <a href="#capabilities" className="transition-colors hover:text-[#dbe6f5]">Capabilities</a>
          <a href="#research" className="transition-colors hover:text-[#dbe6f5]">Research posture</a>
        </nav>
        <div className="flex items-center gap-2">
          {githubUrl ? (
            <Button asChild variant="ghost" size="sm">
              <a href={githubUrl} target="_blank" rel="noreferrer">
                <Code2 /> GitHub
              </a>
            </Button>
          ) : null}
          <Button asChild variant="outline" size="sm">
            <Link href="/login">
              Sign in <ArrowRight />
            </Link>
          </Button>
        </div>
      </header>

      <main className="relative z-10 mx-auto w-full max-w-6xl px-5 pb-16 lg:px-8">
        <section className="rise py-12 lg:py-20">
          <div className="grid items-center gap-10 lg:grid-cols-[1.15fr_0.85fr]">
            <div>
              <p className="text-[10px] font-semibold uppercase tracking-[0.2em] text-emerald-300/80">
                Research security gateway · Model Context Protocol
              </p>
              <h1 className="mt-4 max-w-2xl text-[38px] font-semibold leading-[1.05] tracking-[-0.025em] text-[#f1f7ff] sm:text-[50px]">
                Control what your agents <span className="text-glow text-emerald-300">can do</span>, not just what they say.
              </h1>
              <p className="mt-5 max-w-xl text-[14px] leading-relaxed text-[#93a4bb]">
                MCPGuard sits between MCP clients and upstream tool servers. It inspects real JSON-RPC tool calls,
                combines deterministic rules, semantic classification, graph sequence analysis and behavioral
                baselines, then enforces deny-overrides policies with human approvals where risk is ambiguous.
              </p>
              <div className="mt-7 flex flex-wrap items-center gap-3">
                <Button asChild size="lg">
                  <Link href="/login">
                    Sign in to the console <ArrowRight />
                  </Link>
                </Button>
                <Button asChild variant="secondary" size="lg">
                  <Link href="/overview">
                    Open console <ArrowUpRight />
                  </Link>
                </Button>
              </div>
              <div className="mt-6">
                <PublicHealthBadge />
              </div>
            </div>

            <div className="panel overflow-hidden">
              <div className="flex items-center justify-between border-b border-line/70 px-4 py-3">
                <span className="flex items-center gap-2 text-[10px] font-semibold uppercase tracking-[0.16em] text-[#7f90a8]">
                  <Workflow className="h-3.5 w-3.5 text-emerald-300" />
                  Decision pipeline
                </span>
                <span className="mono text-[9.5px] text-[#5f7189]">per tool call</span>
              </div>
              <ol className="space-y-3 px-4 py-4">
                {PIPELINE.map((step, index) => {
                  const Icon = step.icon;
                  return (
                    <li key={step.title} className="flex gap-3">
                      <div className="flex flex-col items-center">
                        <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md border border-emerald-500/20 bg-emerald-500/[0.07] text-emerald-300">
                          <Icon className="h-3.5 w-3.5" />
                        </span>
                        {index < PIPELINE.length - 1 ? <span className="mt-1 h-full w-px flex-1 bg-line/70" /> : null}
                      </div>
                      <div className="pb-1">
                        <p className="text-[12px] font-medium text-[#dce7f5]">
                          <span className="mono mr-1.5 text-[10px] text-[#5f7189]">0{index + 1}</span>
                          {step.title}
                        </p>
                        <p className="mt-0.5 text-[10.5px] leading-relaxed text-[#7d8fa7]">{step.detail}</p>
                      </div>
                    </li>
                  );
                })}
              </ol>
            </div>
          </div>
        </section>

        <section id="pipeline" className="scroll-mt-8 border-t border-line/60 py-12">
          <p className="text-[10px] font-semibold uppercase tracking-[0.18em] text-emerald-300/80">Defence in depth</p>
          <h2 className="mt-2 text-[26px] font-semibold tracking-tight text-[#edf3fc]">
            One gateway, layered evidence
          </h2>
          <p className="mt-2 max-w-2xl text-[13px] leading-relaxed text-muted">
            Each layer can raise or lower risk, and explicit policy violations override the numeric score.
            Every console metric is derived from evaluated requests, configuration or isolated benchmark data.
          </p>
          <div id="capabilities" className="mt-8 grid scroll-mt-8 gap-4 md:grid-cols-2 lg:grid-cols-3">
            {CAPABILITIES.map((capability) => {
              const Icon = capability.icon;
              return (
                <article key={capability.title} className="panel panel-hover flex flex-col p-4">
                  <span className="flex h-8 w-8 items-center justify-center rounded-lg border border-emerald-500/20 bg-emerald-500/[0.07] text-emerald-300">
                    <Icon className="h-4 w-4" />
                  </span>
                  <h3 className="mt-3 text-[13.5px] font-semibold text-[#e3ecf8]">{capability.title}</h3>
                  <p className="mt-1.5 flex-1 text-[11.5px] leading-relaxed text-[#8698b0]">{capability.detail}</p>
                  <Link
                    href={capability.href}
                    className="mt-3 inline-flex items-center gap-1 text-[11px] font-medium text-emerald-300 transition-colors hover:text-emerald-200"
                  >
                    {capability.linkLabel} <ArrowUpRight className="h-3 w-3" />
                  </Link>
                </article>
              );
            })}
          </div>
        </section>

        <section className="border-t border-line/60 py-12">
          <div className="grid gap-4 lg:grid-cols-3">
            {LIFECYCLE.map((item) => {
              const Icon = item.icon;
              return (
                <div key={item.label} className="flex gap-3 rounded-xl border border-line/70 bg-white/[0.015] p-4">
                  <Icon className="mt-0.5 h-4 w-4 shrink-0 text-sky-300" />
                  <div>
                    <h3 className="text-[12.5px] font-medium text-[#dce7f5]">{item.label}</h3>
                    <p className="mt-1 text-[11px] leading-relaxed text-[#7d8fa7]">{item.detail}</p>
                  </div>
                </div>
              );
            })}
          </div>
        </section>

        <section id="research" className="panel scroll-mt-8 overflow-hidden">
          <div className="grid gap-6 p-6 lg:grid-cols-[1.2fr_0.8fr] lg:p-8">
            <div>
              <p className="text-[10px] font-semibold uppercase tracking-[0.18em] text-emerald-300/80">Research posture</p>
              <h2 className="mt-2 text-[22px] font-semibold tracking-tight text-[#edf3fc]">
                Built to be inspected, not just trusted
              </h2>
              <ul className="mt-4 space-y-2.5 text-[12px] leading-relaxed text-[#93a4bb]">
                <li className="flex gap-2">
                  <LockKeyhole className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-300" />
                  <span>Risk scores are configurable indicators, not calibrated probabilities. Policy decisions and confirmed violations override them.</span>
                </li>
                <li className="flex gap-2">
                  <LockKeyhole className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-300" />
                  <span>The semantic classifier and behavioral baselines contribute evidence only. Neither is an autonomous authorization mechanism.</span>
                </li>
                <li className="flex gap-2">
                  <LockKeyhole className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-300" />
                  <span>Benchmark targets are proposed goals. Results — including unmet targets — are reported as measured on a held-out test split.</span>
                </li>
                <li className="flex gap-2">
                  <LockKeyhole className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-300" />
                  <span>Stored payloads are sanitized, approvals are exact-argument and single-use, and replay is in-memory only with no upstream calls.</span>
                </li>
              </ul>
            </div>
            <div className="flex flex-col justify-between gap-4 rounded-xl border border-line/70 bg-[#070e19]/70 p-5">
              <div>
                <p className="text-[10px] font-semibold uppercase tracking-[0.16em] text-[#5f7189]">Inside the console</p>
                <p className="mt-2 text-[12px] leading-relaxed text-[#93a4bb]">
                  Twelve operational, enforcement, research and governance views share one role-based access model
                  for administrators, security analysts, developers and viewers.
                </p>
              </div>
              <div className="flex flex-wrap gap-2">
                <Button asChild size="sm">
                  <Link href="/login">Sign in <ArrowRight /></Link>
                </Button>
                <Button asChild variant="outline" size="sm">
                  <Link href="/overview">Console overview <ArrowUpRight /></Link>
                </Button>
              </div>
            </div>
          </div>
        </section>
      </main>

      <footer className="relative z-10 border-t border-line/60">
        <div className="mx-auto flex w-full max-w-6xl flex-wrap items-center justify-between gap-3 px-5 py-5 text-[10px] text-[#5f7189] lg:px-8">
          <span>MCPGuard · research build · local-first deployment · synthetic lab data is isolated from live traffic</span>
          <div className="flex items-center gap-4">
            <Link href="/login" className="transition-colors hover:text-[#a9b8cc]">Sign in</Link>
            <Link href="/overview" className="transition-colors hover:text-[#a9b8cc]">Console</Link>
            {githubUrl ? (
              <a href={githubUrl} target="_blank" rel="noreferrer" className="transition-colors hover:text-[#a9b8cc]">
                Source
              </a>
            ) : null}
          </div>
        </div>
      </footer>
    </div>
  );
}
