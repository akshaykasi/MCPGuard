import type { Metadata } from "next";
import { LandingPage } from "@/components/landing/landing-page";

export const metadata: Metadata = {
  title: "MCPGuard — Intelligent Security Gateway for MCP",
  description:
    "MCPGuard is a research-oriented security gateway for the Model Context Protocol with hybrid prompt-injection detection, graph threat intelligence, behavioral baselines, deny-overrides policy and audited incident investigation.",
};

function githubUrlFromEnv(): string | null {
  const raw = process.env.NEXT_PUBLIC_GITHUB_URL?.trim();
  if (!raw) return null;
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") return null;
    return parsed.toString();
  } catch {
    return null;
  }
}

export default function LandingRoute() {
  return <LandingPage githubUrl={githubUrlFromEnv()} />;
}
