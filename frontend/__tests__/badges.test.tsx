import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import {
  Badge,
  DataOriginBadge,
  DecisionBadge,
  RiskBadge,
  SeverityBadge,
  StatusBadge,
} from "@/components/ui/badge";

describe("Badge", () => {
  it("renders children with the default neutral tone", () => {
    render(<Badge>neutral label</Badge>);
    const badge = screen.getByText("neutral label");
    expect(badge).toHaveClass("uppercase");
    expect(badge.className).toContain("text-[#a8b7cc]");
  });

  it("applies the requested tone", () => {
    render(<Badge tone="danger">danger label</Badge>);
    expect(screen.getByText("danger label").className).toContain("text-red-300");
  });
});

describe("DecisionBadge", () => {
  it("maps allow, block and require_approval to readable tones", () => {
    const { rerender } = render(<DecisionBadge decision="allow" />);
    expect(screen.getByText("allow").className).toContain("text-emerald-300");

    rerender(<DecisionBadge decision="block" />);
    expect(screen.getByText("block").className).toContain("text-red-300");

    rerender(<DecisionBadge decision="require_approval" />);
    const approval = screen.getByText("require approval");
    expect(approval.className).toContain("text-amber-300");
  });

  it("falls back to neutral for unknown decisions and outline for empty values", () => {
    const { rerender } = render(<DecisionBadge decision="quarantine" />);
    expect(screen.getByText("quarantine").className).toContain("text-[#a8b7cc]");

    rerender(<DecisionBadge decision={null} />);
    expect(screen.getByText("unknown")).toBeInTheDocument();
  });
});

describe("RiskBadge and SeverityBadge", () => {
  it("renders risk level with optional score", () => {
    const { rerender } = render(<RiskBadge level="critical" score={91} />);
    const badge = screen.getByText("critical");
    expect(badge).toHaveClass("uppercase");
    expect(badge.className).toContain("text-rose-300");
    expect(screen.getByText("91")).toBeInTheDocument();

    rerender(<RiskBadge level={null} />);
    expect(screen.getByText("—")).toBeInTheDocument();
  });

  it("renders severities and handles empty values", () => {
    const { rerender } = render(<SeverityBadge severity="high" />);
    expect(screen.getByText("high").className).toContain("text-red-300");
    rerender(<SeverityBadge severity={undefined} />);
    expect(screen.getByText("—")).toBeInTheDocument();
  });
});

describe("StatusBadge", () => {
  it("treats trained and up_to_date as success statuses", () => {
    const { rerender } = render(<StatusBadge status="trained" />);
    expect(screen.getByText("trained").className).toContain("text-emerald-300");

    rerender(<StatusBadge status="up_to_date" />);
    expect(screen.getByText("up to date").className).toContain("text-emerald-300");
  });

  it("humanises status labels and supports a custom label", () => {
    const { rerender } = render(<StatusBadge status="insufficient_events" />);
    expect(screen.getByText("insufficient events").className).toContain("text-amber-300");

    rerender(<StatusBadge status="cold_start" label="warming up" />);
    expect(screen.getByText("warming up")).toBeInTheDocument();
  });

  it("falls back to neutral for unknown statuses and outline for empty values", () => {
    const { rerender } = render(<StatusBadge status="mystery" />);
    expect(screen.getByText("mystery").className).toContain("text-[#a8b7cc]");

    rerender(<StatusBadge status={null} />);
    expect(screen.getByText("unknown")).toBeInTheDocument();
  });
});

describe("DataOriginBadge", () => {
  it("distinguishes live, lab, evaluation, benchmark, demo and unknown origins", () => {
    const { rerender } = render(<DataOriginBadge origin="live" />);
    expect(screen.getByText("Live")).toBeInTheDocument();

    rerender(<DataOriginBadge origin="security_lab" />);
    expect(screen.getByText("Synthetic lab")).toBeInTheDocument();

    rerender(<DataOriginBadge origin="evaluation" />);
    expect(screen.getByText("Evaluation").className).toContain("text-sky-300");

    rerender(<DataOriginBadge origin="benchmark" />);
    expect(screen.getByText("Benchmark").className).toContain("text-sky-300");

    rerender(<DataOriginBadge origin="demo" />);
    expect(screen.getByText("Demo")).toBeInTheDocument();

    rerender(<DataOriginBadge origin="imported" />);
    expect(screen.getByText("imported")).toBeInTheDocument();

    rerender(<DataOriginBadge origin={null} />);
    expect(screen.getByText("unknown")).toBeInTheDocument();
  });
});
