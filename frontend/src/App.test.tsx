import { describe, it, expect } from "vitest";
import { render, screen } from "@testing-library/react";
import { HowItWorksDrawer } from "./components/HowItWorksDrawer";
import { formatUtcAndIst } from "./api";

describe("TraceProof UI utilities and drawer", () => {
  it("formats UTC and IST labels deterministically", () => {
    const ms = Date.UTC(2026, 11, 21, 2, 3, 0);
    expect(formatUtcAndIst(ms, false)).toContain("2026-12-21 02:03:00 UTC");
    expect(formatUtcAndIst(ms, true)).toContain("IST");
  });

  it("renders plain-English ML and ML-DSA-65 limitations in HowItWorksDrawer", () => {
    render(<HowItWorksDrawer open={true} onClose={() => {}} />);
    expect(screen.getByText(/ML-DSA-65 \(NIST FIPS 204\)/i)).toBeInTheDocument();
    expect(screen.getByText(/IsolationForest Baseline vs Rules/i)).toBeInTheDocument();
    expect(screen.getByText(/Human-in-the-Loop Authorization/i)).toBeInTheDocument();
  });
});
