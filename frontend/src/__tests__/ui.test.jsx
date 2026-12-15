import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { BandBadge, Pagination, Status } from "../components/ui";
import { qs } from "../lib/api";
import { BAND_COLOR, bandFor, fmtPct } from "../lib/format";

describe("UI primitives", () => {
  it("band badge shows score and band text (never colour alone)", () => {
    render(<BandBadge band="Critical" score={95} />);
    const el = screen.getByTitle("Risk band Critical");
    expect(el).toHaveTextContent("95.0 · Critical");
    expect(el).toHaveAttribute("data-band", "Critical"); // themed via CSS tokens, not an inline colour
    expect(BAND_COLOR.Critical).toBe("#a31414");
  });
  it("status renders a human label", () => {
    render(<Status value="in_progress" />);
    expect(screen.getByText("In Progress")).toBeInTheDocument();
  });
  it("pagination disables previous on first page", () => {
    render(<Pagination page={1} size={50} total={120} onPage={() => {}} />);
    expect(screen.getByText("Previous")).toBeDisabled();
    expect(screen.getByText("Page 1 / 3")).toBeInTheDocument();
  });
});

describe("helpers", () => {
  it("qs drops empty values", () => {
    expect(qs({ a: 1, b: "", c: null, d: "x y" })).toBe("?a=1&d=x+y");
    expect(qs({})).toBe("");
  });
  it("bandFor uses the backend thresholds (85 / 65 / 40)", () => {
    expect([bandFor(85), bandFor(84.9), bandFor(65), bandFor(40), bandFor(39.9)]).toEqual(["Critical", "High", "High", "Medium", "Low"]);
  });
  it("fmtPct", () => {
    expect(fmtPct(0.01234, 2)).toBe("1.23%");
    expect(fmtPct(null)).toBe("–");
  });
});
