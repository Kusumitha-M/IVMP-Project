import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { BandBadge, Pagination, Status } from "../components/ui";
import { qs } from "../lib/api";
import { BAND_COLOR, fmtPct } from "../lib/format";

describe("UI primitives", () => {
  it("band badge shows score and band text (never colour alone)", () => {
    render(<BandBadge band="Critical" score={95} />);
    const el = screen.getByTitle("Risk band Critical");
    expect(el).toHaveTextContent("95.0 · Critical");
    expect(el.style.background).toBe("rgb(127, 29, 29)");
    expect(BAND_COLOR.Critical).toBe("#7f1d1d");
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
  it("fmtPct", () => {
    expect(fmtPct(0.01234, 2)).toBe("1.23%");
    expect(fmtPct(null)).toBe("–");
  });
});
