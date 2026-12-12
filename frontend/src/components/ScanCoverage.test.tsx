import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, expect, it } from "vitest";
import type { Scan } from "../api/client";
import { ScanCoverage, SourceEngines } from "./ScanCoverage";

afterEach(cleanup);
const scan: Scan = {
  id: "old", target_kind: "git_repository", target_identifier: "repo",
  created_at: "", updated_at: "", artefact_count: 1, status: "partial",
  engines: ["source-scanner", "semgrep-oss"], engine_versions: { "semgrep-oss": "1.176.1" },
  coverage: { files_scanned: 242, skipped_components: 0, gaps: [
    { kind: "engine_unavailable", reason: "cbomkit: engine unavailable", count: 1 },
    { kind: "unparseable", path: "src/File.tsx", reason: "unparseable", count: 1 },
  ] },
};

it("distinguishes the previous scan from currently available engines", () => {
  render(<><ScanCoverage scan={scan} /><SourceEngines engines={["semgrep", "cbomkit"]} live /></>);
  expect(screen.getAllByText("Ready")).toHaveLength(2);
  expect(screen.getByText("No result")).toBeTruthy();
  expect(screen.getByText("v1.176.1")).toBeTruthy();
  expect(screen.getByText("2 coverage gaps")).toBeTruthy();
  expect(screen.getByText(/src\/File.tsx/)).toBeTruthy();
});

it("shows both completed engines and attributes the file count to Semgrep", () => {
  render(<ScanCoverage scan={{ ...scan, status: "succeeded", engines: ["semgrep-oss", "cbomkit"],
    coverage: { files_scanned: 242, skipped_components: 0, gaps: [] } }} />);
  expect(screen.getAllByText("Ran")).toHaveLength(2);
  expect(screen.getByText("Semgrep files · 242")).toBeTruthy();
  expect(screen.queryByText("Review coverage gaps")).toBeNull();
});
