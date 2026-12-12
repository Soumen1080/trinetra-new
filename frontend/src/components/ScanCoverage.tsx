import type { Scan } from "../api/client";

const sourceEngines = [
  { id: "semgrep", label: "Semgrep", scope: "Source rules including React TSX" },
  { id: "cbomkit", label: "CBOMkit", scope: "Java, Python and experimental C#" },
];

export function SourceEngines({ engines, versions, live = false }: {
  engines: string[];
  versions?: Record<string, string>;
  live?: boolean;
}) {
  return (
    <div className="source-engines">
      {sourceEngines.map(({ id, label, scope }) => {
        const key = engines.find(name => name === id || (id === "semgrep" && name === "semgrep-oss"));
        const version = key && versions?.[key];
        return (
          <div key={id} className="engine-detail">
            <b>{label} {version && version !== "unknown" && <small>v{version}</small>}</b>
            <span className={key ? "engine-ran" : "engine-missing"}>
              {key ? (live ? "Ready" : "Ran") : (live ? "Unavailable" : "No result")}
            </span>
            <small>{scope}</small>
          </div>
        );
      })}
    </div>
  );
}

export function ScanCoverage({ scan }: { scan: Scan }) {
  const coverage = scan.coverage;
  if (!coverage) return null;
  const gaps = coverage.gaps ?? [];
  const source = ["git_repository", "local_path"].includes(scan.target_kind);
  const engines = scan.engines ?? [];
  const count = gaps.reduce((sum, gap) => sum + (gap.count ?? 1), 0);
  const revision = coverage.resolved_revision;
  const clear = !count && scan.status === "succeeded";
  return (
    <section className="coverage-banner scan-coverage" aria-label="Scanner coverage">
      <header>
        <h2>Scanner coverage</h2>
        <strong className={clear ? "engine-ran" : "engine-missing"}>
          {count ? `${count} coverage gap${count === 1 ? "" : "s"}` : clear ? "No gaps reported" : "Incomplete scan"}
        </strong>
      </header>
      {source ? <SourceEngines engines={engines} versions={scan.engine_versions} /> :
        <p>Tools used · {engines.join(", ") || "Unreported"}</p>}
      <div className="coverage-meta">
        <span>{coverage.objects_inspected != null
          ? `Objects inspected · ${coverage.objects_inspected}`
          : `${source && engines.includes("semgrep-oss") ? "Semgrep files" : "Files inspected"} · ${coverage.files_scanned ?? "Unmeasured"}`}</span>
        {revision && <span>Git revision <code title={revision}>{revision.slice(0, 12)}</code></span>}
      </div>
      {scan.artefact_count === 0 && <p>No cryptographic assets were observed in this scan. This does not establish that the target is safe.</p>}
      {count > 0 && <details>
        <summary>Review coverage gaps</summary>
        <ul>{gaps.map((gap, i) => <li key={i}>
          {gap.path && <code>{gap.path} · </code>}
          {gap.kind === "unparseable" && gap.path ? "Could not fully parse this file" : gap.reason}
          {(gap.count ?? 1) > 1 && ` (×${gap.count})`}
        </li>)}</ul>
      </details>}
      {source && count > 0 && <p>This record reflects the engines used at scan time. Rescan to check the target with the current engines.</p>}
    </section>
  );
}
