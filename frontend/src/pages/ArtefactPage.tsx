import { Link, useParams } from "react-router-dom";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { useApi } from "../hooks/useApi";
import { useAuth } from "../hooks/useAuth";
import {
  Page,
  Panel,
  Empty,
  Skeleton,
  ErrorState,
  RiskBadge,
  Tooltip,
} from "../components";
import { riskBand, riskCopy, titleCase } from "../risk";
import { problem } from "../components/ErrorState";
import type { Assessment } from "../api/client";

/**
 * Full artefact detail page — evidence, risk factors, Mosca timing,
 * what-if scenario, and recommendation (§9.6e expanded view).
 * Primary persona: Developer / app owner — "What is wrong and what do I change?"
 */
const contextOptions = {
  data_classification: ["unknown","public","internal","confidential","restricted"],
  exposure: ["unknown","isolated","internal","partner","internet"],
  business_criticality: ["unknown","low","medium","high","critical"],
};

export function ArtefactPage() {
  const { artefactId = "" } = useParams();
  const api = useApi();
  const { project, user } = useAuth();
  const cache = useQueryClient();
  const applications = useQuery({queryKey: ["applications", project?.id], queryFn: api.applications, enabled: !!project});

  const detail = useQuery({
    queryKey: ["artefact", artefactId],
    queryFn: () => api.artefact(artefactId),
    enabled: !!artefactId && !!project,
  });
  const risk = useQuery({
    queryKey: ["risk", artefactId],
    queryFn: () => api.risk(artefactId),
    enabled: !!artefactId && !!project,
  });
  const mosca = useQuery({
    queryKey: ["mosca", artefactId],
    queryFn: () => api.mosca(artefactId),
    enabled: !!artefactId && !!project,
  });
  const whatIf = useMutation({
    mutationFn: (input: Record<string, unknown>) => api.whatIf(artefactId, input),
  });
  const save = useMutation({
    mutationFn: (input: Record<string, unknown>) => api.updateContext(artefactId, input),
    onSuccess: () => {
      whatIf.reset();
      for (const key of ["artefact", "artefacts", "risk", "mosca", "migration-plan", "scan-artefacts"]) {
        void cache.invalidateQueries({queryKey: [key]});
      }
    },
  });

  if (detail.isPending)
    return (
      <Page title="Artefact detail" subtitle="Loading evidence and assessment.">
        <Skeleton rows={12} />
      </Page>
    );

  if (detail.isError || !detail.data)
    return (
      <Page title="Artefact detail" subtitle="Loading evidence and assessment.">
        <ErrorState error={detail.error} retry={() => void detail.refetch()} />
      </Page>
    );

  const data = detail.data;
  const item = data.artefact;
  const verdict = risk.data?.assessment;
  const m = mosca.data?.mosca;
  const band = riskBand(item.priority);

  return (
    <Page
      title={item.name}
      subtitle={`${titleCase(item.type)} · ${item.location || "location unavailable"}`}
      breadcrumbs={[
        { label: "Explorer", href: "/explorer" },
        { label: item.name },
      ]}
      action={<Link to="/explorer">← Back to Explorer</Link>}
    >
      {/* §4.3b — plain-English summary banner */}
      <section className="detail-banner">
        <RiskBadge priority={item.priority} />
        <div>
          <b>{item.recommendation || riskCopy[band].action}</b>
          <p>
            {item.risk_score == null
              ? "No misleading score is shown: complete the context to calculate an assessment."
              : `Risk score ${item.risk_score.toFixed(1)} / 100`}
          </p>
        </div>
      </section>

      <section className="detail-grid">
        {/* §4.6a — evidence at file:line */}
        <Panel title="Evidence" note="Every finding points to the source material that supports it.">
          <p>{item.algorithm ?? item.name} · {item.key_size_bits == null ? "Key size unobserved" : item.key_size_bits + " bits"}</p>
          <Link to={`/scans/${item.scan_id}`}>Review scan coverage</Link>
          <EvidenceSection items={data.evidence} fallback={item.location} />
        </Panel>

        {/* §4.6b — risk factors, not a black box */}
        <Panel title="Risk factors" note="Inputs are visible — this is not a black box.">
          {risk.isPending ? (
            <Skeleton rows={4} />
          ) : verdict ? (
            <FactorList assessment={verdict} />
          ) : (
            <Empty title="Assessment pending" icon="⏳">
              {risk.data?.message || "Run or complete the assessment context."}
            </Empty>
          )}
        </Panel>

        {/* §4.6c — Mosca X/Y/Z with arithmetic */}
        <Panel
          title="Mosca timing"
          note="These are planning assumptions. Urgency is unknown if any input is missing."
        >
          <div className="mosca">
            {m ? (
              <>
                <MoscaCell
                  label="X — data life"
                  value={m.x_years}
                  unit="yr"
                  tooltip="How long recorded data must stay secret (confidentiality life)."
                />
                <MoscaCell
                  label="Y — migration"
                  value={m.y_years}
                  unit="yr"
                  tooltip="Time needed to complete and verify the migration."
                />
                <MoscaCell
                  label="Z — threat horizon"
                  value={m.z_years}
                  unit="yr"
                  tooltip="Assumed time until the quantum threat under this scenario."
                />
                <div className="mosca-deadline">
                  <span>X + Y &gt; Z</span>
                  <b>{m.is_urgent == null ? "Needs context" : m.is_urgent ? "Urgent in this scenario" : "Within horizon"}</b>
                </div>
              </>
            ) : (
              <Empty title="Timing unavailable" icon="⏳">
                {mosca.data?.message || "Assessment inputs are still missing."}
              </Empty>
            )}
          </div>
          {m && <p>Assessed {String(verdict?.assessed_at ?? "date unavailable").slice(0,10)} · X from {String(mosca.data?.input_provenance.data_lifetime_years ?? "unconfirmed context")} · Y from {String(mosca.data?.input_provenance.migration_time_years ?? "unconfirmed context")} · Z from {titleCase(m.z_basis ?? "unavailable")}</p>}
        </Panel>
        {user?.role !== "viewer" && <Panel title="Owner context" note="Confirm how long the data must stay secret. A retention minimum alone cannot determine this.">
          <form className="what-if" key={artefactId} onSubmit={event => {
            event.preventDefault();
            const form = new FormData(event.currentTarget);
            const payload: Record<string, unknown> = {};
            for (const [key, raw] of form.entries()) {
              const value = String(raw).trim();
              const before = key === "application_id" ? item.application_id : data.context?.[key];
              if (String(before ?? (key in contextOptions ? "unknown" : "")) !== value)
                payload[key] = value === "" ? null : key.endsWith("_years") ? Number(value) : value;
            }
            if (Object.keys(payload).length) save.mutate(payload);
          }}>
            {applications.data && <label>Application<select name="application_id" defaultValue={item.application_id ?? ""}>
              <option value="">Unassigned</option>
              {applications.data.map(a => <option value={a.id} key={a.id}>{a.name}</option>)}
            </select></label>}
            {Object.entries(contextOptions).map(([key, choices]) => <label key={key}>{titleCase(key)}
              <select name={key} defaultValue={String(data.context?.[key] ?? "unknown")}>
                {choices.map(c => <option key={c} value={c}>{titleCase(c)}</option>)}
              </select>
            </label>)}
            <label>Protected data category<input name="data_category" maxLength={128} defaultValue={String(data.context?.data_category ?? "")} /></label>
            <label>Confidentiality lifetime (years)<input name="data_lifetime_years" type="number" min="0" defaultValue={String(data.context?.data_lifetime_years ?? "")} /></label>
            <label>Migration time (years)<input name="migration_time_years" type="number" step="any" min="0" defaultValue={String(data.context?.migration_time_years ?? "")} /></label>
            <button disabled={save.isPending}>Save and reassess</button>
            {save.isError && <p role="alert">{problem(save.error)}</p>}
            {save.isSuccess && <p role="status">Assessment updated.</p>}
          </form>
        </Panel>}

        {/* What-if scenario */}
        <Panel
          title="What-if scenario"
          note="A temporary calculation — it never overwrites the stored assessment."
        >
          <form className="what-if" key={artefactId} onChange={() => whatIf.reset()} onSubmit={event => {
            event.preventDefault();
            const input: Record<string, unknown> = {};
            new FormData(event.currentTarget).forEach((v, k) => {
              if (v !== "") input[k] = k === "scenario" ? v : Number(v);
            });
            whatIf.mutate(input);
          }}>
            {(["x_years", "y_years", "z_years"] as const).map((key, index) =>
              <label key={key}>{["X · Secrecy", "Y · Migration", "Z · Threat horizon"][index]} (years)
                <input type="number" min="0" max="100" step={index ? "any" : 1} name={key}
                  placeholder={String(m?.[key] ?? "Unknown")} />
              </label>)}
            <label>Resource scenario
              <select name="scenario">
                <option value="">Project settings</option>
                {["conservative","baseline","aggressive"].map(key => <option key={key} value={key}>{titleCase(key)}</option>)}
              </select>
            </label>
            <button disabled={whatIf.isPending}>{whatIf.isPending ? "Calculating…" : "Compare scenario"}</button>
            {whatIf.data && <div className="whatif-result" role="status">
              <p>Priority {item.priority} → {whatIf.data.assessment.priority ?? "unknown"}</p>
              {(["x_years","y_years","z_years"] as const).map(key => m?.[key] !== whatIf.data.assessment.mosca?.[key] &&
                <p key={key}>{key[0].toUpperCase()} changed from {m?.[key] ?? "unknown"} to {whatIf.data.assessment.mosca?.[key] ?? "unknown"} years.</p>)}
              <p>{whatIf.data.assessment.mosca?.is_urgent == null ? "Missing timing inputs." : whatIf.data.assessment.mosca.is_urgent ? "X + Y exceeds Z." : "X + Y fits within Z."}</p>
              <p>{String(whatIf.data.assessment.rationale ?? "")}</p>
            </div>}
            {whatIf.error && <p className="form-error">{problem(whatIf.error)}</p>}
          </form>
        </Panel>
      </section>

      {/* §4.4a — recommendation panel */}
      <Panel
        title="Recommendation"
        note="A recommended action is tied to the finding and current policy."
      >
        {data.recommendations.length ? (
          <ul className="recommendations">
            {data.recommendations.map((rec, index) => (
              <li key={index}>
                {String(rec.title || rec.recommendation || JSON.stringify(rec))}
              </li>
            ))}
          </ul>
        ) : (
          <Empty title="No recommendation generated" icon="💡">
            Add context or rerun the assessment to create an actionable recommendation.
          </Empty>
        )}
      </Panel>
    </Page>
  );
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

function MoscaCell({
  label,
  value,
  unit,
  tooltip,
}: {
  label: string;
  value?: number | null;
  unit: string;
  tooltip: string;
}) {
  return (
    <div>
      <span>
        {label}{" "}
        <Tooltip label={label}>{tooltip}</Tooltip>
      </span>
      <b>
        {value != null ? `${value} ${unit}` : "Unknown"}
      </b>
    </div>
  );
}

function EvidenceSection({
  items,
  fallback,
}: {
  items: Array<Record<string, unknown>>;
  fallback?: string | null;
}) {
  if (!items.length)
    return (
      <p className="muted">
        {fallback
          ? `Detected at ${fallback}. The scanner did not supply a finer-grained reference.`
          : "No evidence pointer was supplied."}
      </p>
    );
  return (
    <ul className="evidence">
      {items.map((item, index) => (
        <li key={index}>
          <b>{String(item.file || item.path || item.location || "Evidence")}</b>
          <small>
            {item.line ? `Line ${item.line}` : "Exact position not supplied"} ·{" "}
            {String(item.confidence || "confidence not supplied")}
          </small>
          {typeof item.snippet === "string" && item.snippet && (
            <pre className="code-evidence">
              <code>{item.snippet}</code>
            </pre>
          )}
        </li>
      ))}
    </ul>
  );
}

function FactorList({ assessment }: { assessment: Assessment }) {
  if (Array.isArray(assessment.contributions) && assessment.contributions.length)
    return <ul>{assessment.contributions.map(f => <li key={f.factor}>
      {titleCase(f.factor)} · {f.has_evidence ? f.points + "/" + f.max_points : "Unobserved"} — {f.reason}
    </li>)}</ul>;
  const factors = (assessment.factors ?? assessment.factor_breakdown ?? {}) as Record<
    string,
    unknown
  >;
  const entries = Object.entries(factors).filter(([, v]) => typeof v !== "object");
  return entries.length ? (
    <dl className="factors">
      {entries.map(([name, value]) => (
        <>
          <dt key={`${name}-t`}>{titleCase(name)}</dt>
          <dd key={`${name}-d`}>{String(value ?? "Unknown")}</dd>
        </>
      ))}
    </dl>
  ) : (
    <p className="muted">No factor breakdown was returned for this assessment.</p>
  );
}
