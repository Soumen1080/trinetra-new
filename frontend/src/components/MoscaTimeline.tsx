import { useState } from "react";
import { Link } from "react-router-dom";
import { BarChart, Bar, XAxis, YAxis, Tooltip, Legend, ResponsiveContainer } from "recharts";
import type { MoscaTimeline as Row } from "../api/client";
import { ChartShell } from "./ChartShell";

export function MoscaTimeline({data, loading = false}: {data: Row[]; loading?: boolean}) {
  const [scenario, setScenario] = useState("");
  if (!loading && !data.length) return <MoscaTimelineEmpty />;
  const rows = data.map(row => {
    const z = scenario === "" ? row.z_years : Number(scenario);
    const total = row.x_years == null || row.y_years == null ? null : row.x_years + row.y_years;
    return {...row, z, total, verdict: z == null || total == null ? "Needs context" : total > z ? "Urgent in this scenario" : "Within horizon"};
  });
  const chart = rows.filter(row => row.total != null);
  return <ChartShell title="Mosca Timeline" loading={loading} height="auto"
    note="An application needs attention when its confidentiality lifetime plus migration time exceeds the assumed threat horizon."
    explainer={<p>Values are years from assessment. Each application shows its latest urgent assessment where available, otherwise its latest assessment. Missing values leave urgency unknown.</p>}>
    <label>Compare with a shared horizon Z (years)
      <input className="year-input" type="number" min={0} step="any" value={scenario} placeholder="Saved"
        onChange={event => {if (event.target.validity.valid) setScenario(event.target.value);}} />
    </label>
    <button className="quiet" onClick={() => setScenario("")}>Restore assessments</button>
    {chart.length > 0 && <ResponsiveContainer width="100%" height={Math.max(220,chart.length*65+65)}>
      <BarChart data={chart} layout="vertical">
        <XAxis type="number" unit=" yr" /><YAxis type="category" dataKey="application_name" width={120} />
        <Tooltip /><Legend />
        <Bar dataKey="x_years" name="Confidentiality (X)" stackId="duration" fill="var(--brand)" />
        <Bar dataKey="y_years" name="Migration (Y)" stackId="duration" fill="var(--p2)" />
        <Bar dataKey="z" name="Assumed horizon (Z)" fill="var(--p0)" />
      </BarChart>
    </ResponsiveContainer>}
    <div style={{overflowX:"auto"}}><table>
      <thead><tr><th>Application</th><th>X (yr)</th><th>Y (yr)</th><th>Z (yr)</th><th>Horizon source</th><th>Assessed</th><th>Timing</th></tr></thead>
      <tbody>{rows.map(row => <tr key={row.application_id}>
        <td><Link to={`/explorer?application_id=${row.application_id}`}>{row.application_name}</Link></td>
        <td>{row.x_years ?? "Unknown"}</td><td>{row.y_years ?? "Unknown"}</td><td>{row.z ?? "Unknown"}</td>
        <td>{scenario ? "Temporary scenario" : row.horizon_basis?.replaceAll("_"," ") ?? "Unknown"}</td>
        <td>{row.assessed_at?.slice(0,10) ?? "Unknown"}</td><td>{row.verdict}</td>
      </tr>)}</tbody>
    </table></div>
  </ChartShell>;
}

/** Shown when the API returns no Mosca data */
export function MoscaTimelineEmpty() {
  return (
    <ChartShell
      title="Mosca Timeline"
      explainer={<p>No Mosca context has been set. Complete the assessment context for your systems to populate this timeline.</p>}
      note="Run assessments to populate."
      loading={false}
      height={200}
    >
      <div className="empty" style={{ height: "100%", display: "grid", placeItems: "center" }}>
        <div>
          <div className="empty-mark">⏳</div>
          <h2>No Mosca data yet</h2>
          <p>Complete the assessment context (X, Y, Z) for your systems. Each artefact's context can be set in the Explorer.</p>
        </div>
      </div>
    </ChartShell>
  );
}
