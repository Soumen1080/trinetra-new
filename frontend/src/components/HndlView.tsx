import { Link } from "react-router-dom";
import type { Artefact } from "../api/client";
import { RiskBadge } from "./RiskBadge";
import { ChartShell } from "./ChartShell";
import { titleCase } from "../risk";

interface HndlViewProps {
  items: Artefact[];
  loading?: boolean;
  review?: boolean;
}

export function HndlView({ items, review = false, loading = false }: HndlViewProps) {
  const dataTable = (
    <table>
      <thead>
        <tr><th>System</th><th>Algorithm</th><th>Risk</th><th>Location</th></tr>
      </thead>
      <tbody>
        {items.map((item) => (
          <tr key={item.id}>
            <td><Link to={`/artefacts/${item.id}`}>{item.name}</Link></td>
            <td>{item.algorithm ?? "Unknown"}</td>
            <td>{item.priority ?? "—"}</td>
            <td>{item.location ?? "—"}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );

  return (
    <ChartShell
      title={review ? "Context review" : "HNDL Exposure"}
      explainer={
        <div>
          <p>Harvest now, decrypt later describes the risk that an adversary could record encrypted traffic and decrypt it in the future.</p>
          <p>The exposure list requires classical key establishment and a confirmed confidentiality lifetime. Use context review to investigate library detections and missing details.</p>
        </div>
      }
      note="Ordered by data sensitivity, confidentiality lifetime and exposure."
      dataTable={dataTable}
      loading={loading}
      height="auto"
    >
      {items.length === 0 ? (
        <div className="empty">
          <h2>{review ? "No matching context requests" : "No confirmed exposures in this inventory"}</h2>
          <p>Check scanner coverage and review unresolved findings before drawing conclusions.</p>
        </div>
      ) : (
        <ul className="hndl-list">
          {items.map((item) => (
            <li key={item.id} className={`hndl-card hndl-${item.priority ?? "none"}`}>
              <div className="hndl-card-header">
                <RiskBadge priority={item.priority} />
                <Link to={`/artefacts/${item.id}`} className="hndl-name">{item.name}</Link>
              </div>
              <p className="hndl-summary">
                {item.context_reason}
              </p>
              <dl className="hndl-meta">
                <dt>Algorithm</dt>
                <dd>{item.algorithm ?? "Unknown"}</dd>
                <dt>Data sensitivity</dt><dd>{titleCase(item.data_classification ?? "unknown")}</dd>
                <dt>Secrecy required</dt><dd>{item.confidentiality_years == null ? "Unconfirmed" : item.confidentiality_years + " years"}</dd>
                <dt>Exposure</dt><dd>{titleCase(item.exposure ?? "unknown")}</dd>
                <dt>Type</dt>
                <dd>{titleCase(item.type)}</dd>
                {item.location && <><dt>Location</dt><dd className="mono">{item.location}</dd></>}
              </dl>
            </li>
          ))}
        </ul>
      )}
    </ChartShell>
  );
}
