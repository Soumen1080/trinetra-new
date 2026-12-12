import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import type { FormEvent } from "react";
import type { PlanItem, WorkDetails } from "../api/client";
import { useApi } from "../hooks/useApi";
import { useAuth } from "../hooks/useAuth";
import { ErrorState, problem } from "./ErrorState";

const fields = {
  owner: "Owner", target_system: "Target system", replacement: "Proposed replacement",
  compatibility_test: "Compatibility test and workload", evidence: "Measurements and evidence",
  rollback: "Rollback steps", effort: "Estimated effort and basis", followup_scan_id: "Follow-up scan ID",
} as const;

function Item({item}: {item: PlanItem}) {
  const api = useApi();
  const cache = useQueryClient();
  const {project} = useAuth();
  const save = useMutation({mutationFn: (details: WorkDetails) => api.saveWork(item.artefact_id, details),
    onSuccess: () => cache.invalidateQueries({queryKey:["migration-plan", project?.id]})});
  const submit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    const value = (k: string) => String(form.get(k) ?? "").trim();
    save.mutate({owner:value("owner"), target_system:value("target_system"), replacement:value("replacement"),
      compatibility_test:value("compatibility_test"), evidence:value("evidence"), rollback:value("rollback"),
      effort:value("effort"), followup_scan_id:value("followup_scan_id"), version:item.version,
      compatibility_result:value("compatibility_result") as WorkDetails["compatibility_result"], status:value("status") as WorkDetails["status"]});
  };
  return <details className="panel">
    <summary>{item.wave ? `Wave ${item.wave}` : "Manual sequencing"} · {item.name} · {item.status}</summary>
    <Link to={`/artefacts/${item.artefact_id}`}>Finding and assessment</Link>
    <p><Link to={`/scans/${item.source_scan_id}`}>Source scan</Link>
      {item.followup_scan_id && <> · <Link to={`/scans/${item.followup_scan_id}`}>Follow-up scan</Link></>}</p>
    <p>Purpose: {item.purpose.join(", ") || "Unobserved"}</p>
    {item.dependencies.map(id => <p key={id}>Prerequisite: <Link to={`/artefacts/${id}`}>{id}</Link></p>)}
    <form onSubmit={submit}>
      {Object.entries(fields).map(([k,label]) => <label key={k}>{label}
        <textarea name={k} defaultValue={item[k as keyof typeof fields]} />
      </label>)}
      <label>Test outcome<select name="compatibility_result" defaultValue={item.compatibility_result}>
        {["untested","passed","failed","fallback"].map(s=><option key={s}>{s}</option>)}</select></label>
      <label>Completion status<select name="status" defaultValue={item.status}>
        {["planned","in_progress","blocked","complete"].map(s=><option key={s}>{s}</option>)}</select></label>
      {save.isError && <p role="alert">{problem(save.error)}</p>}
      <button disabled={save.isPending}>Save work item</button>
    </form>
  </details>;
}

export function ProjectMigrationPlan() {
  const api = useApi();
  const {project} = useAuth();
  const plan = useQuery({queryKey:["migration-plan",project?.id], queryFn:api.migrationPlan, enabled:!!project});
  if (!project) return <p>Select a project.</p>;
  if (plan.isPending) return <p>Loading migration plan…</p>;
  if (plan.isError) return <ErrorState error={plan.error} retry={() => void plan.refetch()} />;
  return <section aria-label="Project migration plan">
    {plan.data.manual_sequencing && <p role="alert">A dependency cycle requires manual sequencing.</p>}
    {!plan.data.items.length && <p>No actionable recommendations yet. Review missing context on the project’s findings.</p>}
    {plan.data.items.map(item => <Item key={item.artefact_id+"-"+item.version} item={item} />)}
  </section>;
}
