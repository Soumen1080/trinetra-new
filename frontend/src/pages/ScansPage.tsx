import { useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import { Link } from "react-router-dom";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { useApi } from "../hooks/useApi";
import { useAuth } from "../hooks/useAuth";
import { Page, Panel, Empty, Skeleton, ErrorState, DemoDataLoader } from "../components";
import { titleCase, formatDate } from "../risk";
import type { Scan } from "../api/client";
import { problem } from "../components/ErrorState";
import { SourceEngines } from "../components/ScanCoverage";

/**
 * Scans page — the scan management hub (§9.5).
 * Primary persona: Security analyst launching and monitoring scans.
 */
export function ScansPage() {
  const api = useApi();
  const { project, user } = useAuth();
  const [deleting, setDeleting] = useState<Scan | null>(null);
  const [notice, setNotice] = useState("");
  const client = useQueryClient();
  const [formOpen, setFormOpen] = useState(false);

  const capabilities = useQuery({
    queryKey: ["scan-capabilities", project?.id],
    queryFn: api.capabilities,
    enabled: formOpen,
    refetchInterval: 10000,
  });
  const scans = useQuery({
    queryKey: ["scans", project?.id],
    queryFn: () => api.scans(),
    enabled: !!project,
    refetchInterval: query => query.state.data?.items.some(s => ["queued","running"].includes(s.status)) ? 5000 : false,
  });
  const create = useMutation({
    mutationFn: api.createScan,
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ["scans", project?.id] });
      setFormOpen(false);
    },
  });

  if (!project)
    return (
      <Page title="Scans" subtitle="Launch and monitor discovery across this project.">
        <Empty title="Choose a project" icon="📂">
          A scan must belong to a project.
        </Empty>
      </Page>
    );

  return (
    <Page
      title="Scans"
      subtitle="Launch a target, follow durable progress, and inspect results as they arrive."
      action={
        <button
          id="scans-launch-btn"
          className="primary"
          onClick={() => setFormOpen(true)}
        >
          + Launch scan
        </button>
      }
    >
      {formOpen && (
        <ScanForm
          key={project.id}
          capabilities={capabilities.isError ? [] : capabilities.data?.targets ?? []}
          healthMessage={capabilities.isError ? 'Worker readiness could not be loaded.' : capabilities.isPending ? 'Checking scanner readiness…' : ''}
          refresh={() => void capabilities.refetch()}
          pending={create.isPending}
          error={create.error}
          close={() => setFormOpen(false)}
          submit={(payload) => create.mutate(payload)}
        />
      )}

      {deleting && deleting.project_id === project.id && (
        <DeleteScanDialog scan={deleting} close={() => setDeleting(null)}
          onDeleted={() => {
            setNotice(`Deleted the scan of ${deleting.target_identifier}.`);
            setDeleting(null);
            void client.invalidateQueries();
          }} />
      )}
      {notice && <p role="status">{notice}</p>}
      {scans.isPending ? (
        <Skeleton rows={7} />
      ) : scans.isError ? (
        <ErrorState error={scans.error} retry={() => void scans.refetch()} />
      ) : scans.data?.items.length ? (
        <Panel
          title="Recent scans"
          note="Open a scan to see live progress or partial results as they stream in."
        >
          <div className="scan-list">
            {scans.data.items.map((scan) => (
              <div className="scan-entry" key={scan.id}>
                <ScanRow scan={scan} />
                {user?.role === "admin" && (
                  <button className="scan-delete" type="button"
                    aria-label={`Delete scan of ${scan.target_identifier} from ${formatDate(scan.created_at)}`}
                    disabled={["queued", "running"].includes(scan.status)}
                    title={["queued", "running"].includes(scan.status) ? "Cancel or finish the scan first" : "Delete scan"}
                    onClick={() => { setNotice(""); setDeleting(scan); }}>Delete</button>
                )}
              </div>
            ))}
          </div>
        </Panel>
      ) : (
        <Empty
          title="Nothing has been scanned"
          icon="🔍"
          action={
            <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap", justifyContent: "center" }}>
              <button className="primary" onClick={() => setFormOpen(true)}>
                Launch a first scan
              </button>
              <DemoDataLoader variant="secondary" />
            </div>
          }
        >
          Start with a Git repository, container image, cloud account, or load the demo dataset to explore immediately.
        </Empty>
      )}
    </Page>
  );
}

// ─── Scan wizard (§9.5a — launchable by filling one field) ───────────────────

interface ScanFormProps {
  capabilities: Array<{ kind: string; scanner: string; available: boolean; reason?: string | null; engines: string[]; checked_at?: string | null; directory_enabled?: boolean; approved_targets?: string[] }>;
  healthMessage: string;
  refresh: () => void;
  pending: boolean;
  error: unknown;
  close: () => void;
  submit: (value: Record<string, unknown>) => void;
}

function ScanForm({ capabilities, healthMessage, refresh, pending, error, close, submit }: ScanFormProps) {
  const api = useApi();
  const { project } = useAuth();
  const applications = useQuery({ queryKey: ["applications", project?.id], queryFn: api.applications });
  const [choice, setKind] = useState("");
  const ready = capabilities.filter((item) => item.available);
  const selected = ready.find((item) => item.kind === choice);
  const kind = selected?.kind ?? "";
  const scanner = selected?.scanner;

  const onSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!selected || pending) return;
    const form = new FormData(event.currentTarget);
    submit({
      target_kind: kind,
      application_id: form.get("application_id") || null,
      target_identifier: String(form.get("target_identifier")).trim(),
      target_reference: kind === "git_repository" ? String(form.get("target_reference") ?? "") || null : null,
      display_name: String(form.get("display_name")) || null,
      scanners: [scanner],
    });
  };

  return (
    <section
      className="dialog-backdrop"
      role="presentation"
      onClick={(event) => {
        if (event.target === event.currentTarget) close();
      }}
    >
      <form className="dialog" onSubmit={onSubmit} aria-label="Launch scan">
        <header>
          <div>
            <p className="eyebrow">NEW DISCOVERY</p>
            <h2>What should Trinetra inspect?</h2>
          </div>
          <button type="button" className="icon-button" aria-label="Close" onClick={close}>
            ×
          </button>
        </header>

        {/* §9.5a — target type selector */}
        <label>
          Target type
          <select value={kind} onChange={(event) => setKind(event.target.value)}>
            <option value="" disabled>{ready.length ? "Choose a target type" : "No ready scanner"}</option>
            {ready.map((item) => (
              <option key={item.kind} value={item.kind}>
                {titleCase(item.kind)}
              </option>
            ))}
          </select>
        </label>

        <div aria-live="polite">
          {healthMessage && <p>{healthMessage}</p>}
          {capabilities.filter((item) => !item.available).map(item =>
            <p key={item.kind}>{titleCase(item.kind)} — {item.reason}</p>)}
          {selected && (["local_path", "git_repository"].includes(kind)
            ? <SourceEngines engines={selected.engines} live />
            : <p>Available engines: {selected.engines.join(", ")}</p>)}
          {selected?.checked_at && <small>Worker checked {formatDate(selected.checked_at)}</small>}
          {kind === "cloud_account" && <p>Use the scope for an available engine. {selected?.engines.includes("pkcs11") && "hsm for the mounted export. "}{selected?.engines.includes("aws-kms") && "aws:REGION for AWS. "}{selected?.engines.includes("gcp-kms") && "gcp:LOCATION for Google Cloud. "}{selected?.engines.includes("azure-keyvault") && "azure for the configured vault."}</p>}
          {selected?.directory_enabled && <p>For an unpacked deployment use directory: followed by its relative path.</p>}
          <button type="button" onClick={refresh}>Refresh availability</button>
        </div>
        {/* §4.11d — one required field; sane defaults on everything else */}
        <label>
          Target address <span className="required-mark">*</span>
          {kind === "network_endpoint" ? (
            <select name="target_identifier" required>
              {selected?.approved_targets?.map(address => <option key={address}>{address}</option>)}
            </select>
          ) : (
            <input key={kind} id="scan-target-input" name="target_identifier" required disabled={!selected}
              placeholder={({git_repository: "https://github.com/org/repository", local_path: "Relative path, e.g. positive",
                binary_file: "Relative file path", container_image: "Registry image with tag or digest", cloud_account: "Provider scope or hsm"} as Record<string,string>)[kind]} />
          )}
        </label>

        <label>Application (optional)
          <select name="application_id">
            <option value="">No linked application</option>
            {applications.data?.map(app => <option value={app.id} key={app.id}>{app.name}</option>)}
          </select>
        </label>
        {applications.isError && <small>Application context is unavailable.</small>}

        {kind === "git_repository" && <label>
          Reference <span className="field-optional">(optional)</span>
          <input
            name="target_reference"
            placeholder="main, tag, or commit SHA"
          />
        </label>}

        <label>
          Display name <span className="field-optional">(optional)</span>
          <input name="display_name" placeholder='e.g. "Payments API"' />
        </label>

        <p className="help">
          Scanner: <b>{scanner ? titleCase(scanner) : "Unavailable"}</b>. Review coverage when the scan finishes.
        </p>

        {!!error && (
          <p className="form-error" role="alert">
            {problem(error)}
          </p>
        )}

        <footer>
          <button type="button" onClick={close}>
            Cancel
          </button>
          <button id="scan-launch-submit" className="primary" disabled={pending || !selected}>
            {pending ? "Queueing…" : "Launch scan"}
          </button>
        </footer>
      </form>
    </section>
  );
}

function DeleteScanDialog({ scan, close, onDeleted }: { scan: Scan; close: () => void; onDeleted: () => void }) {
  const api = useApi();
  const dialog = useRef<HTMLDialogElement>(null);
  const deletion = useMutation({ mutationFn: () => api.deleteScan(scan.id), onSuccess: onDeleted });
  useEffect(() => {
    const node = dialog.current!;
    node.showModal();
    return () => node.close();
  }, []);
  return (
    <dialog className="dialog scan-confirm" ref={dialog} aria-labelledby="delete-title"
      onCancel={event => { event.preventDefault(); if (!deletion.isPending) close(); }}>
      <h2 id="delete-title">Delete this scan?</h2>
      <div><strong>{scan.target_identifier}</strong><br />{formatDate(scan.created_at)}</div>
      <p>This permanently removes this scan, its {scan.artefact_count.toLocaleString()} findings, assessments, reports and staged files. The original repository and other scans will stay intact.</p>
      {deletion.isError && <p className="form-error" role="alert">{problem(deletion.error)}</p>}
      <footer>
        <button type="button" disabled={deletion.isPending} onClick={close}>Cancel</button>
        <button type="button" className="scan-delete" disabled={deletion.isPending} onClick={() => deletion.mutate()}>
          {deletion.isPending ? "Deleting…" : "Delete scan"}
        </button>
      </footer>
    </dialog>
  );
}

function ScanRow({ scan }: { scan: Scan }) {
  return (
    <Link className="scan-row" to={`/scans/${scan.id}`}>
      <span className={`status status-${scan.status}`}>{titleCase(scan.status)}</span>
      <div>
        <b>{scan.display_name || scan.target_identifier}</b>
        <small>
          {titleCase(scan.target_kind)} · {formatDate(scan.created_at)}
        </small>
      </div>
      <span className="scan-count">{scan.artefact_count.toLocaleString()} artefacts</span>
      <span className="scan-chevron" aria-hidden="true">›</span>
    </Link>
  );
}
