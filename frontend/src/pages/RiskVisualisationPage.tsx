import { useState } from "react";
import { useSearchParams, Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { useApi } from "../hooks/useApi";
import { useAuth } from "../hooks/useAuth";
import { Page } from "../components/Page";
import { Skeleton } from "../components/Skeleton";
import { ErrorState } from "../components/ErrorState";
import { MoscaTimeline } from "../components/MoscaTimeline";
import { RiskHeatmap } from "../components/RiskHeatmap";
import { DependencyGraph } from "../components/DependencyGraph";
import { HndlView } from "../components/HndlView";
import { CertLifecycle } from "../components/CertLifecycle";
import { AlgorithmInventory } from "../components/AlgorithmInventory";


const TABS = [
  { id: "timeline", label: "Mosca Timeline", badge: "10.1" },
  { id: "heatmap", label: "Risk Heatmap", badge: "10.2" },
  { id: "graph", label: "Dependency Graph", badge: "10.3" },
  { id: "hndl", label: "HNDL Exposure", badge: "10.4" },
  { id: "certs", label: "Certificate Lifecycle", badge: "10.5" },
  { id: "algorithms", label: "Algorithm Inventory", badge: "10.6" },
] as const;

type TabId = typeof TABS[number]["id"];

export function RiskVisualisationPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const api = useApi();
  const { project } = useAuth();

  const currentTab = (searchParams.get("tab") as TabId) || "timeline";

  const handleTabChange = (tabId: TabId) => {
    setSearchParams({ tab: tabId });
  };

  // Queries for the tabs
  const timelineQuery = useQuery({
    queryKey: ["risk", "mosca-timeline", project?.id],
    queryFn: api.mosca_timeline,
  });

  const [review, setReview] = useState(false);
  const heatmapQuery = useQuery({queryKey: ["risk", "heatmap", project?.id], queryFn: () => api.heatmap()});
  const graphQuery = useQuery({queryKey: ["risk", "dependency-graph", project?.id], queryFn: () => api.dependency_graph()});
  const hndlQuery = useQuery({
    queryKey: ["risk", "hndl", project?.id, review],
    queryFn: async () => (await api.hndl({needs_context: String(review), limit: 500})).items,
  });
  const certsQuery = useQuery({queryKey: ["risk", "certificates", project?.id], queryFn: async () => (await api.certificates()).items});
  const algosQuery = useQuery({queryKey: ["risk", "algorithm-inventory", project?.id], queryFn: () => api.algorithm_inventory()});

  return (
    <Page
      title="Risk & Cryptographic Posture"
      subtitle="Interactive threat models, Mosca inequality timelines, and blast-radius dependency graphs."
      breadcrumbs={[
        { label: "Overview", href: "/" },
        { label: "Risk Visualisation" },
      ]}
    >
      {/* Tab Navigation (§4.7b, 10.14) */}
      <nav className="vis-tab-bar" aria-label="Risk Visualisation Views">
        {TABS.map((tab) => (
          <button
            key={tab.id}
            className={`vis-tab-btn ${currentTab === tab.id ? "active" : ""}`}
            onClick={() => handleTabChange(tab.id)}
            aria-selected={currentTab === tab.id}
            role="tab"
          >
            <span className="vis-tab-label">{tab.label}</span>
            <span className="vis-tab-badge">{tab.badge}</span>
          </button>
        ))}
      </nav>

      {/* Tab Content */}
      <div className="vis-tab-content">
        {currentTab === "timeline" && timelineQuery.isError && <ErrorState error={timelineQuery.error} retry={() => void timelineQuery.refetch()} />}
        {currentTab === "timeline" && !timelineQuery.isError && (
          <MoscaTimeline
            data={timelineQuery.data ?? []}
            loading={timelineQuery.isPending}
          />
        )}

        {currentTab === "heatmap" && heatmapQuery.isError && <ErrorState error={heatmapQuery.error} retry={() => void heatmapQuery.refetch()} />}
        {currentTab === "heatmap" && !heatmapQuery.isError && (
          <RiskHeatmap
            data={heatmapQuery.data ?? { cells: [], total: 0 }}
            loading={heatmapQuery.isPending}
          />
        )}

        {currentTab === "graph" && graphQuery.isError && <ErrorState error={graphQuery.error} retry={() => void graphQuery.refetch()} />}
        {currentTab === "graph" && !graphQuery.isError && (
          <DependencyGraph
            data={graphQuery.data ?? { nodes: [], edges: [] }}
            loading={graphQuery.isPending}
          />
        )}

        {currentTab === "hndl" && <label><input type="checkbox" checked={review} onChange={e => setReview(e.target.checked)} /> Review missing purpose or confidentiality context</label>}
        {currentTab === "hndl" && hndlQuery.isError && <ErrorState error={hndlQuery.error} retry={() => void hndlQuery.refetch()} />}
        {currentTab === "hndl" && !hndlQuery.isError && (
          <HndlView review={review}
            items={hndlQuery.data ?? []}
            loading={hndlQuery.isPending}
          />
        )}

        {currentTab === "certs" && certsQuery.isError && <ErrorState error={certsQuery.error} retry={() => void certsQuery.refetch()} />}
        {currentTab === "certs" && !certsQuery.isError && (
          <CertLifecycle
            certificates={certsQuery.data ?? []}
            loading={certsQuery.isPending}
          />
        )}

        {currentTab === "algorithms" && algosQuery.isError && <ErrorState error={algosQuery.error} retry={() => void algosQuery.refetch()} />}
        {currentTab === "algorithms" && !algosQuery.isError && (
          <AlgorithmInventory
            data={algosQuery.data ?? []}
            loading={algosQuery.isPending}
          />
        )}
      </div>
    </Page>
  );
}
