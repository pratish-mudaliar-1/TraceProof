import { useMemo, useRef } from "react";
import {
  Background,
  Controls,
  MarkerType,
  ReactFlow,
  type Edge,
  type Node,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import type {
  GraphEdgeData,
  GraphNodeData,
  GraphSelection,
  IncidentRow,
} from "../types";

interface IncidentGraphProps {
  nodes: GraphNodeData[];
  edges: GraphEdgeData[];
  selectedEventId: number | null;
  selection?: GraphSelection | null;
  incidentStatus?: IncidentRow["status"];
  onSelectEvent?: (eventId: number) => void;
  onSelectGraphItem?: (selection: GraphSelection) => void;
  height?: number;
}

export function IncidentGraph({
  nodes,
  edges,
  selectedEventId,
  selection = null,
  incidentStatus = "open",
  onSelectEvent,
  onSelectGraphItem,
  height = 360,
}: IncidentGraphProps) {
  const isReviewedAndApproved =
    incidentStatus === "contained" ||
    incidentStatus === "monitoring" ||
    incidentStatus === "resolved" ||
    incidentStatus === "dismissed";

  const computed = useMemo(() => {
    const colOrder: Record<string, number> = {
      actor: 0,
      session: 1,
      event: 2,
      gap: 3,
      asset: 4,
      host: 4,
    };
    const grouped: Record<number, GraphNodeData[]> = {};
    for (const n of nodes) {
      const col = colOrder[n.kind] ?? 2;
      grouped[col] = grouped[col] || [];
      grouped[col].push(n);
    }

    const errorNodeIds = new Set<string>();
    for (const n of nodes) {
      if (n.kind === "gap" || Boolean(n.stage) || Boolean(n.in_chain)) {
        errorNodeIds.add(n.id);
      }
    }
    const affectedTargetIds = new Set<string>();
    for (const e of edges) {
      if (errorNodeIds.has(e.source) && (e.kind === "targets" || e.kind === "stage_link")) {
        affectedTargetIds.add(e.target);
      }
      if (errorNodeIds.has(e.target) && (e.kind === "session_event" || e.kind === "owns_session")) {
        affectedTargetIds.add(e.source);
      }
    }

    const rfNodes: Node[] = [];
    Object.entries(grouped).forEach(([colStr, list]) => {
      const col = Number(colStr);
      list.forEach((n, rowIdx) => {
        const isSelected =
          (selection?.kind === "node" && selection.node.id === n.id) ||
          (selection?.kind !== "edge" && n.event_id != null && n.event_id === selectedEventId);
        const isGap = n.kind === "gap";
        const isChainOrStage = Boolean(n.stage) || Boolean(n.in_chain);
        const isAffected = isChainOrStage || affectedTargetIds.has(n.id);

        const showRed = isGap || (isAffected && !isReviewedAndApproved);
        const showTeal = !isGap && isAffected && isReviewedAndApproved;

        const borderColor = isSelected
          ? "#F59E0B"
          : showRed
            ? "#ED1B76"
            : showTeal
              ? "#1FB59C"
              : "#383846";

        const bgColor = isSelected
          ? "rgba(245,158,11,0.14)"
          : showRed
            ? "rgba(237,27,118,0.16)"
            : showTeal
              ? "rgba(31,181,156,0.10)"
              : "#1A1A20";

        const tagColor = isSelected
          ? "#fbbf24"
          : showRed
            ? "#ff77b3"
            : showTeal
              ? "#4be0c6"
              : "#a6a0a8";

        rfNodes.push({
          id: n.id,
          position: { x: col * 210 + 16, y: rowIdx * 82 + 20 },
          data: {
            label: (
              <div style={{ textAlign: "left" }}>
                <div
                  style={{
                    fontSize: 10,
                    textTransform: "uppercase",
                    color: tagColor,
                    fontWeight: 700,
                  }}
                >
                  {n.kind}
                  {n.seq ? ` #${n.seq}` : ""}
                  {showRed && !isGap && isChainOrStage ? " • UNCONTAINED" : ""}
                </div>
                <div style={{ fontSize: 12, fontWeight: 600, color: "#F4EFE8" }}>
                  {n.label}
                </div>
              </div>
            ),
          },
          style: {
            background: bgColor,
            border: `${isSelected ? 2.5 : 1.5}px ${isGap ? "dashed" : "solid"} ${borderColor}`,
            borderRadius: 8,
            padding: "6px 10px",
            minWidth: 165,
            cursor: "pointer",
          },
        });
      });
    });

    const rfEdges: Edge[] = edges.map((e, idx) => {
      const isStageLink = e.kind === "stage_link";
      const isGapLink = e.kind === "gap_link";
      const isSelectedEdge =
        selection?.kind === "edge" &&
        selection.edge.source === e.source &&
        selection.edge.target === e.target &&
        selection.edge.kind === e.kind;
      const touchesError =
        isStageLink ||
        isGapLink ||
        (e.kind === "targets" && errorNodeIds.has(e.source)) ||
        (e.kind === "session_event" && errorNodeIds.has(e.target));

      const edgeRed = isGapLink || (touchesError && !isReviewedAndApproved);
      const edgeTeal = !isGapLink && touchesError && isReviewedAndApproved;
      const strokeColor = isSelectedEdge
        ? "#F59E0B"
        : edgeRed
          ? "#ED1B76"
          : edgeTeal
            ? "#1FB59C"
            : "#4b5563";

      return {
        id: `e-${idx}-${e.source}-${e.target}`,
        source: e.source,
        target: e.target,
        label: e.label,
        animated: isStageLink || edgeRed || isSelectedEdge,
        interactionWidth: 20,
        markerEnd: {
          type: MarkerType.ArrowClosed,
          color: strokeColor,
        },
        style: {
          stroke: strokeColor,
          strokeWidth: isSelectedEdge ? 3.2 : isStageLink || edgeRed ? 2.2 : 1.4,
          strokeDasharray: isGapLink ? "5 4" : undefined,
          cursor: "pointer",
        },
        labelStyle: {
          fill: isSelectedEdge ? "#fbbf24" : edgeRed ? "#ff99c8" : "#F4EFE8",
          fontSize: 10,
          fontWeight: 600,
          cursor: "pointer",
        },
        labelBgStyle: { fill: "#131318", fillOpacity: 0.9 },
      };
    });

    return { flowNodes: rfNodes, flowEdges: rfEdges };
  }, [nodes, edges, selectedEventId, selection, isReviewedAndApproved]);

  // The workspace polls the snapshot every 2 seconds, so `nodes` and `edges` are new
  // arrays with the same content on every poll. React Flow resets its node measurements
  // whenever it receives new node objects, which can leave the graph hidden. Reuse the
  // previous node and edge objects while the graph content is unchanged.
  const signature = useMemo(
    () => JSON.stringify([nodes, edges, selectedEventId, selection, isReviewedAndApproved]),
    [nodes, edges, selectedEventId, selection, isReviewedAndApproved]
  );
  const stableRef = useRef<{ signature: string; flowNodes: Node[]; flowEdges: Edge[] }>({
    signature: "",
    flowNodes: [],
    flowEdges: [],
  });
  if (stableRef.current.signature !== signature) {
    stableRef.current = {
      signature,
      flowNodes: computed.flowNodes,
      flowEdges: computed.flowEdges,
    };
  }
  const { flowNodes, flowEdges } = stableRef.current;

  if (nodes.length === 0) {
    return (
      <div
        className="panel"
        style={{
          height,
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
          color: "var(--muted)",
        }}
      >
        No correlated episode graph yet. Advance or step simulation events.
      </div>
    );
  }

  return (
    <div
      style={{
        height,
        width: "100%",
        background: "#0B0B0D",
        borderRadius: 8,
        border: "1px solid var(--border)",
      }}
      data-testid="incident-graph"
      data-approved={String(isReviewedAndApproved)}
    >
      <ReactFlow
        nodes={flowNodes}
        edges={flowEdges}
        fitView
        onNodeClick={(_evt, node) => {
          const found = nodes.find((n) => n.id === node.id);
          if (!found) return;
          if (onSelectGraphItem) {
            onSelectGraphItem({ kind: "node", node: found });
          }
          if (found.event_id && onSelectEvent) {
            onSelectEvent(found.event_id);
          }
        }}
        onEdgeClick={(_evt, rfEdge) => {
          const foundEdge = edges.find(
            (e, idx) => `e-${idx}-${e.source}-${e.target}` === rfEdge.id
          );
          if (foundEdge && onSelectGraphItem) {
            onSelectGraphItem({ kind: "edge", edge: foundEdge });
          }
        }}
        proOptions={{ hideAttribution: true }}
      >
        <Background color="#252530" gap={18} />
        <Controls />
      </ReactFlow>
    </div>
  );
}
