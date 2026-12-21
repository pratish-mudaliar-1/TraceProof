import { useMemo } from "react";
import {
  Background,
  Controls,
  MarkerType,
  ReactFlow,
  type Edge,
  type Node,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import type { GraphEdgeData, GraphNodeData } from "../types";

interface IncidentGraphProps {
  nodes: GraphNodeData[];
  edges: GraphEdgeData[];
  selectedEventId: number | null;
  onSelectEvent?: (eventId: number) => void;
  height?: number;
}

export function IncidentGraph({
  nodes,
  edges,
  selectedEventId,
  onSelectEvent,
  height = 360,
}: IncidentGraphProps) {
  const { flowNodes, flowEdges } = useMemo(() => {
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

    const rfNodes: Node[] = [];
    Object.entries(grouped).forEach(([colStr, list]) => {
      const col = Number(colStr);
      list.forEach((n, rowIdx) => {
        const isSelected = n.event_id != null && n.event_id === selectedEventId;
        const isGap = n.kind === "gap";
        const isChain = Boolean(n.in_chain);
        const borderColor = isGap
          ? "#ED1B76"
          : isSelected
            ? "#F59E0B"
            : isChain
              ? "#1FB59C"
              : "#383846";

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
                    color: isGap ? "#ff77b3" : isChain ? "#4be0c6" : "#a6a0a8",
                    fontWeight: 700,
                  }}
                >
                  {n.kind}
                  {n.seq ? ` #${n.seq}` : ""}
                </div>
                <div style={{ fontSize: 12, fontWeight: 600, color: "#F4EFE8" }}>
                  {n.label}
                </div>
              </div>
            ),
          },
          style: {
            background: isGap ? "rgba(237,27,118,0.12)" : "#1A1A20",
            border: `${isSelected ? 2 : 1.5}px ${isGap ? "dashed" : "solid"} ${borderColor}`,
            borderRadius: 8,
            padding: "6px 10px",
            minWidth: 165,
            cursor: n.event_id ? "pointer" : "default",
          },
        });
      });
    });

    const rfEdges: Edge[] = edges.map((e, idx) => {
      const isStageLink = e.kind === "stage_link";
      const isGapLink = e.kind === "gap_link";
      return {
        id: `e-${idx}-${e.source}-${e.target}`,
        source: e.source,
        target: e.target,
        label: e.label,
        animated: isStageLink,
        markerEnd: {
          type: MarkerType.ArrowClosed,
          color: isGapLink ? "#ED1B76" : isStageLink ? "#1FB59C" : "#6b7280",
        },
        style: {
          stroke: isGapLink ? "#ED1B76" : isStageLink ? "#1FB59C" : "#4b5563",
          strokeWidth: isStageLink ? 2.2 : 1.2,
          strokeDasharray: isGapLink ? "5 4" : undefined,
        },
        labelStyle: { fill: "#F4EFE8", fontSize: 10, fontWeight: 600 },
        labelBgStyle: { fill: "#131318", fillOpacity: 0.9 },
      };
    });

    return { flowNodes: rfNodes, flowEdges: rfEdges };
  }, [nodes, edges, selectedEventId]);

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
    >
      <ReactFlow
        nodes={flowNodes}
        edges={flowEdges}
        fitView
        onNodeClick={(_evt, node) => {
          const found = nodes.find((n) => n.id === node.id);
          if (found?.event_id && onSelectEvent) {
            onSelectEvent(found.event_id);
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
