import { useEffect, useRef } from "react";
import * as echarts from "echarts";
import type { EventRow, PacketRow } from "../types";

interface TimelineChartProps {
  events: EventRow[];
  packets: PacketRow[];
  showIst: boolean;
}

export function TimelineChart({ events, packets, showIst }: TimelineChartProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    const chart = echarts.init(el);

    const acceptedPoints = events.map((ev) => ({
      name: `${ev.action} (${ev.actor})`,
      value: [ev.event_ms, ev.seq],
      itemStyle: {
        color:
          ev.action === "bulk_read" ||
          ev.action === "role_change" ||
          ev.action === "lateral_move" ||
          ev.action === "iam_policy_change" ||
          ev.action === "storage_read" ||
          ev.action === "login_attempt"
            ? "#ED1B76"
            : "#1FB59C",
      },
    }));

    const quarantinedPoints = packets
      .filter((p) => p.verdict !== "accepted")
      .map((p, idx) => ({
        name: `Quarantined (${p.verdict})`,
        value: [events[events.length - 1]?.event_ms ?? p.received_at, idx + 0.5],
        itemStyle: { color: "#F59E0B" },
      }));

    chart.setOption({
      backgroundColor: "transparent",
      tooltip: {
        trigger: "item",
        backgroundColor: "#1A1A20",
        borderColor: "#2A2A35",
        textStyle: { color: "#F4EFE8", fontSize: 12 },
        formatter: (params: { name: string; value: [number, number] }) => {
          const d = new Date(params.value[0]);
          const t = showIst
            ? new Intl.DateTimeFormat("en-GB", {
                timeZone: "Asia/Kolkata",
                hour: "2-digit",
                minute: "2-digit",
                second: "2-digit",
              }).format(d) + " IST"
            : d.toISOString().slice(11, 19) + " UTC";
          return `${params.name}<br/>${t} • seq ${params.value[1]}`;
        },
      },
      grid: { top: 20, right: 18, bottom: 26, left: 40 },
      xAxis: {
        type: "time",
        axisLine: { lineStyle: { color: "#2A2A35" } },
        axisLabel: {
          color: "#A6A0A8",
          fontSize: 10,
          formatter: (val: number) => {
            const d = new Date(val);
            if (showIst) {
              return new Intl.DateTimeFormat("en-GB", {
                timeZone: "Asia/Kolkata",
                hour: "2-digit",
                minute: "2-digit",
                hour12: false,
              }).format(d);
            }
            return d.toISOString().slice(11, 16) + "Z";
          },
        },
      },
      yAxis: {
        type: "value",
        name: "Seq",
        nameTextStyle: { color: "#A6A0A8", fontSize: 10 },
        splitLine: { lineStyle: { color: "#1E1E26" } },
        axisLabel: { color: "#A6A0A8", fontSize: 10 },
      },
      series: [
        {
          name: "Verified Events",
          type: "scatter",
          symbolSize: 10,
          data: acceptedPoints,
        },
        {
          name: "Quarantined",
          type: "scatter",
          symbol: "triangle",
          symbolSize: 11,
          data: quarantinedPoints,
        },
      ],
    });

    const onResize = () => chart.resize();
    window.addEventListener("resize", onResize);
    return () => {
      window.removeEventListener("resize", onResize);
      chart.dispose();
    };
  }, [events, packets, showIst]);

  return (
    <div
      ref={containerRef}
      style={{ width: "100%", height: 155 }}
      aria-label="Timeline of verified and quarantined telemetry"
    />
  );
}
