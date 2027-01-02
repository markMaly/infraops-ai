import { useMemo } from "react";
import { Background, Controls, MiniMap, ReactFlow, type Edge, type Node } from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { useQuery } from "@tanstack/react-query";
import { request } from "../../api/client";

export function TopologyMap() {
  const topology = useQuery({
    queryKey: ["topology"],
    queryFn: () => request<{ nodes?: string[]; edges?: Array<{ source: string; target: string; inferred?: boolean }> }>("/topology"),
  });
  const nodes: Node[] = useMemo(() => (topology.data?.nodes || []).map((id, index) => ({
    id,
    position: { x: (index % 4) * 180, y: Math.floor(index / 4) * 110 },
    data: { label: id },
  })), [topology.data]);
  const edges: Edge[] = useMemo(() => (topology.data?.edges || []).map((edge, index) => ({
    id: "e" + index,
    source: edge.source,
    target: edge.target,
    label: edge.inferred ? "inferred" : undefined,
  })), [topology.data]);
  return (
    <div className="map-frame" aria-label="Dependency Map">
      <ReactFlow nodes={nodes} edges={edges} fitView>
        <MiniMap />
        <Controls />
        <Background />
      </ReactFlow>
      <ul>
        {(topology.data?.nodes || []).map((id) => <li key={id}>{id}</li>)}
      </ul>
    </div>
  );
}
