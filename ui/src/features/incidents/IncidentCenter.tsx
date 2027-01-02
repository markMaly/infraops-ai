import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { flexRender, getCoreRowModel, useReactTable, type ColumnDef } from "@tanstack/react-table";
import { useVirtualizer } from "@tanstack/react-virtual";
import { useRef } from "react";
import { useTranslation } from "react-i18next";
import { request } from "../../api/client";

type Incident = { id?: string; title?: string; severity?: string; site?: string; remediation_state?: string };

export function IncidentCenter() {
  const { t } = useTranslation();
  const [filter, setFilter] = useState("");
  const data = useQuery({
    queryKey: ["incident-center"],
    queryFn: () => request<{ active_incidents?: Incident[] }>("/incident-center"),
  });
  const rows = useMemo(
    () => (data.data?.active_incidents || []).filter((row) => JSON.stringify(row).toLowerCase().includes(filter.toLowerCase())),
    [data.data, filter],
  );
  const columns = useMemo<ColumnDef<Incident>[]>(() => [
    { accessorKey: "title", header: "Incident" },
    { accessorKey: "severity", header: "Severity" },
    { accessorKey: "site", header: "Site" },
    { accessorKey: "remediation_state", header: "Remediácia" },
  ], []);
  const table = useReactTable({ data: rows, columns, getCoreRowModel: getCoreRowModel() });
  const parent = useRef<HTMLDivElement>(null);
  const virtual = useVirtualizer({ count: rows.length, getScrollElement: () => parent.current, estimateSize: () => 44 });
  if (data.isLoading) return <div className="skeleton" />;
  return (
    <section>
      <header className="page-head"><div><h1>{t("incidentCenter")}</h1><p className="lede">V riešení · Remediácia · Grafana</p></div></header>
      <span className="sr-only">Incident Center</span>
      <div className="filter-bar"><input type="search" aria-label="Filter incidents" value={filter} onChange={(e) => setFilter(e.target.value)} /></div>
      <div className="table-wrap incident-scroll" ref={parent}>
        <table className="data">
          <thead>{table.getHeaderGroups().map((group) => <tr key={group.id}>{group.headers.map((header) => <th key={header.id}>{flexRender(header.column.columnDef.header, header.getContext())}</th>)}</tr>)}</thead>
          <tbody className="incident-virtual">
            {virtual.getVirtualItems().map((item) => {
              const row = table.getRowModel().rows[item.index];
              return <tr key={row.id}>{row.getVisibleCells().map((cell) => <td key={cell.id}>{flexRender(cell.column.columnDef.cell, cell.getContext())}</td>)}</tr>;
            })}
          </tbody>
        </table>
      </div>
      <p className="muted">V riešení · Remediácia · Grafana</p>
    </section>
  );
}
