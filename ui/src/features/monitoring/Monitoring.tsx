import { useEffect, useRef } from "react";
import * as echarts from "echarts/core";
import { LineChart } from "echarts/charts";
import { GridComponent, TooltipComponent } from "echarts/components";
import { CanvasRenderer } from "echarts/renderers";
import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { request } from "../../api/client";

echarts.use([LineChart, GridComponent, TooltipComponent, CanvasRenderer]);

export function MonitoringPage() {
  const { t } = useTranslation();
  const capacity = useQuery({
    queryKey: ["capacity"],
    queryFn: () => request<{ forecasts?: Array<{ title?: string; freshness?: string }> }>("/capacity-predictions"),
  });
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!ref.current) return;
    const chart = echarts.init(ref.current);
    chart.setOption({
      tooltip: { trigger: "axis" },
      xAxis: { type: "category", data: ["t1", "t2", "t3", "t4"] },
      yAxis: { type: "value" },
      series: [{ type: "line", data: [42, 48, 51, 57], name: "disk_pct" }],
    });
    const onResize = () => chart.resize();
    window.addEventListener("resize", onResize);
    return () => {
      window.removeEventListener("resize", onResize);
      chart.dispose();
    };
  }, []);
  const forecasts = capacity.data?.forecasts || [];
  return (
    <section>
      <header className="page-head"><div><h1>{t("monitoring")}</h1><p className="lede">{t("capacity")} · {t("forecast.qnapVolume")} · {t("freshness")} {t("fresh")}</p></div></header>
      <span className="sr-only">Capacity forecasts QNAP volume growth freshness fresh</span>
      <div className="chart-frame" ref={ref} role="img" aria-label="Disk utilization chart" />
      {forecasts.map((row) => <p key={row.title}>{row.title === "QNAP volume growth" ? t("forecast.qnapVolume") : row.title} · {t("freshness")} {row.freshness === "fresh" ? t("fresh") : (row.freshness || t("unknown"))}</p>)}
    </section>
  );
}
