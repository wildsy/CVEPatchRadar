"use client";

import React from "react";
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  CartesianGrid,
  AreaChart,
  Area,
  Cell,
} from "recharts";
import { useTheme } from "./ThemeProvider";

interface VendorChartItem {
  vendor: string;
  label: string;
  color: string;
  total: number;
  critical: number;
  kev: number;
}

interface TrendItem {
  week: string;
  total: number;
  critical: number;
  kev: number;
}

interface SeverityItem {
  name: string;
  value: number;
  color: string;
}

export function VendorBarChart({ data }: { data: VendorChartItem[] }) {
  const { theme } = useTheme();
  const isDark = theme === "dark";
  const tickColor = isDark ? "#8A8781" : "#5E5D59";
  const gridColor = isDark ? "#262522" : "#EEECE6";
  const tooltipBg = isDark ? "#1B1B19" : "#FFFFFF";
  const tooltipBorder = isDark ? "#44433F" : "#E5E3DD";
  const tooltipFg = isDark ? "#EAE8E3" : "#1A1A19";

  return (
    <div className="h-[220px] w-full">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data} margin={{ top: 8, right: 8, left: -20, bottom: 0 }}>
          <CartesianGrid vertical={false} strokeDasharray="3 3" stroke={gridColor} />
          <XAxis
            dataKey="label"
            tick={{ fill: tickColor, fontSize: 12 }}
            axisLine={false}
            tickLine={false}
          />
          <YAxis
            tick={{ fill: tickColor, fontSize: 11 }}
            axisLine={false}
            tickLine={false}
            allowDecimals={false}
          />
          <Tooltip
            cursor={{ fill: isDark ? "rgba(255,255,255,0.03)" : "rgba(0,0,0,0.03)" }}
            contentStyle={{
              backgroundColor: tooltipBg,
              borderColor: tooltipBorder,
              borderRadius: "8px",
              color: tooltipFg,
              fontSize: "12px",
              boxShadow: "none",
            }}
          />
          <Bar
            dataKey="total"
            name="Advisories"
            radius={[4, 4, 0, 0]}
            maxBarSize={36}
            isAnimationActive={false}
          >
            {data.map((entry) => (
              <Cell
                key={entry.vendor}
                fill={isDark ? "#44433F" : "#C9C6BE"}
              />
            ))}
          </Bar>
          <Bar
            dataKey="kev"
            name="CISA KEV"
            fill={isDark ? "#8AB4F8" : "#1A73E8"}
            radius={[4, 4, 0, 0]}
            maxBarSize={24}
            isAnimationActive={false}
          />
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

export function TrendAreaChart({ data }: { data: TrendItem[] }) {
  const { theme } = useTheme();
  const isDark = theme === "dark";
  const tickColor = isDark ? "#8A8781" : "#5E5D59";
  const gridColor = isDark ? "#262522" : "#EEECE6";
  const tooltipBg = isDark ? "#1B1B19" : "#FFFFFF";
  const tooltipBorder = isDark ? "#44433F" : "#E5E3DD";
  const tooltipFg = isDark ? "#EAE8E3" : "#1A1A19";
  const primaryLine = isDark ? "#8AB4F8" : "#1A73E8";
  const criticalLine = isDark ? "#E57373" : "#C62828";

  return (
    <div className="h-[220px] w-full">
      <ResponsiveContainer width="100%" height="100%">
        <AreaChart data={data} margin={{ top: 8, right: 8, left: -20, bottom: 0 }}>
          <defs>
            <linearGradient id="pwTotalGrad" x1="0" y1="0" x2="0" y2="1">
              <stop offset="5%" stopColor={primaryLine} stopOpacity={0.22} />
              <stop offset="95%" stopColor={primaryLine} stopOpacity={0} />
            </linearGradient>
            <linearGradient id="pwCritGrad" x1="0" y1="0" x2="0" y2="1">
              <stop offset="5%" stopColor={criticalLine} stopOpacity={0.2} />
              <stop offset="95%" stopColor={criticalLine} stopOpacity={0} />
            </linearGradient>
          </defs>
          <CartesianGrid vertical={false} strokeDasharray="3 3" stroke={gridColor} />
          <XAxis
            dataKey="week"
            tick={{ fill: tickColor, fontSize: 11 }}
            axisLine={false}
            tickLine={false}
          />
          <YAxis
            tick={{ fill: tickColor, fontSize: 11 }}
            axisLine={false}
            tickLine={false}
            allowDecimals={false}
          />
          <Tooltip
            contentStyle={{
              backgroundColor: tooltipBg,
              borderColor: tooltipBorder,
              borderRadius: "8px",
              color: tooltipFg,
              fontSize: "12px",
              boxShadow: "none",
            }}
          />
          <Area
            type="monotone"
            dataKey="total"
            name="Published"
            stroke={primaryLine}
            strokeWidth={1.75}
            fill="url(#pwTotalGrad)"
            isAnimationActive={false}
          />
          <Area
            type="monotone"
            dataKey="critical"
            name="Critical"
            stroke={criticalLine}
            strokeWidth={1.75}
            fill="url(#pwCritGrad)"
            isAnimationActive={false}
          />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  );
}

export function SeverityBreakdownBar({ data }: { data: SeverityItem[] }) {
  const total = data.reduce((acc, d) => acc + d.value, 0) || 1;
  return (
    <div className="space-y-4">
      <div className="flex h-2 w-full overflow-hidden rounded-full bg-surface-elevated">
        {data.map((d) =>
          d.value > 0 ? (
            <div
              key={d.name}
              style={{
                width: `${(d.value / total) * 100}%`,
                backgroundColor: d.color,
                opacity: 0.85,
              }}
              title={`${d.name}: ${d.value}`}
            />
          ) : null
        )}
      </div>
      <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
        {data.map((d) => (
          <div key={d.name} className="border-t border-border-subtle pt-3">
            <div className="flex items-center gap-2 text-[12px] text-fg-muted">
              <span
                className="h-2 w-2 rounded-full"
                style={{ backgroundColor: d.color, opacity: 0.85 }}
                aria-hidden="true"
              />
              {d.name}
            </div>
            <div className="mt-1 font-mono text-2xl font-medium tabular-nums text-fg">
              {d.value}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
