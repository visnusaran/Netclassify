import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Line,
  LineChart,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import type { CaptureStatus, PacketSummary, StatisticsResponse } from '../../../shared/types';
import { formatBytes, formatDuration } from '../../lib/api';
import { getProtocolRowClass, getProtocolTextColor, PROTOCOL_CHART_COLORS } from '../../lib/protocolStyle';

interface OverviewViewProps {
  stats: StatisticsResponse | null;
  status: CaptureStatus | null;
  recentPackets: PacketSummary[];
  darkMode: boolean;
  onInspectPacket: (pkt: PacketSummary) => void;
  onNavigatePackets: (filter?: string) => void;
}

export function OverviewView({
  stats,
  status,
  recentPackets,
  darkMode,
  onInspectPacket,
  onNavigatePackets,
}: OverviewViewProps) {
  const axisColor = darkMode ? '#9AA0A6' : '#70757A';
  const gridColor = darkMode ? '#2E333A' : '#E6E8EB';
  const tooltipStyle = {
    backgroundColor: darkMode ? '#202328' : '#FFFFFF',
    border: `1px solid ${darkMode ? '#383D43' : '#DADCE0'}`,
    fontSize: '12px',
    color: darkMode ? '#E6E8EB' : '#202124',
    borderRadius: '2px',
  };

  const metrics = [
    { label: 'Total Packets', value: (stats?.totalPackets ?? 0).toLocaleString() },
    { label: 'Total Bytes', value: formatBytes(stats?.totalBytes ?? 0) },
    { label: 'TCP Packets', value: (stats?.tcpCount ?? 0).toLocaleString(), filter: 'tcp' },
    { label: 'UDP Packets', value: (stats?.udpCount ?? 0).toLocaleString(), filter: 'udp' },
    { label: 'HTTP Requests', value: (stats?.httpRequestCount ?? 0).toLocaleString(), filter: 'http' },
    { label: 'HTTPS/TLS Flows', value: (stats?.tlsFlowCount ?? 0).toLocaleString(), filter: 'tls' },
    { label: 'Unknown Protocol', value: (stats?.unknownCount ?? 0).toLocaleString(), filter: 'unknown' },
    {
      label: 'Capture Duration',
      value: formatDuration(status?.running ? status.elapsedSeconds : stats?.durationSeconds ?? 0),
    },
    { label: 'Incoming Traffic', value: `${formatBytes(stats?.inboundBytes ?? 0)} (${stats?.inboundPackets ?? 0})` },
    { label: 'Outgoing Traffic', value: `${formatBytes(stats?.outboundBytes ?? 0)} (${stats?.outboundPackets ?? 0})` },
  ];

  const comparisonData = [
    { name: 'TCP', packets: stats?.tcpCount ?? 0, color: PROTOCOL_CHART_COLORS.TCP },
    { name: 'UDP', packets: stats?.udpCount ?? 0, color: PROTOCOL_CHART_COLORS.UDP },
    { name: 'HTTP', packets: (stats?.httpRequestCount ?? 0) + (stats?.httpResponseCount ?? 0), color: PROTOCOL_CHART_COLORS.HTTP },
    { name: 'DNS', packets: stats?.dnsCount ?? 0, color: PROTOCOL_CHART_COLORS.DNS },
    { name: 'ICMP', packets: stats?.icmpCount ?? 0, color: PROTOCOL_CHART_COLORS.ICMP },
    { name: 'Unknown', packets: stats?.unknownCount ?? 0, color: PROTOCOL_CHART_COLORS.Unknown },
  ];

  return (
    <div className="p-3 space-y-3 overflow-y-auto h-full">
      {/* Compact Source Header */}
      <div className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-[#DADCE0] dark:border-[#383D43]">
        <div>
          <h1 className="text-[15px] font-semibold text-[#202124] dark:text-[#E6E8EB]">
            Overview
          </h1>
          <p className="text-[12px] text-[#70757A] dark:text-[#9AA0A6]">
            Active source: <span className="font-mono text-[#202124] dark:text-[#E6E8EB]">{status?.activeCaptureName || '—'}</span>
            {' · '}
            {status?.liveCaptureSupported ? 'Live Capture' : 'Sample PCAP Mode (real binary .pcap frames)'}
          </p>
        </div>
        <button
          type="button"
          onClick={() => onNavigatePackets('')}
          className="h-7 px-3 border border-[#DADCE0] dark:border-[#383D43] bg-[#FFFFFF] dark:bg-[#202328] hover:bg-[#DCEBFA] dark:hover:bg-[#263A50] text-[12px] font-medium text-[#1D5CA4] dark:text-[#7AB3F0] rounded-sm cursor-pointer"
        >
          Open Packet Inspector
        </button>
      </div>

      {/* Dense 5x2 Network Statistics Strip (flat hairline cells) */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 border border-[#DADCE0] dark:border-[#383D43] bg-[#FFFFFF] dark:bg-[#202328] divide-y sm:divide-y-0 divide-[#DADCE0] dark:divide-[#383D43]">
        {metrics.map((m, idx) => (
          <div
            key={m.label}
            className={`px-3 py-2 border-r border-b border-[#DADCE0] dark:border-[#383D43] ${
              idx >= 5 ? 'lg:border-b-0' : ''
            } ${(idx + 1) % 5 === 0 ? 'lg:border-r-0' : ''}`}
          >
            <div className="text-[11px] text-[#70757A] dark:text-[#9AA0A6] truncate">{m.label}</div>
            {m.filter !== undefined ? (
              <button
                type="button"
                onClick={() => onNavigatePackets(m.filter)}
                className="font-mono text-[15px] font-semibold tabular-nums text-[#202124] dark:text-[#E6E8EB] hover:text-[#1D5CA4] dark:hover:text-[#7AB3F0] cursor-pointer text-left"
              >
                {m.value}
              </button>
            ) : (
              <div className="font-mono text-[15px] font-semibold tabular-nums text-[#202124] dark:text-[#E6E8EB]">
                {m.value}
              </div>
            )}
          </div>
        ))}
      </div>

      {/* Charts 2x2 Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
        {/* Protocol Distribution */}
        <section className="bg-[#FFFFFF] dark:bg-[#202328] border border-[#DADCE0] dark:border-[#383D43]">
          <div className="h-7 px-3 border-b border-[#DADCE0] dark:border-[#383D43] bg-[#F4F5F6] dark:bg-[#1A1D21] flex items-center justify-between text-[11.5px] font-semibold">
            <span>Protocol Distribution</span>
            <span className="font-normal text-[#70757A] dark:text-[#9AA0A6]">Packet count share</span>
          </div>
          <div className="h-[220px] p-2 grid grid-cols-1 sm:grid-cols-2 items-center">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={stats?.protocolDistribution ?? []}
                  dataKey="count"
                  nameKey="protocol"
                  innerRadius={48}
                  outerRadius={76}
                  strokeWidth={1}
                  stroke={darkMode ? '#202328' : '#FFFFFF'}
                >
                  {(stats?.protocolDistribution ?? []).map((entry) => (
                    <Cell
                      key={entry.protocol}
                      fill={PROTOCOL_CHART_COLORS[entry.protocol] ?? '#9AA0A6'}
                    />
                  ))}
                </Pie>
                <Tooltip contentStyle={tooltipStyle} />
              </PieChart>
            </ResponsiveContainer>
            <div className="px-2 space-y-1 text-[11.5px] font-mono tabular-nums overflow-y-auto max-h-[195px]">
              {(stats?.protocolDistribution ?? []).map((p) => (
                <button
                  key={p.protocol}
                  type="button"
                  onClick={() => onNavigatePackets(p.protocol.toLowerCase())}
                  className="w-full flex items-center justify-between px-1.5 py-0.5 hover:bg-[#F4F5F6] dark:hover:bg-[#2A2E35] cursor-pointer text-left"
                >
                  <span className="flex items-center gap-2">
                    <span
                      className="w-2.5 h-2.5 inline-block shrink-0"
                      style={{ backgroundColor: PROTOCOL_CHART_COLORS[p.protocol] ?? '#9AA0A6' }}
                    />
                    <span>{p.protocol}</span>
                  </span>
                  <span className="text-[#70757A] dark:text-[#9AA0A6]">
                    {p.count} ({p.percentage}%)
                  </span>
                </button>
              ))}
            </div>
          </div>
        </section>

        {/* Packets per Second */}
        <section className="bg-[#FFFFFF] dark:bg-[#202328] border border-[#DADCE0] dark:border-[#383D43]">
          <div className="h-7 px-3 border-b border-[#DADCE0] dark:border-[#383D43] bg-[#F4F5F6] dark:bg-[#1A1D21] flex items-center justify-between text-[11.5px] font-semibold">
            <span>Packets per Second</span>
            <span className="font-mono font-normal text-[#70757A] dark:text-[#9AA0A6] tabular-nums">
              Avg {stats?.packetsPerSecond ?? 0} pkt/s
            </span>
          </div>
          <div className="h-[220px] p-2">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={stats?.timeSeries ?? []} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke={gridColor} />
                <XAxis dataKey="time" tick={{ fill: axisColor, fontSize: 10 }} />
                <YAxis tick={{ fill: axisColor, fontSize: 10 }} />
                <Tooltip contentStyle={tooltipStyle} />
                <Line
                  type="monotone"
                  dataKey="packets"
                  name="Packets"
                  stroke="#1D5CA4"
                  strokeWidth={1.8}
                  dot={{ r: 2 }}
                  isAnimationActive={false}
                />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </section>

        {/* Network Throughput */}
        <section className="bg-[#FFFFFF] dark:bg-[#202328] border border-[#DADCE0] dark:border-[#383D43]">
          <div className="h-7 px-3 border-b border-[#DADCE0] dark:border-[#383D43] bg-[#F4F5F6] dark:bg-[#1A1D21] flex items-center justify-between text-[11.5px] font-semibold">
            <span>Network Throughput (Bytes / Interval)</span>
            <span className="font-mono font-normal text-[#70757A] dark:text-[#9AA0A6] tabular-nums">
              Avg {formatBytes(stats?.bytesPerSecond ?? 0)}/s
            </span>
          </div>
          <div className="h-[220px] p-2">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={stats?.timeSeries ?? []} margin={{ top: 8, right: 12, left: 0, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke={gridColor} />
                <XAxis dataKey="time" tick={{ fill: axisColor, fontSize: 10 }} />
                <YAxis tick={{ fill: axisColor, fontSize: 10 }} />
                <Tooltip contentStyle={tooltipStyle} />
                <Area
                  type="monotone"
                  dataKey="bytes"
                  name="Bytes"
                  stroke="#2F855A"
                  fill="#2F855A"
                  fillOpacity={darkMode ? 0.22 : 0.14}
                  strokeWidth={1.8}
                  isAnimationActive={false}
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </section>

        {/* TCP / UDP / HTTP Comparison */}
        <section className="bg-[#FFFFFF] dark:bg-[#202328] border border-[#DADCE0] dark:border-[#383D43]">
          <div className="h-7 px-3 border-b border-[#DADCE0] dark:border-[#383D43] bg-[#F4F5F6] dark:bg-[#1A1D21] flex items-center justify-between text-[11.5px] font-semibold">
            <span>TCP / UDP / HTTP Comparison</span>
            <span className="font-normal text-[#70757A] dark:text-[#9AA0A6]">Classified frames</span>
          </div>
          <div className="h-[220px] p-2">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={comparisonData} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke={gridColor} />
                <XAxis dataKey="name" tick={{ fill: axisColor, fontSize: 11 }} />
                <YAxis tick={{ fill: axisColor, fontSize: 10 }} />
                <Tooltip contentStyle={tooltipStyle} />
                <Bar dataKey="packets" name="Frames" isAnimationActive={false}>
                  {comparisonData.map((d) => (
                    <Cell key={d.name} fill={d.color} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </section>
      </div>

      {/* Recent Activity Compact Table */}
      <section className="bg-[#FFFFFF] dark:bg-[#202328] border border-[#DADCE0] dark:border-[#383D43]">
        <div className="h-7 px-3 border-b border-[#DADCE0] dark:border-[#383D43] bg-[#F4F5F6] dark:bg-[#1A1D21] flex items-center justify-between text-[11.5px] font-semibold">
          <span>Recent Activity</span>
          <button
            type="button"
            onClick={() => onNavigatePackets('')}
            className="font-normal text-[#1D5CA4] dark:text-[#7AB3F0] hover:underline cursor-pointer"
          >
            View all packets
          </button>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-[12px]">
            <thead>
              <tr className="bg-[#F4F5F6]/70 dark:bg-[#1A1D21]/70 border-b border-[#DADCE0] dark:border-[#383D43] text-left text-[11px] text-[#70757A] dark:text-[#9AA0A6]">
                <th className="py-1 px-2 w-12 text-right">No.</th>
                <th className="py-1 px-2 w-28">Time</th>
                <th className="py-1 px-2 w-32">Source</th>
                <th className="py-1 px-2 w-32">Destination</th>
                <th className="py-1 px-2 w-20">Protocol</th>
                <th className="py-1 px-2 w-16 text-right">Length</th>
                <th className="py-1 px-2">Info</th>
              </tr>
            </thead>
            <tbody>
              {recentPackets.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-6 text-center text-[#70757A] dark:text-[#9AA0A6]">
                    No packets captured yet. Start a capture or open a PCAP file.
                  </td>
                </tr>
              ) : (
                recentPackets.slice(-12).reverse().map((p) => (
                  <tr
                    key={p.id}
                    onClick={() => onInspectPacket(p)}
                    className={`h-[25px] border-b border-[#DADCE0]/50 dark:border-[#383D43]/50 last:border-b-0 cursor-pointer font-mono ${getProtocolRowClass(
                      p.protocol,
                      false
                    )}`}
                  >
                    <td className="px-2 text-right tabular-nums">{p.no}</td>
                    <td className="px-2 tabular-nums">{p.timeStr}</td>
                    <td className="px-2 truncate max-w-[140px]">{p.srcIp}</td>
                    <td className="px-2 truncate max-w-[140px]">{p.dstIp}</td>
                    <td className={`px-2 font-semibold ${getProtocolTextColor(p.protocol)}`}>{p.protocol}</td>
                    <td className="px-2 text-right tabular-nums">{p.length}</td>
                    <td className="px-2 truncate max-w-[380px]">{p.info}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
