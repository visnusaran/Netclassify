import { useState } from 'react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import type { StatisticsResponse } from '../../../shared/types';
import { formatBytes } from '../../lib/api';
import { PROTOCOL_CHART_COLORS } from '../../lib/protocolStyle';

interface StatisticsViewProps {
  stats: StatisticsResponse | null;
  interval: number;
  onChangeInterval: (sec: number) => void;
  darkMode: boolean;
  onFilterPackets: (expr: string) => void;
}

export function StatisticsView({
  stats,
  interval,
  onChangeInterval,
  darkMode,
  onFilterPackets,
}: StatisticsViewProps) {
  const [tab, setTab] = useState<'protocols' | 'tcp' | 'udp'>('protocols');
  const axisColor = darkMode ? '#9AA0A6' : '#70757A';
  const gridColor = darkMode ? '#2E333A' : '#E6E8EB';
  const tooltipStyle = {
    backgroundColor: darkMode ? '#202328' : '#FFFFFF',
    border: `1px solid ${darkMode ? '#383D43' : '#DADCE0'}`,
    fontSize: '12px',
    color: darkMode ? '#E6E8EB' : '#202124',
    borderRadius: '2px',
  };

  const tcp = stats?.tcpAnalysis;
  const udp = stats?.udpAnalysis;

  return (
    <div className="p-3 space-y-3 overflow-y-auto h-full">
      <div className="pb-2 border-b border-[#DADCE0] dark:border-[#383D43] flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-[15px] font-semibold text-[#202124] dark:text-[#E6E8EB]">
            Protocol Statistics &amp; TCP/UDP Analysis
          </h1>
          <p className="text-[12px] text-[#70757A] dark:text-[#9AA0A6]">
            Metrics calculated directly from active captured packet records.
          </p>
        </div>

        <div className="flex items-center gap-3">
          {/* Sub-view Tabs */}
          <div className="flex items-center border border-[#DADCE0] dark:border-[#383D43] bg-[#F4F5F6] dark:bg-[#17191C] rounded-sm p-0.5 text-[11.5px]">
            {[
              { id: 'protocols', label: 'All Protocols' },
              { id: 'tcp', label: 'TCP Analysis' },
              { id: 'udp', label: 'UDP Analysis' },
            ].map((t) => (
              <button
                key={t.id}
                type="button"
                onClick={() => setTab(t.id as 'protocols' | 'tcp' | 'udp')}
                className={`px-2.5 py-1 rounded-xs cursor-pointer transition-colors ${
                  tab === t.id
                    ? 'bg-[#FFFFFF] dark:bg-[#202328] text-[#1D5CA4] dark:text-[#7AB3F0] font-semibold'
                    : 'text-[#70757A] dark:text-[#9AA0A6] hover:text-[#202124] dark:hover:text-[#E6E8EB]'
                }`}
              >
                {t.label}
              </button>
            ))}
          </div>

          <label className="flex items-center gap-1.5 text-[11.5px] text-[#70757A] dark:text-[#9AA0A6]">
            <span>Interval</span>
            <select
              value={interval}
              onChange={(e) => onChangeInterval(Number(e.target.value))}
              className="h-7 px-2 font-mono text-[11.5px] bg-[#FFFFFF] dark:bg-[#202328] border border-[#DADCE0] dark:border-[#383D43] text-[#202124] dark:text-[#E6E8EB] rounded-sm"
            >
              <option value={1}>1s</option>
              <option value={2}>2s</option>
              <option value={5}>5s</option>
              <option value={10}>10s</option>
            </select>
          </label>
        </div>
      </div>

      {tab === 'protocols' && (
        <>
          {/* Protocol Breakdown Table */}
          <section className="bg-[#FFFFFF] dark:bg-[#202328] border border-[#DADCE0] dark:border-[#383D43]">
            <div className="h-7 px-3 border-b border-[#DADCE0] dark:border-[#383D43] bg-[#F4F5F6] dark:bg-[#1A1D21] flex items-center justify-between text-[11.5px] font-semibold">
              <span>Protocol-wise Distribution</span>
              <span className="font-mono font-normal text-[#70757A] dark:text-[#9AA0A6] tabular-nums">
                {stats?.packetsPerSecond ?? 0} pkt/s · {formatBytes(stats?.bytesPerSecond ?? 0)}/s
              </span>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-[12px]">
                <thead>
                  <tr className="border-b border-[#DADCE0] dark:border-[#383D43] text-left text-[11px] text-[#70757A] dark:text-[#9AA0A6]">
                    <th className="py-1.5 px-3">Protocol</th>
                    <th className="py-1.5 px-3 text-right">Packets</th>
                    <th className="py-1.5 px-3 text-right">Packet %</th>
                    <th className="py-1.5 px-3 text-right">Bytes</th>
                    <th className="py-1.5 px-3 text-right">Byte %</th>
                    <th className="py-1.5 px-3 w-48">Distribution</th>
                    <th className="py-1.5 px-3 text-right">Inspect</th>
                  </tr>
                </thead>
                <tbody className="font-mono divide-y divide-[#DADCE0]/60 dark:divide-[#383D43]/60 tabular-nums">
                  {(stats?.protocolDistribution ?? []).map((p) => (
                    <tr key={p.protocol} className="hover:bg-[#F4F5F6] dark:hover:bg-[#2A2E35]">
                      <td className="py-1.5 px-3 font-semibold">{p.protocol}</td>
                      <td className="py-1.5 px-3 text-right">{p.count.toLocaleString()}</td>
                      <td className="py-1.5 px-3 text-right">{p.percentage.toFixed(1)}%</td>
                      <td className="py-1.5 px-3 text-right">{formatBytes(p.bytes)}</td>
                      <td className="py-1.5 px-3 text-right">{p.bytePercentage.toFixed(1)}%</td>
                      <td className="py-1.5 px-3">
                        <div className="h-2.5 bg-[#E6E8EB] dark:bg-[#2E333A] w-full">
                          <div
                            className="h-full"
                            style={{
                              width: `${Math.max(2, p.percentage)}%`,
                              backgroundColor: PROTOCOL_CHART_COLORS[p.protocol] ?? '#9AA0A6',
                            }}
                          />
                        </div>
                      </td>
                      <td className="py-1.5 px-3 text-right font-sans">
                        <button
                          type="button"
                          onClick={() => onFilterPackets(p.protocol.toLowerCase())}
                          className="text-[11.5px] text-[#1D5CA4] dark:text-[#7AB3F0] hover:underline cursor-pointer"
                        >
                          Filter
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          {/* Traffic Over Time */}
          <section className="bg-[#FFFFFF] dark:bg-[#202328] border border-[#DADCE0] dark:border-[#383D43]">
            <div className="h-7 px-3 border-b border-[#DADCE0] dark:border-[#383D43] bg-[#F4F5F6] dark:bg-[#1A1D21] flex items-center text-[11.5px] font-semibold">
              Traffic Over Time ({interval}s buckets — TCP, UDP, HTTP, TLS, DNS)
            </div>
            <div className="h-[230px] p-2">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={stats?.timeSeries ?? []} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke={gridColor} />
                  <XAxis dataKey="time" tick={{ fill: axisColor, fontSize: 10 }} />
                  <YAxis tick={{ fill: axisColor, fontSize: 10 }} />
                  <Tooltip contentStyle={tooltipStyle} />
                  <Area type="monotone" dataKey="tcp" stackId="1" stroke="#2B6CB0" fill="#2B6CB0" fillOpacity={0.35} isAnimationActive={false} />
                  <Area type="monotone" dataKey="udp" stackId="1" stroke="#2F855A" fill="#2F855A" fillOpacity={0.35} isAnimationActive={false} />
                  <Area type="monotone" dataKey="http" stackId="1" stroke="#C05621" fill="#C05621" fillOpacity={0.45} isAnimationActive={false} />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          </section>

          {/* Top IPs & Ports Grid */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
            {[
              { title: 'Top Source IP Addresses', rows: stats?.topSourceIps ?? [], filterPrefix: 'ip.src == ' },
              { title: 'Top Destination IP Addresses', rows: stats?.topDestinationIps ?? [], filterPrefix: 'ip.dst == ' },
              { title: 'Top Source Ports', rows: stats?.topSourcePorts ?? [], isPort: 'src' },
              { title: 'Top Destination Ports', rows: stats?.topDestinationPorts ?? [], isPort: 'dst' },
            ].map((panel) => (
              <section key={panel.title} className="bg-[#FFFFFF] dark:bg-[#202328] border border-[#DADCE0] dark:border-[#383D43]">
                <div className="h-7 px-3 border-b border-[#DADCE0] dark:border-[#383D43] bg-[#F4F5F6] dark:bg-[#1A1D21] flex items-center text-[11.5px] font-semibold">
                  {panel.title}
                </div>
                <table className="w-full border-collapse text-[11.5px] font-mono tabular-nums">
                  <thead>
                    <tr className="border-b border-[#DADCE0] dark:border-[#383D43] text-left font-sans text-[#70757A] dark:text-[#9AA0A6]">
                      <th className="py-1 px-3">Value</th>
                      <th className="py-1 px-3 text-right">Packets</th>
                      <th className="py-1 px-3 text-right">Bytes</th>
                      <th className="py-1 px-3 text-right">Share</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#DADCE0]/50 dark:divide-[#383D43]/50">
                    {panel.rows.map((r) => (
                      <tr
                        key={r.key}
                        onClick={() => {
                          if (panel.filterPrefix) {
                            onFilterPackets(`${panel.filterPrefix}${r.key}`);
                          } else if (panel.isPort) {
                            const [port, proto] = r.key.split('/');
                            const pLower = proto?.toLowerCase();
                            if (pLower === 'tcp' || pLower === 'udp') {
                              onFilterPackets(`${pLower}.${panel.isPort}port == ${port}`);
                            }
                          }
                        }}
                        className="hover:bg-[#DCEBFA] dark:hover:bg-[#263A50] cursor-pointer"
                      >
                        <td className="py-1 px-3 text-[#1D5CA4] dark:text-[#7AB3F0]">{r.key}</td>
                        <td className="py-1 px-3 text-right">{r.packets}</td>
                        <td className="py-1 px-3 text-right">{formatBytes(r.bytes)}</td>
                        <td className="py-1 px-3 text-right">{r.percentage}%</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </section>
            ))}
          </div>
        </>
      )}

      {tab === 'tcp' && (
        <div className="space-y-3">
          <div className="grid grid-cols-2 sm:grid-cols-4 border border-[#DADCE0] dark:border-[#383D43] bg-[#FFFFFF] dark:bg-[#202328]">
            {[
              { label: 'Total TCP Packets', val: tcp?.totalPackets ?? 0, filter: 'tcp' },
              { label: 'TCP Connections', val: tcp?.connectionCount ?? 0 },
              { label: 'SYN Packets', val: tcp?.synCount ?? 0, filter: 'tcp.flags.syn == 1' },
              { label: 'ACK Packets', val: tcp?.ackCount ?? 0, filter: 'tcp.flags.ack == 1' },
              { label: 'FIN Packets', val: tcp?.finCount ?? 0, filter: 'tcp.flags.fin == 1' },
              { label: 'RST Packets', val: tcp?.rstCount ?? 0, filter: 'tcp.flags.rst == 1' },
              { label: 'Retransmissions', val: tcp?.retransmissionCount ?? 0 },
              { label: 'TCP Volume', val: formatBytes(tcp?.totalBytes ?? 0) },
            ].map((m) => (
              <div key={m.label} className="px-3 py-2 border-r border-b border-[#DADCE0] dark:border-[#383D43]">
                <div className="text-[11px] text-[#70757A] dark:text-[#9AA0A6]">{m.label}</div>
                {m.filter ? (
                  <button
                    type="button"
                    onClick={() => onFilterPackets(m.filter)}
                    className="font-mono text-[15px] font-semibold tabular-nums text-[#1D5CA4] dark:text-[#7AB3F0] hover:underline cursor-pointer"
                  >
                    {m.val}
                  </button>
                ) : (
                  <div className="font-mono text-[15px] font-semibold tabular-nums">{m.val}</div>
                )}
              </div>
            ))}
          </div>

          <section className="bg-[#FFFFFF] dark:bg-[#202328] border border-[#DADCE0] dark:border-[#383D43]">
            <div className="h-7 px-3 border-b border-[#DADCE0] dark:border-[#383D43] bg-[#F4F5F6] dark:bg-[#1A1D21] flex items-center justify-between text-[11.5px] font-semibold">
              <span>TCP Control Flags Distribution</span>
              <button
                type="button"
                onClick={() => onFilterPackets('tcp')}
                className="font-normal text-[#1D5CA4] dark:text-[#7AB3F0] hover:underline cursor-pointer"
              >
                Open TCP packet table
              </button>
            </div>
            <div className="h-[240px] p-2">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={[
                    { flag: 'SYN', count: tcp?.synCount ?? 0 },
                    { flag: 'ACK', count: tcp?.ackCount ?? 0 },
                    { flag: 'PSH', count: tcp?.pshCount ?? 0 },
                    { flag: 'FIN', count: tcp?.finCount ?? 0 },
                    { flag: 'RST', count: tcp?.rstCount ?? 0 },
                    { flag: 'Retrans', count: tcp?.retransmissionCount ?? 0 },
                  ]}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke={gridColor} />
                  <XAxis dataKey="flag" tick={{ fill: axisColor, fontSize: 11 }} />
                  <YAxis tick={{ fill: axisColor, fontSize: 10 }} />
                  <Tooltip contentStyle={tooltipStyle} />
                  <Bar dataKey="count" name="Packets" fill="#2B6CB0" isAnimationActive={false} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </section>
        </div>
      )}

      {tab === 'udp' && (
        <div className="space-y-3">
          <div className="grid grid-cols-2 sm:grid-cols-4 border border-[#DADCE0] dark:border-[#383D43] bg-[#FFFFFF] dark:bg-[#202328]">
            {[
              { label: 'Total UDP Packets', val: udp?.totalPackets ?? 0, filter: 'udp' },
              { label: 'UDP Flows', val: udp?.flowCount ?? 0 },
              { label: 'UDP Traffic Volume', val: formatBytes(udp?.totalBytes ?? 0) },
              { label: 'Avg Packet Length', val: `${udp?.avgPacketLength ?? 0} B` },
            ].map((m) => (
              <div key={m.label} className="px-3 py-2 border-r border-[#DADCE0] dark:border-[#383D43] last:border-r-0">
                <div className="text-[11px] text-[#70757A] dark:text-[#9AA0A6]">{m.label}</div>
                {m.filter ? (
                  <button
                    type="button"
                    onClick={() => onFilterPackets(m.filter)}
                    className="font-mono text-[15px] font-semibold tabular-nums text-[#1E6B3A] dark:text-[#74C690] hover:underline cursor-pointer"
                  >
                    {m.val}
                  </button>
                ) : (
                  <div className="font-mono text-[15px] font-semibold tabular-nums">{m.val}</div>
                )}
              </div>
            ))}
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
            <section className="bg-[#FFFFFF] dark:bg-[#202328] border border-[#DADCE0] dark:border-[#383D43]">
              <div className="h-7 px-3 border-b border-[#DADCE0] dark:border-[#383D43] bg-[#F4F5F6] dark:bg-[#1A1D21] flex items-center text-[11.5px] font-semibold">
                Top UDP Endpoints
              </div>
              <table className="w-full border-collapse text-[12px] font-mono tabular-nums">
                <thead>
                  <tr className="border-b border-[#DADCE0] dark:border-[#383D43] text-left font-sans text-[11px] text-[#70757A] dark:text-[#9AA0A6]">
                    <th className="py-1.5 px-3">IP Address</th>
                    <th className="py-1.5 px-3 text-right">Packets</th>
                    <th className="py-1.5 px-3 text-right">Volume</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#DADCE0]/50 dark:divide-[#383D43]/50">
                  {(udp?.topEndpoints ?? []).map((ep) => (
                    <tr
                      key={ep.key}
                      onClick={() => onFilterPackets(`udp && ip.addr == ${ep.key}`)}
                      className="hover:bg-[#EDF7F0] dark:hover:bg-[#1C2A22] cursor-pointer"
                    >
                      <td className="py-1.5 px-3 text-[#1E6B3A] dark:text-[#74C690]">{ep.key}</td>
                      <td className="py-1.5 px-3 text-right">{ep.packets}</td>
                      <td className="py-1.5 px-3 text-right">{formatBytes(ep.bytes)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </section>

            <section className="bg-[#FFFFFF] dark:bg-[#202328] border border-[#DADCE0] dark:border-[#383D43]">
              <div className="h-7 px-3 border-b border-[#DADCE0] dark:border-[#383D43] bg-[#F4F5F6] dark:bg-[#1A1D21] flex items-center text-[11.5px] font-semibold">
                Top UDP Destination Ports
              </div>
              <table className="w-full border-collapse text-[12px] font-mono tabular-nums">
                <thead>
                  <tr className="border-b border-[#DADCE0] dark:border-[#383D43] text-left font-sans text-[11px] text-[#70757A] dark:text-[#9AA0A6]">
                    <th className="py-1.5 px-3">Port</th>
                    <th className="py-1.5 px-3 text-right">Packets</th>
                    <th className="py-1.5 px-3 text-right">Volume</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#DADCE0]/50 dark:divide-[#383D43]/50">
                  {(udp?.topPorts ?? []).map((pt) => (
                    <tr
                      key={pt.key}
                      onClick={() => onFilterPackets(`udp && udp.port == ${pt.key}`)}
                      className="hover:bg-[#EDF7F0] dark:hover:bg-[#1C2A22] cursor-pointer"
                    >
                      <td className="py-1.5 px-3 text-[#1E6B3A] dark:text-[#74C690]">{pt.key}</td>
                      <td className="py-1.5 px-3 text-right">{pt.packets}</td>
                      <td className="py-1.5 px-3 text-right">{formatBytes(pt.bytes)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </section>
          </div>
        </div>
      )}
    </div>
  );
}
