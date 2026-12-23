import { Download, Printer } from 'lucide-react';
import type { CaptureStatus, PacketSummary, StatisticsResponse } from '../../../shared/types';
import { formatBytes, formatDuration } from '../../lib/api';

interface ReportsViewProps {
  stats: StatisticsResponse | null;
  status: CaptureStatus | null;
  appliedFilter: string;
  filteredPackets: PacketSummary[];
}

export function ReportsView({
  stats,
  status,
  appliedFilter,
  filteredPackets,
}: ReportsViewProps) {
  const filterParam = appliedFilter ? `?filter=${encodeURIComponent(appliedFilter)}` : '';

  return (
    <div className="p-3 space-y-3 overflow-y-auto h-full print-full">
      <div className="no-print pb-2 border-b border-[#DADCE0] dark:border-[#383D43] flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-[15px] font-semibold">Reports &amp; Export</h1>
          <p className="text-[12px] text-[#70757A] dark:text-[#9AA0A6]">
            Export full or display-filtered captures as PCAP, CSV, JSON, or printable PDF summary report.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <a
            href={`/api/export/pcap${filterParam}`}
            download
            className="h-7 px-3 flex items-center gap-1.5 border border-[#DADCE0] dark:border-[#383D43] bg-[#FFFFFF] dark:bg-[#202328] hover:bg-[#F4F5F6] dark:hover:bg-[#2A2E35] text-[12px] rounded-sm"
          >
            <Download className="w-3.5 h-3.5" />
            Export PCAP
          </a>
          <a
            href={`/api/export/csv${filterParam}`}
            download
            className="h-7 px-3 flex items-center gap-1.5 border border-[#DADCE0] dark:border-[#383D43] bg-[#FFFFFF] dark:bg-[#202328] hover:bg-[#F4F5F6] dark:hover:bg-[#2A2E35] text-[12px] rounded-sm"
          >
            <Download className="w-3.5 h-3.5" />
            Export CSV
          </a>
          <a
            href={`/api/export/json${filterParam}`}
            download
            className="h-7 px-3 flex items-center gap-1.5 border border-[#DADCE0] dark:border-[#383D43] bg-[#FFFFFF] dark:bg-[#202328] hover:bg-[#F4F5F6] dark:hover:bg-[#2A2E35] text-[12px] rounded-sm"
          >
            <Download className="w-3.5 h-3.5" />
            Export JSON
          </a>
          <button
            type="button"
            onClick={() => window.print()}
            className="h-7 px-3 flex items-center gap-1.5 bg-[#1D5CA4] hover:bg-[#174C88] text-white text-[12px] font-medium rounded-sm cursor-pointer"
          >
            <Printer className="w-3.5 h-3.5" />
            Print / Save PDF Report
          </button>
        </div>
      </div>

      {/* Structured Summary Report Document */}
      <article className="bg-[#FFFFFF] dark:bg-[#202328] border border-[#DADCE0] dark:border-[#383D43] p-5 space-y-5 max-w-5xl">
        <header className="border-b border-[#DADCE0] dark:border-[#383D43] pb-3 flex flex-wrap justify-between gap-2">
          <div>
            <h2 className="text-[18px] font-semibold">NetClassify Traffic Analysis Summary Report</h2>
            <p className="text-[12px] text-[#70757A] dark:text-[#9AA0A6]">
              Source: {status?.activeCaptureName || 'Active Capture'} · Interface: {status?.interfaceName} · Filter: {appliedFilter || 'None (All packets)'}
            </p>
          </div>
          <div className="text-[11.5px] font-mono text-[#70757A] dark:text-[#9AA0A6] text-right">
            <div>Generated: {new Date().toISOString().slice(0, 19).replace('T', ' ')} UTC</div>
            <div>Mode: {status?.liveCaptureSupported ? 'Live Capture' : 'Sample PCAP Mode'}</div>
          </div>
        </header>

        <section className="grid grid-cols-2 sm:grid-cols-4 border border-[#DADCE0] dark:border-[#383D43]">
          {[
            { label: 'Total Packets', val: (stats?.totalPackets ?? 0).toLocaleString() },
            { label: 'Total Bytes', val: formatBytes(stats?.totalBytes ?? 0) },
            { label: 'Duration', val: formatDuration(stats?.durationSeconds ?? 0) },
            { label: 'Avg Throughput', val: `${formatBytes(stats?.bytesPerSecond ?? 0)}/s` },
          ].map((item, i) => (
            <div key={item.label} className={`p-3 border-r border-[#DADCE0] dark:border-[#383D43] ${i === 3 ? 'border-r-0' : ''}`}>
              <div className="text-[11px] text-[#70757A] dark:text-[#9AA0A6]">{item.label}</div>
              <div className="font-mono text-[15px] font-semibold tabular-nums">{item.val}</div>
            </div>
          ))}
        </section>

        <section className="grid grid-cols-1 md:grid-cols-3 gap-4 text-[12px]">
          <div className="border border-[#DADCE0] dark:border-[#383D43] p-3 space-y-1">
            <h3 className="font-semibold border-b border-[#DADCE0] dark:border-[#383D43] pb-1">TCP Statistics</h3>
            <div className="flex justify-between font-mono"><span>Packets</span><span>{stats?.tcpAnalysis.totalPackets ?? 0}</span></div>
            <div className="flex justify-between font-mono"><span>Connections</span><span>{stats?.tcpAnalysis.connectionCount ?? 0}</span></div>
            <div className="flex justify-between font-mono"><span>SYN / ACK</span><span>{stats?.tcpAnalysis.synCount ?? 0} / {stats?.tcpAnalysis.ackCount ?? 0}</span></div>
            <div className="flex justify-between font-mono"><span>FIN / RST</span><span>{stats?.tcpAnalysis.finCount ?? 0} / {stats?.tcpAnalysis.rstCount ?? 0}</span></div>
            <div className="flex justify-between font-mono"><span>Retransmissions</span><span>{stats?.tcpAnalysis.retransmissionCount ?? 0}</span></div>
          </div>

          <div className="border border-[#DADCE0] dark:border-[#383D43] p-3 space-y-1">
            <h3 className="font-semibold border-b border-[#DADCE0] dark:border-[#383D43] pb-1">UDP Statistics</h3>
            <div className="flex justify-between font-mono"><span>Packets</span><span>{stats?.udpAnalysis.totalPackets ?? 0}</span></div>
            <div className="flex justify-between font-mono"><span>Flows</span><span>{stats?.udpAnalysis.flowCount ?? 0}</span></div>
            <div className="flex justify-between font-mono"><span>Total Bytes</span><span>{formatBytes(stats?.udpAnalysis.totalBytes ?? 0)}</span></div>
            <div className="flex justify-between font-mono"><span>Avg Length</span><span>{stats?.udpAnalysis.avgPacketLength ?? 0} B</span></div>
          </div>

          <div className="border border-[#DADCE0] dark:border-[#383D43] p-3 space-y-1">
            <h3 className="font-semibold border-b border-[#DADCE0] dark:border-[#383D43] pb-1">HTTP &amp; TLS</h3>
            <div className="flex justify-between font-mono"><span>HTTP Requests</span><span>{stats?.httpRequestCount ?? 0}</span></div>
            <div className="flex justify-between font-mono"><span>HTTP Responses</span><span>{stats?.httpResponseCount ?? 0}</span></div>
            <div className="flex justify-between font-mono"><span>TLS Flows</span><span>{stats?.tlsFlowCount ?? 0}</span></div>
            <div className="flex justify-between font-mono"><span>DNS Packets</span><span>{stats?.dnsCount ?? 0}</span></div>
            <div className="flex justify-between font-mono"><span>ICMP Packets</span><span>{stats?.icmpCount ?? 0}</span></div>
          </div>
        </section>

        <section className="space-y-1.5">
          <h3 className="text-[12.5px] font-semibold">Protocol Distribution</h3>
          <table className="w-full border-collapse border border-[#DADCE0] dark:border-[#383D43] text-[12px] font-mono tabular-nums">
            <thead>
              <tr className="bg-[#F4F5F6] dark:bg-[#1A1D21] border-b border-[#DADCE0] dark:border-[#383D43] text-left font-sans text-[11px] text-[#70757A]">
                <th className="py-1 px-2.5">Protocol</th>
                <th className="py-1 px-2.5 text-right">Packets</th>
                <th className="py-1 px-2.5 text-right">Share</th>
                <th className="py-1 px-2.5 text-right">Bytes</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#DADCE0]/60 dark:divide-[#383D43]/60">
              {(stats?.protocolDistribution ?? []).map((p) => (
                <tr key={p.protocol}>
                  <td className="py-1 px-2.5">{p.protocol}</td>
                  <td className="py-1 px-2.5 text-right">{p.count}</td>
                  <td className="py-1 px-2.5 text-right">{p.percentage}%</td>
                  <td className="py-1 px-2.5 text-right">{formatBytes(p.bytes)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>

        <section className="space-y-1.5">
          <h3 className="text-[12.5px] font-semibold">Top Communicating Source IP Addresses</h3>
          <table className="w-full border-collapse border border-[#DADCE0] dark:border-[#383D43] text-[12px] font-mono tabular-nums">
            <thead>
              <tr className="bg-[#F4F5F6] dark:bg-[#1A1D21] border-b border-[#DADCE0] dark:border-[#383D43] text-left font-sans text-[11px] text-[#70757A]">
                <th className="py-1 px-2.5">IP Address</th>
                <th className="py-1 px-2.5 text-right">Packets</th>
                <th className="py-1 px-2.5 text-right">Bytes</th>
                <th className="py-1 px-2.5 text-right">Share</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#DADCE0]/60 dark:divide-[#383D43]/60">
              {(stats?.topSourceIps ?? []).slice(0, 6).map((ip) => (
                <tr key={ip.key}>
                  <td className="py-1 px-2.5">{ip.key}</td>
                  <td className="py-1 px-2.5 text-right">{ip.packets}</td>
                  <td className="py-1 px-2.5 text-right">{formatBytes(ip.bytes)}</td>
                  <td className="py-1 px-2.5 text-right">{ip.percentage}%</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>

        <section className="space-y-1.5">
          <h3 className="text-[12.5px] font-semibold">
            Packet Sample ({filteredPackets.slice(0, 15).length} shown)
          </h3>
          <table className="w-full border-collapse border border-[#DADCE0] dark:border-[#383D43] text-[11px] font-mono tabular-nums">
            <thead>
              <tr className="bg-[#F4F5F6] dark:bg-[#1A1D21] border-b border-[#DADCE0] dark:border-[#383D43] text-left font-sans text-[#70757A]">
                <th className="py-1 px-2 text-right">No.</th>
                <th className="py-1 px-2">Time</th>
                <th className="py-1 px-2">Source</th>
                <th className="py-1 px-2">Destination</th>
                <th className="py-1 px-2">Proto</th>
                <th className="py-1 px-2 text-right">Len</th>
                <th className="py-1 px-2">Info</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#DADCE0]/50 dark:divide-[#383D43]/50">
              {filteredPackets.slice(0, 15).map((p) => (
                <tr key={p.id}>
                  <td className="py-0.5 px-2 text-right">{p.no}</td>
                  <td className="py-0.5 px-2">{p.timeStr}</td>
                  <td className="py-0.5 px-2">{p.srcIp}</td>
                  <td className="py-0.5 px-2">{p.dstIp}</td>
                  <td className="py-0.5 px-2">{p.protocol}</td>
                  <td className="py-0.5 px-2 text-right">{p.length}</td>
                  <td className="py-0.5 px-2 truncate max-w-[260px]">{p.info}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      </article>
    </div>
  );
}
