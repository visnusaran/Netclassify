import { useState } from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { ChevronDown, ChevronRight, Lock } from 'lucide-react';
import type { HttpAnalysisResponse } from '../../../shared/types';
import { formatBytes } from '../../lib/api';

interface HttpAnalysisViewProps {
  data: HttpAnalysisResponse | null;
  darkMode: boolean;
  onInspectPacketId: (packetId: number) => void;
}

export function HttpAnalysisView({
  data,
  darkMode,
  onInspectPacketId,
}: HttpAnalysisViewProps) {
  const [expandedTx, setExpandedTx] = useState<string | null>(null);
  const axisColor = darkMode ? '#9AA0A6' : '#70757A';
  const gridColor = darkMode ? '#2E333A' : '#E6E8EB';

  const statusData = data?.statusDistribution ?? [];

  return (
    <div className="p-3 space-y-3 overflow-y-auto h-full">
      <div className="pb-2 border-b border-[#DADCE0] dark:border-[#383D43]">
        <h1 className="text-[15px] font-semibold">HTTP &amp; Encrypted TLS Analysis</h1>
        <p className="text-[12px] text-[#70757A] dark:text-[#9AA0A6]">
          HTTP classification uses application-layer payload parsing and TCP stream correlation (not port 80 heuristics). Encrypted HTTPS/TLS traffic is reported separately without claiming decrypted HTTP paths.
        </p>
      </div>

      {/* Summary Metrics Strip */}
      <div className="grid grid-cols-2 sm:grid-cols-5 border border-[#DADCE0] dark:border-[#383D43] bg-[#FFFFFF] dark:bg-[#202328]">
        {[
          { label: 'HTTP Requests', val: data?.requestCount ?? 0 },
          { label: 'HTTP Responses', val: data?.responseCount ?? 0 },
          { label: 'GET Requests', val: data?.getCount ?? 0 },
          { label: 'POST Requests', val: data?.postCount ?? 0 },
          { label: 'TLS Encrypted Flows', val: data?.tlsConnections.length ?? 0 },
        ].map((m, i) => (
          <div
            key={m.label}
            className={`px-3 py-2 border-r border-b sm:border-b-0 border-[#DADCE0] dark:border-[#383D43] ${
              i === 4 ? 'sm:border-r-0' : ''
            }`}
          >
            <div className="text-[11px] text-[#70757A] dark:text-[#9AA0A6]">{m.label}</div>
            <div className="font-mono text-[15px] font-semibold tabular-nums">{m.val}</div>
          </div>
        ))}
      </div>

      {/* Status Distribution & Breakdowns */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-3">
        <section className="bg-[#FFFFFF] dark:bg-[#202328] border border-[#DADCE0] dark:border-[#383D43]">
          <div className="h-7 px-3 border-b border-[#DADCE0] dark:border-[#383D43] bg-[#F4F5F6] dark:bg-[#1A1D21] flex items-center text-[11.5px] font-semibold">
            Response Status Distribution
          </div>
          <div className="h-[175px] p-2">
            {statusData.length === 0 ? (
              <div className="h-full flex items-center justify-center text-[12px] text-[#70757A] dark:text-[#9AA0A6]">
                No HTTP responses captured.
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={statusData}>
                  <CartesianGrid strokeDasharray="3 3" stroke={gridColor} />
                  <XAxis dataKey="status" tick={{ fill: axisColor, fontSize: 11 }} />
                  <YAxis allowDecimals={false} tick={{ fill: axisColor, fontSize: 10 }} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: darkMode ? '#202328' : '#FFFFFF',
                      border: `1px solid ${darkMode ? '#383D43' : '#DADCE0'}`,
                      fontSize: '12px',
                    }}
                  />
                  <Bar dataKey="count" name="Responses" fill="#C05621" isAnimationActive={false} />
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>
        </section>

        <section className="bg-[#FFFFFF] dark:bg-[#202328] border border-[#DADCE0] dark:border-[#383D43]">
          <div className="h-7 px-3 border-b border-[#DADCE0] dark:border-[#383D43] bg-[#F4F5F6] dark:bg-[#1A1D21] flex items-center text-[11.5px] font-semibold">
            Requested Hostnames &amp; Paths
          </div>
          <div className="p-2.5 space-y-2 text-[11.5px] font-mono max-h-[175px] overflow-y-auto">
            {(data?.topHosts ?? []).map((h) => (
              <div key={h.key} className="flex justify-between">
                <span className="truncate text-[#A6530A] dark:text-[#F0A868]">{h.key}</span>
                <span className="tabular-nums text-[#70757A] dark:text-[#9AA0A6]">{h.packets} req</span>
              </div>
            ))}
            <div className="border-t border-[#DADCE0] dark:border-[#383D43] pt-2 space-y-1">
              {(data?.topPaths ?? []).map((p) => (
                <div key={p.key} className="flex justify-between">
                  <span className="truncate">{p.key}</span>
                  <span className="tabular-nums text-[#70757A] dark:text-[#9AA0A6]">{p.packets}</span>
                </div>
              ))}
            </div>
          </div>
        </section>

        <section className="bg-[#FFFFFF] dark:bg-[#202328] border border-[#DADCE0] dark:border-[#383D43]">
          <div className="h-7 px-3 border-b border-[#DADCE0] dark:border-[#383D43] bg-[#F4F5F6] dark:bg-[#1A1D21] flex items-center text-[11.5px] font-semibold">
            Observed Content Types
          </div>
          <div className="p-2.5 space-y-1.5 text-[11.5px] font-mono max-h-[175px] overflow-y-auto">
            {(data?.contentTypes ?? []).length === 0 ? (
              <div className="text-[#70757A] dark:text-[#9AA0A6] font-sans">No Content-Type headers seen.</div>
            ) : (
              (data?.contentTypes ?? []).map((ct) => (
                <div key={ct.key} className="flex justify-between">
                  <span className="truncate">{ct.key}</span>
                  <span className="tabular-nums text-[#70757A] dark:text-[#9AA0A6]">{ct.packets}</span>
                </div>
              ))
            )}
          </div>
        </section>
      </div>

      {/* HTTP Request/Response Table */}
      <section className="bg-[#FFFFFF] dark:bg-[#202328] border border-[#DADCE0] dark:border-[#383D43]">
        <div className="h-7 px-3 border-b border-[#DADCE0] dark:border-[#383D43] bg-[#F4F5F6] dark:bg-[#1A1D21] flex items-center justify-between text-[11.5px] font-semibold">
          <span>HTTP Requests &amp; Responses</span>
          <span className="font-normal text-[#70757A] dark:text-[#9AA0A6]">
            {(data?.transactions ?? []).length} messages (sensitive headers redacted)
          </span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-[12px]">
            <thead>
              <tr className="border-b border-[#DADCE0] dark:border-[#383D43] text-left text-[11px] text-[#70757A] dark:text-[#9AA0A6]">
                <th className="py-1.5 px-2 w-7"></th>
                <th className="py-1.5 px-2 w-12 text-right">No.</th>
                <th className="py-1.5 px-2 w-24">Time</th>
                <th className="py-1.5 px-2 w-20">Type</th>
                <th className="py-1.5 px-2 w-28">Method / Status</th>
                <th className="py-1.5 px-2">Host / Path / Content-Type</th>
                <th className="py-1.5 px-2 w-32">Source → Dest</th>
                <th className="py-1.5 px-2 w-16 text-right">Bytes</th>
              </tr>
            </thead>
            <tbody className="font-mono divide-y divide-[#DADCE0]/60 dark:divide-[#383D43]/60">
              {(data?.transactions ?? []).map((tx) => {
                const isOpen = expandedTx === tx.id;
                return (
                  <>
                    <tr
                      key={tx.id}
                      onClick={() => setExpandedTx(isOpen ? null : tx.id)}
                      className="h-[28px] bg-[#FDF3E8]/60 hover:bg-[#FBE7D0] dark:bg-[#2E251B]/55 dark:hover:bg-[#3A2E21] cursor-pointer"
                    >
                      <td className="px-2 text-[#70757A]">
                        {isOpen ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
                      </td>
                      <td className="px-2 text-right tabular-nums">{tx.packetNo}</td>
                      <td className="px-2 tabular-nums">{tx.timeStr}</td>
                      <td className="px-2 font-sans text-[11.5px]">{tx.kind === 'request' ? 'Request' : 'Response'}</td>
                      <td className="px-2 font-semibold text-[#A6530A] dark:text-[#F0A868]">
                        {tx.kind === 'request' ? tx.method : `${tx.statusCode} ${tx.reasonPhrase || ''}`}
                      </td>
                      <td className="px-2 truncate max-w-[320px]">
                        {tx.kind === 'request'
                          ? `${tx.host ? `${tx.host}` : ''}${tx.uri || ''}`
                          : tx.contentType || tx.version || '—'}
                      </td>
                      <td className="px-2 text-[11px] whitespace-nowrap">
                        {tx.srcIp} → {tx.dstIp}
                      </td>
                      <td className="px-2 text-right tabular-nums">{tx.length}</td>
                    </tr>
                    {isOpen && (
                      <tr key={`${tx.id}-detail`} className="bg-[#F4F5F6]/80 dark:bg-[#1A1D21]">
                        <td colSpan={8} className="px-6 py-2 text-[11.5px] space-y-1.5">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <span className="font-sans font-semibold text-[#202124] dark:text-[#E6E8EB]">
                              Parsed HTTP Headers ({tx.version})
                              {tx.reassembled && tx.pairedPacketId ? ` · Correlated with Request #${tx.pairedPacketId}` : ''}
                            </span>
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                onInspectPacketId(tx.packetId);
                              }}
                              className="font-sans text-[11.5px] text-[#1D5CA4] dark:text-[#7AB3F0] hover:underline cursor-pointer"
                            >
                              Inspect Full Packet #{tx.packetNo}
                            </button>
                          </div>
                          <div className="grid grid-cols-1 md:grid-cols-2 gap-x-6 gap-y-0.5 font-mono">
                            {tx.headers.map((h, i) => (
                              <div key={i} className="truncate">
                                <span className="text-[#70757A] dark:text-[#9AA0A6]">{h.name}:</span>{' '}
                                <span>{h.value}</span>
                              </div>
                            ))}
                          </div>
                        </td>
                      </tr>
                    )}
                  </>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      {/* Encrypted TLS / HTTPS Flows */}
      <section className="bg-[#FFFFFF] dark:bg-[#202328] border border-[#DADCE0] dark:border-[#383D43]">
        <div className="h-7 px-3 border-b border-[#DADCE0] dark:border-[#383D43] bg-[#F4F5F6] dark:bg-[#1A1D21] flex items-center justify-between text-[11.5px] font-semibold">
          <span className="flex items-center gap-1.5">
            <Lock className="w-3.5 h-3.5" />
            Detected HTTPS / TLS Flows (Encrypted — Metadata Only)
          </span>
          <span className="font-normal text-[#70757A] dark:text-[#9AA0A6]">
            No decryption performed
          </span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-[12px] font-mono tabular-nums">
            <thead>
              <tr className="border-b border-[#DADCE0] dark:border-[#383D43] text-left font-sans text-[11px] text-[#70757A] dark:text-[#9AA0A6]">
                <th className="py-1.5 px-3">Client</th>
                <th className="py-1.5 px-3">Server</th>
                <th className="py-1.5 px-3">SNI (Server Name)</th>
                <th className="py-1.5 px-3">TLS Version</th>
                <th className="py-1.5 px-3">Handshake Observed</th>
                <th className="py-1.5 px-3 text-right">Records</th>
                <th className="py-1.5 px-3 text-right">Bytes</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#DADCE0]/60 dark:divide-[#383D43]/60">
              {(data?.tlsConnections ?? []).length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-6 text-center font-sans text-[#70757A] dark:text-[#9AA0A6]">
                    No TLS flows observed.
                  </td>
                </tr>
              ) : (
                (data?.tlsConnections ?? []).map((t) => (
                  <tr key={t.id} className="h-[28px] bg-[#F1F3F5]/60 dark:bg-[#24272C]/50">
                    <td className="px-3">{t.srcIp}</td>
                    <td className="px-3">{t.dstIp}:{t.dstPort}</td>
                    <td className="px-3 text-[#495057] dark:text-[#E6E8EB] font-semibold">{t.sni || 'Not visible'}</td>
                    <td className="px-3">{t.version || '—'}</td>
                    <td className="px-3 font-sans text-[11.5px]">{t.handshakeSummary}</td>
                    <td className="px-3 text-right">{t.packets}</td>
                    <td className="px-3 text-right">{formatBytes(t.bytes)}</td>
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
