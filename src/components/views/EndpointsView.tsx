import { useMemo, useState } from 'react';
import type { EndpointEntry } from '../../../shared/types';
import { formatBytes } from '../../lib/api';

interface EndpointsViewProps {
  endpoints: EndpointEntry[];
  onFilterEndpoint: (ip: string) => void;
}

export function EndpointsView({ endpoints, onFilterEndpoint }: EndpointsViewProps) {
  const [query, setQuery] = useState('');

  const filtered = useMemo(() => {
    if (!query.trim()) return endpoints;
    const q = query.trim().toLowerCase();
    return endpoints.filter(
      (e) =>
        e.ip.toLowerCase().includes(q) ||
        (e.hostname ?? '').toLowerCase().includes(q) ||
        (e.mac ?? '').toLowerCase().includes(q) ||
        e.protocols.some((p) => p.toLowerCase().includes(q))
    );
  }, [endpoints, query]);

  return (
    <div className="p-3 space-y-3 overflow-y-auto h-full">
      <div className="pb-2 border-b border-[#DADCE0] dark:border-[#383D43] flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-[15px] font-semibold">Endpoints</h1>
          <p className="text-[12px] text-[#70757A] dark:text-[#9AA0A6]">
            Unique network addresses observed across all captured frames ({endpoints.length} total). Click a row to inspect traffic for that IP.
          </p>
        </div>

        <input
          type="text"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="Search IP, hostname, MAC..."
          className="h-7 px-2 text-[12px] font-mono bg-[#FFFFFF] dark:bg-[#17191C] border border-[#DADCE0] dark:border-[#383D43] rounded-sm w-56 focus:outline-none focus:border-[#1D5CA4]"
        />
      </div>

      <section className="bg-[#FFFFFF] dark:bg-[#202328] border border-[#DADCE0] dark:border-[#383D43]">
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-[12px] tabular-nums">
            <thead>
              <tr className="bg-[#F4F5F6] dark:bg-[#1A1D21] border-b border-[#DADCE0] dark:border-[#383D43] text-left text-[11px] text-[#70757A] dark:text-[#9AA0A6]">
                <th className="py-1.5 px-3">IP Address</th>
                <th className="py-1.5 px-3">Hostname (DNS-Resolved)</th>
                <th className="py-1.5 px-3">MAC Address</th>
                <th className="py-1.5 px-3 text-right">Packets</th>
                <th className="py-1.5 px-3 text-right">Sent / Recv</th>
                <th className="py-1.5 px-3 text-right">Bytes</th>
                <th className="py-1.5 px-3">Protocols Observed</th>
              </tr>
            </thead>
            <tbody className="font-mono divide-y divide-[#DADCE0]/60 dark:divide-[#383D43]/60">
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-10 text-center font-sans text-[#70757A] dark:text-[#9AA0A6]">
                    No endpoints found.
                  </td>
                </tr>
              ) : (
                filtered.map((ep) => (
                  <tr
                    key={ep.ip}
                    onClick={() => onFilterEndpoint(ep.ip)}
                    className="h-[28px] hover:bg-[#DCEBFA] dark:hover:bg-[#263A50] cursor-pointer"
                  >
                    <td className="px-3 font-semibold text-[#1D5CA4] dark:text-[#7AB3F0]">{ep.ip}</td>
                    <td className="px-3 font-sans text-[#70757A] dark:text-[#9AA0A6]">{ep.hostname || '—'}</td>
                    <td className="px-3">{ep.mac || '—'}</td>
                    <td className="px-3 text-right">{ep.packets.toLocaleString()}</td>
                    <td className="px-3 text-right text-[#70757A] dark:text-[#9AA0A6]">
                      {ep.packetsSent} / {ep.packetsReceived}
                    </td>
                    <td className="px-3 text-right">{formatBytes(ep.bytes)}</td>
                    <td className="px-3 font-sans text-[11.5px]">{ep.protocols.join(' · ')}</td>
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
