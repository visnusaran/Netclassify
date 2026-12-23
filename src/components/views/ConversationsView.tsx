import { useMemo, useState } from 'react';
import type { ConversationEntry } from '../../../shared/types';
import { formatBytes } from '../../lib/api';
import { getProtocolTextColor } from '../../lib/protocolStyle';

interface ConversationsViewProps {
  conversations: ConversationEntry[];
  onInspectConversation: (filterExpr: string) => void;
}

export function ConversationsView({
  conversations,
  onInspectConversation,
}: ConversationsViewProps) {
  const [protoFilter, setProtoFilter] = useState('ALL');
  const [query, setQuery] = useState('');

  const filtered = useMemo(() => {
    return conversations.filter((c) => {
      if (protoFilter !== 'ALL' && c.protocol !== protoFilter && c.transportProtocol !== protoFilter) {
        return false;
      }
      if (query.trim()) {
        const q = query.trim().toLowerCase();
        return (
          c.srcIp.toLowerCase().includes(q) ||
          c.dstIp.toLowerCase().includes(q) ||
          String(c.srcPort ?? '').includes(q) ||
          String(c.dstPort ?? '').includes(q) ||
          c.protocol.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [conversations, protoFilter, query]);

  return (
    <div className="p-3 space-y-3 overflow-y-auto h-full">
      <div className="pb-2 border-b border-[#DADCE0] dark:border-[#383D43] flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-[15px] font-semibold">Conversations</h1>
          <p className="text-[12px] text-[#70757A] dark:text-[#9AA0A6]">
            Bidirectional communication flows between endpoint pairs. Select a row to filter its packets.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter IP or port..."
            className="h-7 px-2 text-[12px] font-mono bg-[#FFFFFF] dark:bg-[#17191C] border border-[#DADCE0] dark:border-[#383D43] rounded-sm w-44 focus:outline-none focus:border-[#1D5CA4]"
          />
          <select
            value={protoFilter}
            onChange={(e) => setProtoFilter(e.target.value)}
            className="h-7 px-2 text-[12px] bg-[#FFFFFF] dark:bg-[#17191C] border border-[#DADCE0] dark:border-[#383D43] rounded-sm"
          >
            <option value="ALL">All Protocols</option>
            <option value="TCP">TCP</option>
            <option value="UDP">UDP</option>
            <option value="HTTP">HTTP</option>
            <option value="TLS">TLS</option>
            <option value="DNS">DNS</option>
            <option value="ICMP">ICMP</option>
          </select>
        </div>
      </div>

      <section className="bg-[#FFFFFF] dark:bg-[#202328] border border-[#DADCE0] dark:border-[#383D43]">
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-[12px] tabular-nums">
            <thead>
              <tr className="bg-[#F4F5F6] dark:bg-[#1A1D21] border-b border-[#DADCE0] dark:border-[#383D43] text-left text-[11px] text-[#70757A] dark:text-[#9AA0A6]">
                <th className="py-1.5 px-3">Source Address</th>
                <th className="py-1.5 px-3">Destination Address</th>
                <th className="py-1.5 px-3 text-right">Src Port</th>
                <th className="py-1.5 px-3 text-right">Dst Port</th>
                <th className="py-1.5 px-3">Protocol</th>
                <th className="py-1.5 px-3 text-right">Packets Sent</th>
                <th className="py-1.5 px-3 text-right">Packets Recv</th>
                <th className="py-1.5 px-3 text-right">Total Bytes</th>
                <th className="py-1.5 px-3 text-right">Duration (s)</th>
              </tr>
            </thead>
            <tbody className="font-mono divide-y divide-[#DADCE0]/60 dark:divide-[#383D43]/60">
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={9} className="py-10 text-center font-sans text-[#70757A] dark:text-[#9AA0A6]">
                    No conversations match the current filter.
                  </td>
                </tr>
              ) : (
                filtered.map((c) => (
                  <tr
                    key={c.id}
                    onClick={() => onInspectConversation(c.filterExpression)}
                    className="h-[28px] hover:bg-[#DCEBFA] dark:hover:bg-[#263A50] cursor-pointer"
                  >
                    <td className="px-3">{c.srcIp}</td>
                    <td className="px-3">{c.dstIp}</td>
                    <td className="px-3 text-right">{c.srcPort ?? '—'}</td>
                    <td className="px-3 text-right">{c.dstPort ?? '—'}</td>
                    <td className={`px-3 font-semibold ${getProtocolTextColor(c.protocol)}`}>
                      {c.protocol}
                    </td>
                    <td className="px-3 text-right">{c.packetsSent}</td>
                    <td className="px-3 text-right">{c.packetsReceived}</td>
                    <td className="px-3 text-right">{formatBytes(c.totalBytes)}</td>
                    <td className="px-3 text-right">{c.durationSeconds.toFixed(3)}</td>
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
