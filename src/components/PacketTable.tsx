import { useEffect, useRef, useState } from 'react';
import { ArrowDown, ArrowUp, ChevronLeft, ChevronRight } from 'lucide-react';
import type { PacketSummary } from '../../shared/types';
import { getProtocolRowClass, getProtocolTextColor } from '../lib/protocolStyle';

interface ColumnSpec {
  id: 'no' | 'timeStr' | 'srcIp' | 'dstIp' | 'protocol' | 'length' | 'info';
  sortKey: string;
  label: string;
  defaultWidth: number;
  minWidth: number;
  alignRight?: boolean;
}

const COLUMNS: ColumnSpec[] = [
  { id: 'no', sortKey: 'no', label: 'No.', defaultWidth: 62, minWidth: 48, alignRight: true },
  { id: 'timeStr', sortKey: 'time', label: 'Time', defaultWidth: 114, minWidth: 92 },
  { id: 'srcIp', sortKey: 'srcIp', label: 'Source', defaultWidth: 146, minWidth: 96 },
  { id: 'dstIp', sortKey: 'dstIp', label: 'Destination', defaultWidth: 146, minWidth: 96 },
  { id: 'protocol', sortKey: 'protocol', label: 'Protocol', defaultWidth: 82, minWidth: 64 },
  { id: 'length', sortKey: 'length', label: 'Length', defaultWidth: 74, minWidth: 56, alignRight: true },
  { id: 'info', sortKey: 'info', label: 'Info', defaultWidth: 500, minWidth: 180 },
];

interface PacketTableProps {
  packets: PacketSummary[];
  selectedId: number | null;
  selectedIds: Set<number>;
  onSelectPacket: (packet: PacketSummary, multiKey: boolean, rangeKey: boolean) => void;
  sortBy: string;
  sortDir: 'asc' | 'desc';
  onSortChange: (col: string) => void;
  offset: number;
  limit: number;
  totalFiltered: number;
  onPageChange: (newOffset: number) => void;
  loading?: boolean;
}

export function PacketTable({
  packets,
  selectedId,
  selectedIds,
  onSelectPacket,
  sortBy,
  sortDir,
  onSortChange,
  offset,
  limit,
  totalFiltered,
  onPageChange,
  loading,
}: PacketTableProps) {
  const [colWidths, setColWidths] = useState<Record<string, number>>(() =>
    Object.fromEntries(COLUMNS.map((c) => [c.id, c.defaultWidth]))
  );
  const bodyRef = useRef<HTMLDivElement>(null);

  const startResize = (e: React.MouseEvent, col: ColumnSpec) => {
    e.preventDefault();
    e.stopPropagation();
    const startX = e.clientX;
    const initialWidth = colWidths[col.id] ?? col.defaultWidth;

    const onMove = (moveEvent: MouseEvent) => {
      const delta = moveEvent.clientX - startX;
      const next = Math.max(col.minWidth, Math.min(900, initialWidth + delta));
      setColWidths((prev) => ({ ...prev, [col.id]: next }));
    };
    const onUp = () => {
      window.removeEventListener('mousemove', onMove);
      window.removeEventListener('mouseup', onUp);
    };
    window.addEventListener('mousemove', onMove);
    window.addEventListener('mouseup', onUp);
  };

  // Keyboard navigation (ArrowUp / ArrowDown)
  useEffect(() => {
    const el = bodyRef.current;
    if (!el) return;
    const handleKey = (e: KeyboardEvent) => {
      if (packets.length === 0) return;
      if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return;
      const idx = packets.findIndex((p) => p.id === selectedId);
      let nextIdx = idx;
      if (e.key === 'ArrowDown') nextIdx = Math.min(packets.length - 1, idx + 1);
      if (e.key === 'ArrowUp') nextIdx = Math.max(0, idx <= 0 ? 0 : idx - 1);
      if (nextIdx !== idx && packets[nextIdx]) {
        e.preventDefault();
        onSelectPacket(packets[nextIdx], false, false);
      }
    };
    el.addEventListener('keydown', handleKey);
    return () => el.removeEventListener('keydown', handleKey);
  }, [packets, selectedId, onSelectPacket]);

  const totalWidth = COLUMNS.reduce((acc, c) => acc + (colWidths[c.id] ?? c.defaultWidth), 0);
  const pageStart = totalFiltered === 0 ? 0 : offset + 1;
  const pageEnd = Math.min(totalFiltered, offset + packets.length);
  const canPrev = offset > 0;
  const canNext = offset + limit < totalFiltered;

  return (
    <div className="flex flex-col h-full bg-[#FFFFFF] dark:bg-[#202328] min-h-0">
      <div
        ref={bodyRef}
        tabIndex={0}
        className="flex-1 overflow-auto min-h-0 focus:outline-none"
      >
        <table
          className="w-full border-collapse text-[12px] table-fixed"
          style={{ minWidth: `${totalWidth}px` }}
        >
          <thead className="sticky top-0 z-10 bg-[#F4F5F6] dark:bg-[#1A1D21] border-b border-[#DADCE0] dark:border-[#383D43] select-none">
            <tr>
              {COLUMNS.map((col) => {
                const isSorted = sortBy === col.sortKey;
                return (
                  <th
                    key={col.id}
                    style={{ width: colWidths[col.id] ?? col.defaultWidth }}
                    className={`relative h-7 px-2 font-semibold text-[11.5px] text-[#202124] dark:text-[#E6E8EB] border-r border-[#DADCE0] dark:border-[#383D43] last:border-r-0 ${
                      col.alignRight ? 'text-right' : 'text-left'
                    }`}
                  >
                    <button
                      type="button"
                      onClick={() => onSortChange(col.sortKey)}
                      className={`w-full h-full flex items-center gap-1 cursor-pointer ${
                        col.alignRight ? 'justify-end' : 'justify-start'
                      }`}
                    >
                      <span className="truncate">{col.label}</span>
                      {isSorted &&
                        (sortDir === 'asc' ? (
                          <ArrowUp className="w-3 h-3 shrink-0 opacity-80" />
                        ) : (
                          <ArrowDown className="w-3 h-3 shrink-0 opacity-80" />
                        ))}
                    </button>
                    <div
                      onMouseDown={(e) => startResize(e, col)}
                      onClick={(e) => e.stopPropagation()}
                      className="absolute right-0 top-0 h-full w-1.5 cursor-col-resize hover:bg-[#1D5CA4]/60 select-none"
                    />
                  </th>
                );
              })}
            </tr>
          </thead>
          <tbody>
            {loading && packets.length === 0 ? (
              Array.from({ length: 8 }).map((_, i) => (
                <tr key={i} className="h-[26px] border-b border-[#DADCE0]/60 dark:border-[#383D43]/60">
                  <td colSpan={7} className="px-2">
                    <div className="h-3 bg-[#E6E8EB] dark:bg-[#2C3037] rounded-xs w-full opacity-50" />
                  </td>
                </tr>
              ))
            ) : packets.length === 0 ? (
              <tr>
                <td
                  colSpan={7}
                  className="py-12 px-4 text-center text-[12.5px] text-[#70757A] dark:text-[#9AA0A6]"
                >
                  No packets match the current display filter. Clear the filter or start a capture / open a PCAP file.
                </td>
              </tr>
            ) : (
              packets.map((pkt) => {
                const isSelected = pkt.id === selectedId || selectedIds.has(pkt.id);
                return (
                  <tr
                    key={pkt.id}
                    onClick={(e) =>
                      onSelectPacket(pkt, e.ctrlKey || e.metaKey, e.shiftKey)
                    }
                    className={`h-[26px] border-b border-[#DADCE0]/55 dark:border-[#383D43]/55 cursor-pointer select-none transition-colors font-mono ${getProtocolRowClass(
                      pkt.protocol,
                      isSelected
                    )} text-[#202124] dark:text-[#E6E8EB]`}
                  >
                    <td
                      style={{ width: colWidths.no }}
                      className="px-2 py-0.5 text-right tabular-nums border-r border-[#DADCE0]/40 dark:border-[#383D43]/40 overflow-hidden"
                    >
                      {pkt.no}
                    </td>
                    <td
                      style={{ width: colWidths.timeStr }}
                      className="px-2 py-0.5 tabular-nums border-r border-[#DADCE0]/40 dark:border-[#383D43]/40 overflow-hidden truncate"
                    >
                      {pkt.timeStr}
                    </td>
                    <td
                      style={{ width: colWidths.srcIp }}
                      className="px-2 py-0.5 tabular-nums border-r border-[#DADCE0]/40 dark:border-[#383D43]/40 overflow-hidden truncate"
                    >
                      {pkt.srcIp}
                    </td>
                    <td
                      style={{ width: colWidths.dstIp }}
                      className="px-2 py-0.5 tabular-nums border-r border-[#DADCE0]/40 dark:border-[#383D43]/40 overflow-hidden truncate"
                    >
                      {pkt.dstIp}
                    </td>
                    <td
                      style={{ width: colWidths.protocol }}
                      className={`px-2 py-0.5 font-semibold text-[11.5px] border-r border-[#DADCE0]/40 dark:border-[#383D43]/40 overflow-hidden truncate ${getProtocolTextColor(
                        pkt.protocol
                      )}`}
                    >
                      {pkt.protocol}
                    </td>
                    <td
                      style={{ width: colWidths.length }}
                      className="px-2 py-0.5 text-right tabular-nums border-r border-[#DADCE0]/40 dark:border-[#383D43]/40 overflow-hidden"
                    >
                      {pkt.length}
                    </td>
                    <td
                      style={{ width: colWidths.info }}
                      className="px-2 py-0.5 overflow-hidden truncate"
                    >
                      {pkt.info}
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>

      {/* Pagination & Protocol Color Legend Bar */}
      <div className="h-7 shrink-0 px-2.5 bg-[#F4F5F6] dark:bg-[#1A1D21] border-t border-[#DADCE0] dark:border-[#383D43] flex items-center justify-between gap-2 text-[11px] text-[#70757A] dark:text-[#9AA0A6]">
        <div className="flex items-center gap-3 overflow-x-auto whitespace-nowrap">
          <span>
            <span className="inline-block w-2.5 h-2.5 mr-1 align-middle border border-[#1D5CA4]/30 bg-[#EEF4FC] dark:bg-[#1E2733]" />
            TCP
          </span>
          <span>
            <span className="inline-block w-2.5 h-2.5 mr-1 align-middle border border-[#1E6B3A]/30 bg-[#EDF7F0] dark:bg-[#1C2A22]" />
            UDP
          </span>
          <span>
            <span className="inline-block w-2.5 h-2.5 mr-1 align-middle border border-[#A6530A]/30 bg-[#FDF3E8] dark:bg-[#2E251B]" />
            HTTP
          </span>
          <span>
            <span className="inline-block w-2.5 h-2.5 mr-1 align-middle border border-[#5A3F9E]/30 bg-[#F3F0FA] dark:bg-[#252130]" />
            DNS
          </span>
          <span>
            <span className="inline-block w-2.5 h-2.5 mr-1 align-middle border border-[#495057]/30 bg-[#F1F3F5] dark:bg-[#24272C]" />
            TLS
          </span>
          <span>
            <span className="inline-block w-2.5 h-2.5 mr-1 align-middle border border-[#8A6D00]/30 bg-[#FCF8E3] dark:bg-[#2E2A1B]" />
            ICMP
          </span>
        </div>

        <div className="flex items-center gap-2 shrink-0 tabular-nums font-mono">
          {selectedIds.size > 1 && (
            <span className="text-[#1D5CA4] dark:text-[#7AB3F0]">{selectedIds.size} selected</span>
          )}
          <span>
            {pageStart}–{pageEnd} of {totalFiltered.toLocaleString()}
          </span>
          <button
            type="button"
            disabled={!canPrev}
            onClick={() => onPageChange(Math.max(0, offset - limit))}
            className="h-5 w-5 flex items-center justify-center border border-[#DADCE0] dark:border-[#383D43] bg-[#FFFFFF] dark:bg-[#202328] disabled:opacity-35 rounded-xs cursor-pointer"
            title="Previous page"
          >
            <ChevronLeft className="w-3.5 h-3.5" />
          </button>
          <button
            type="button"
            disabled={!canNext}
            onClick={() => onPageChange(offset + limit)}
            className="h-5 w-5 flex items-center justify-center border border-[#DADCE0] dark:border-[#383D43] bg-[#FFFFFF] dark:bg-[#202328] disabled:opacity-35 rounded-xs cursor-pointer"
            title="Next page"
          >
            <ChevronRight className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>
    </div>
  );
}
