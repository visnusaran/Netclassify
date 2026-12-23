import { useEffect, useMemo, useState } from 'react';
import { ChevronDown, ChevronRight, Lock, AlertTriangle } from 'lucide-react';
import type { PacketDetail } from '../../shared/types';

interface PacketInspectorProps {
  packet: PacketDetail | null;
  loading: boolean;
  onQuickFilter?: (expr: string) => void;
}

export function PacketInspector({ packet, loading, onQuickFilter }: PacketInspectorProps) {
  const [expanded, setExpanded] = useState<Set<string>>(new Set(['frame', 'ip', 'tcp', 'udp', 'http', 'tls', 'dns', 'icmp']));
  const [hoveredByte, setHoveredByte] = useState<number | null>(null);
  const [selectedRange, setSelectedRange] = useState<[number, number] | null>(null);

  useEffect(() => {
    setSelectedRange(null);
    setHoveredByte(null);
  }, [packet?.id]);

  const toggleSection = (id: string, byteRange?: [number, number]) => {
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
    if (byteRange) {
      setSelectedRange(byteRange);
    }
  };

  const hexRows = useMemo(() => {
    if (!packet) return [];
    const rows: Array<{
      offset: number;
      hex: Array<{ byte: string; index: number }>;
      ascii: Array<{ char: string; index: number }>;
    }> = [];
    const bytes = packet.hexBytes;
    const chars = packet.asciiChars;
    for (let i = 0; i < bytes.length; i += 16) {
      const hex: Array<{ byte: string; index: number }> = [];
      const ascii: Array<{ char: string; index: number }> = [];
      for (let j = 0; j < 16 && i + j < bytes.length; j++) {
        hex.push({ byte: bytes[i + j], index: i + j });
        ascii.push({ char: chars[i + j], index: i + j });
      }
      rows.push({ offset: i, hex, ascii });
    }
    return rows;
  }, [packet]);

  if (loading) {
    return (
      <div className="h-full bg-[#FFFFFF] dark:bg-[#202328] flex items-center justify-center text-[12px] text-[#70757A] dark:text-[#9AA0A6]">
        Loading packet dissection...
      </div>
    );
  }

  if (!packet) {
    return (
      <div className="h-full bg-[#FFFFFF] dark:bg-[#202328] flex items-center justify-center text-[12px] text-[#70757A] dark:text-[#9AA0A6] px-4 text-center">
        Select a packet row above to inspect protocol layer details and synchronized hex/ASCII bytes.
      </div>
    );
  }

  const isInRange = (idx: number) =>
    selectedRange !== null && idx >= selectedRange[0] && idx < selectedRange[1];

  return (
    <div className="h-full grid grid-cols-1 lg:grid-cols-2 min-h-0 bg-[#FFFFFF] dark:bg-[#202328]">
      {/* Left: Expandable Protocol Layer Tree */}
      <div className="border-b lg:border-b-0 lg:border-r border-[#DADCE0] dark:border-[#383D43] overflow-y-auto min-h-0">
        <div className="sticky top-0 z-10 h-6 px-2.5 bg-[#F4F5F6] dark:bg-[#1A1D21] border-b border-[#DADCE0] dark:border-[#383D43] flex items-center justify-between text-[11px] font-medium text-[#70757A] dark:text-[#9AA0A6]">
          <span>
            Packet #{packet.no} · Layers: {packet.layers.join(' → ')}
          </span>
          <span className="font-mono">
            {packet.classificationConfidence} ({packet.detectionMethod})
          </span>
        </div>

        {/* Notes / retransmission / TLS encryption notice */}
        {packet.notes.map((n, i) => (
          <div
            key={i}
            className="px-2.5 py-1.5 bg-[#FCF8E3] dark:bg-[#2E2A1B] border-b border-[#DADCE0] dark:border-[#383D43] text-[11.5px] text-[#8A6D00] dark:text-[#E6C75A] flex items-center gap-1.5"
          >
            <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
            <span>{n}</span>
          </div>
        ))}
        {packet.protocol === 'TLS' && (
          <div className="px-2.5 py-1.5 bg-[#F1F3F5] dark:bg-[#25282E] border-b border-[#DADCE0] dark:border-[#383D43] text-[11.5px] text-[#495057] dark:text-[#B0B6BD] flex items-center gap-1.5">
            <Lock className="w-3.5 h-3.5 shrink-0" />
            <span>Encrypted TLS traffic. Only plaintext record/handshake metadata (e.g. version, SNI) is shown; application payloads are not decrypted.</span>
          </div>
        )}

        <div className="divide-y divide-[#DADCE0]/60 dark:divide-[#383D43]/60 text-[12px]">
          {packet.sections.map((section) => {
            const isOpen = expanded.has(section.id);
            const isActiveRange =
              section.byteRange &&
              selectedRange &&
              section.byteRange[0] === selectedRange[0] &&
              section.byteRange[1] === selectedRange[1];

            return (
              <div key={section.id}>
                <button
                  type="button"
                  onClick={() => toggleSection(section.id, section.byteRange)}
                  className={`w-full px-2 py-1 flex items-center gap-1.5 text-left cursor-pointer transition-colors ${
                    isActiveRange
                      ? 'bg-[#DCEBFA] dark:bg-[#263A50]'
                      : 'hover:bg-[#F4F5F6] dark:hover:bg-[#292D33]'
                  }`}
                >
                  {isOpen ? (
                    <ChevronDown className="w-3.5 h-3.5 shrink-0 text-[#70757A] dark:text-[#9AA0A6]" />
                  ) : (
                    <ChevronRight className="w-3.5 h-3.5 shrink-0 text-[#70757A] dark:text-[#9AA0A6]" />
                  )}
                  <span className="font-semibold text-[#202124] dark:text-[#E6E8EB] whitespace-nowrap">
                    {section.title}
                  </span>
                  <span className="text-[#70757A] dark:text-[#9AA0A6] truncate font-mono text-[11.5px]">
                    — {section.summary}
                  </span>
                </button>

                {isOpen && (
                  <div className="pl-6 pr-2.5 pb-1.5 pt-0.5 space-y-0.5 font-mono text-[11.5px]">
                    {section.fields.map((field, idx) => (
                      <div
                        key={idx}
                        className="flex items-start gap-2 leading-snug hover:bg-[#F4F5F6] dark:hover:bg-[#282C32] px-1 rounded-xs"
                      >
                        <span className="text-[#70757A] dark:text-[#9AA0A6] min-w-[148px] shrink-0">
                          {field.label}:
                        </span>
                        <span className="text-[#202124] dark:text-[#E6E8EB] break-all">
                          {field.value}
                        </span>
                      </div>
                    ))}
                    {onQuickFilter && section.id === 'ip' && (
                      <div className="pt-1 flex flex-wrap gap-2">
                        <button
                          type="button"
                          onClick={() => onQuickFilter(`ip.src == ${packet.srcIp}`)}
                          className="text-[11px] font-sans text-[#1D5CA4] dark:text-[#7AB3F0] hover:underline cursor-pointer"
                        >
                          Filter ip.src == {packet.srcIp}
                        </button>
                        <button
                          type="button"
                          onClick={() => onQuickFilter(`ip.dst == ${packet.dstIp}`)}
                          className="text-[11px] font-sans text-[#1D5CA4] dark:text-[#7AB3F0] hover:underline cursor-pointer"
                        >
                          Filter ip.dst == {packet.dstIp}
                        </button>
                      </div>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </div>

      {/* Right: Synchronized Hex & ASCII Dump */}
      <div className="overflow-auto min-h-0 flex flex-col">
        <div className="sticky top-0 z-10 h-6 px-2.5 bg-[#F4F5F6] dark:bg-[#1A1D21] border-b border-[#DADCE0] dark:border-[#383D43] flex items-center justify-between text-[11px] font-medium text-[#70757A] dark:text-[#9AA0A6]">
          <span>Hexadecimal &amp; ASCII Byte View</span>
          <span className="font-mono tabular-nums">
            {hoveredByte !== null
              ? `Offset 0x${hoveredByte.toString(16).padStart(4, '0')} (${hoveredByte})`
              : `${packet.hexBytes.length} bytes shown · Payload @ 0x${packet.payloadOffset.toString(16).padStart(4, '0')} (${packet.payloadLength} B)`}
          </span>
        </div>

        <div className="p-2 font-mono text-[11.5px] leading-[1.6] select-text">
          {hexRows.map((row) => (
            <div key={row.offset} className="flex items-start gap-3 whitespace-pre">
              <span className="text-[#70757A] dark:text-[#9AA0A6] select-none w-10 shrink-0 tabular-nums">
                {row.offset.toString(16).padStart(4, '0')}
              </span>

              {/* Hex bytes */}
              <div className="flex items-center shrink-0 w-[332px]">
                {row.hex.map((h, colIdx) => {
                  const isHov = hoveredByte === h.index;
                  const isSel = isInRange(h.index);
                  return (
                    <span
                      key={h.index}
                      onMouseEnter={() => setHoveredByte(h.index)}
                      onMouseLeave={() => setHoveredByte(null)}
                      className={`inline-block px-[2px] cursor-crosshair ${
                        colIdx === 8 ? 'ml-2' : ''
                      } ${
                        isHov
                          ? 'bg-[#1D5CA4] text-white'
                          : isSel
                          ? 'bg-[#DCEBFA] dark:bg-[#263A50] text-[#202124] dark:text-[#E6E8EB]'
                          : 'text-[#202124] dark:text-[#E6E8EB]'
                      }`}
                    >
                      {h.byte}
                    </span>
                  );
                })}
              </div>

              {/* ASCII characters */}
              <div className="border-l border-[#DADCE0] dark:border-[#383D43] pl-2.5 flex items-center">
                {row.ascii.map((a) => {
                  const isHov = hoveredByte === a.index;
                  const isSel = isInRange(a.index);
                  return (
                    <span
                      key={a.index}
                      onMouseEnter={() => setHoveredByte(a.index)}
                      onMouseLeave={() => setHoveredByte(null)}
                      className={`inline-block w-[7.2px] text-center cursor-crosshair ${
                        isHov
                          ? 'bg-[#1D5CA4] text-white'
                          : isSel
                          ? 'bg-[#DCEBFA] dark:bg-[#263A50] text-[#202124] dark:text-[#E6E8EB]'
                          : 'text-[#5F6368] dark:text-[#B0B6BD]'
                      }`}
                    >
                      {a.char}
                    </span>
                  );
                })}
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
