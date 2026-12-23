import type { ClassificationSummary, PacketSummary } from '../../../shared/types';
import { formatBytes } from '../../lib/api';

interface ClassificationViewProps {
  data: ClassificationSummary | null;
  onInspectPacket: (pkt: PacketSummary) => void;
  onFilterPackets: (expr: string) => void;
}

export function ClassificationView({
  data,
  onInspectPacket,
  onFilterPackets,
}: ClassificationViewProps) {
  return (
    <div className="p-3 space-y-3 overflow-y-auto h-full">
      <div className="pb-2 border-b border-[#DADCE0] dark:border-[#383D43]">
        <h1 className="text-[15px] font-semibold">Traffic Classification Engine</h1>
        <p className="text-[12px] text-[#70757A] dark:text-[#9AA0A6]">
          Layered protocol identification storing Link (L2), Network (L3), Transport (L4), and Application (L7) layers independently with confidence and detection method tracking.
        </p>
      </div>

      {/* Layered Protocol Matrix */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3">
        {(data?.layerBreakdown ?? []).map((layer) => (
          <section
            key={layer.layer}
            className="bg-[#FFFFFF] dark:bg-[#202328] border border-[#DADCE0] dark:border-[#383D43]"
          >
            <div className="h-7 px-3 border-b border-[#DADCE0] dark:border-[#383D43] bg-[#F4F5F6] dark:bg-[#1A1D21] flex items-center text-[11.5px] font-semibold">
              {layer.layer}
            </div>
            <div className="p-2.5 space-y-2 text-[12px] tabular-nums">
              {layer.protocols.length === 0 ? (
                <div className="text-[#70757A] dark:text-[#9AA0A6] text-[11.5px]">None observed</div>
              ) : (
                layer.protocols.map((p) => (
                  <div key={p.name} className="space-y-0.5">
                    <div className="flex justify-between font-mono text-[11.5px]">
                      <span>{p.name}</span>
                      <span className="text-[#70757A] dark:text-[#9AA0A6]">
                        {p.count} ({p.percentage}%)
                      </span>
                    </div>
                    <div className="h-1.5 bg-[#E6E8EB] dark:bg-[#2E333A]">
                      <div
                        className="h-full bg-[#1D5CA4] dark:bg-[#4A88CC]"
                        style={{ width: `${Math.max(3, p.percentage)}%` }}
                      />
                    </div>
                  </div>
                ))
              )}
            </div>
          </section>
        ))}
      </div>

      {/* Confidence & Detection Methods */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
        <section className="bg-[#FFFFFF] dark:bg-[#202328] border border-[#DADCE0] dark:border-[#383D43]">
          <div className="h-7 px-3 border-b border-[#DADCE0] dark:border-[#383D43] bg-[#F4F5F6] dark:bg-[#1A1D21] flex items-center text-[11.5px] font-semibold">
            Classification Confidence
          </div>
          <table className="w-full border-collapse text-[12px] tabular-nums">
            <thead>
              <tr className="border-b border-[#DADCE0] dark:border-[#383D43] text-left text-[11px] text-[#70757A] dark:text-[#9AA0A6]">
                <th className="py-1.5 px-3">Confidence Level</th>
                <th className="py-1.5 px-3 text-right">Frames</th>
                <th className="py-1.5 px-3 text-right">Percentage</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#DADCE0]/60 dark:divide-[#383D43]/60">
              {(data?.confidenceBreakdown ?? []).map((c) => (
                <tr key={c.level}>
                  <td className="py-1.5 px-3 font-medium">
                    <span
                      className={
                        c.level === 'High'
                          ? 'text-[#1E6B3A] dark:text-[#74C690]'
                          : c.level === 'Medium'
                          ? 'text-[#8A6D00] dark:text-[#E6C75A]'
                          : 'text-[#B91C1C] dark:text-[#F87171]'
                      }
                    >
                      {c.level}
                    </span>
                  </td>
                  <td className="py-1.5 px-3 text-right font-mono">{c.count}</td>
                  <td className="py-1.5 px-3 text-right font-mono">{c.percentage}%</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>

        <section className="bg-[#FFFFFF] dark:bg-[#202328] border border-[#DADCE0] dark:border-[#383D43]">
          <div className="h-7 px-3 border-b border-[#DADCE0] dark:border-[#383D43] bg-[#F4F5F6] dark:bg-[#1A1D21] flex items-center text-[11.5px] font-semibold">
            Detection Methods Used
          </div>
          <table className="w-full border-collapse text-[12px] tabular-nums">
            <thead>
              <tr className="border-b border-[#DADCE0] dark:border-[#383D43] text-left text-[11px] text-[#70757A] dark:text-[#9AA0A6]">
                <th className="py-1.5 px-3">Method</th>
                <th className="py-1.5 px-3 text-right">Frames</th>
                <th className="py-1.5 px-3 text-right">%</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#DADCE0]/60 dark:divide-[#383D43]/60">
              {(data?.methodBreakdown ?? []).map((m) => (
                <tr key={m.method}>
                  <td className="py-1.5 px-3">{m.method}</td>
                  <td className="py-1.5 px-3 text-right font-mono">{m.count}</td>
                  <td className="py-1.5 px-3 text-right font-mono">{m.percentage}%</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      </div>

      {/* Multi-Layer Protocol Stacks */}
      <section className="bg-[#FFFFFF] dark:bg-[#202328] border border-[#DADCE0] dark:border-[#383D43]">
        <div className="h-7 px-3 border-b border-[#DADCE0] dark:border-[#383D43] bg-[#F4F5F6] dark:bg-[#1A1D21] flex items-center text-[11.5px] font-semibold">
          Multi-Layer Protocol Stacks
        </div>
        <table className="w-full border-collapse text-[12px] font-mono tabular-nums">
          <thead>
            <tr className="border-b border-[#DADCE0] dark:border-[#383D43] text-left font-sans text-[11px] text-[#70757A] dark:text-[#9AA0A6]">
              <th className="py-1.5 px-3">Observed Layer Stack</th>
              <th className="py-1.5 px-3 text-right">Frames</th>
              <th className="py-1.5 px-3 text-right">Volume</th>
              <th className="py-1.5 px-3 text-right">Share</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#DADCE0]/60 dark:divide-[#383D43]/60">
            {(data?.multiLayerCombinations ?? []).map((st) => (
              <tr key={st.stack} className="hover:bg-[#F4F5F6] dark:hover:bg-[#2A2E35]">
                <td className="py-1.5 px-3">{st.stack}</td>
                <td className="py-1.5 px-3 text-right">{st.count}</td>
                <td className="py-1.5 px-3 text-right">{formatBytes(st.bytes)}</td>
                <td className="py-1.5 px-3 text-right">{st.percentage}%</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>

      {/* Unclassified / Unknown Traffic Samples */}
      <section className="bg-[#FFFFFF] dark:bg-[#202328] border border-[#DADCE0] dark:border-[#383D43]">
        <div className="h-7 px-3 border-b border-[#DADCE0] dark:border-[#383D43] bg-[#F4F5F6] dark:bg-[#1A1D21] flex items-center justify-between text-[11.5px] font-semibold">
          <span>Unknown / Unclassified Traffic Samples</span>
          <button
            type="button"
            onClick={() => onFilterPackets('unknown')}
            className="font-normal text-[#1D5CA4] dark:text-[#7AB3F0] hover:underline cursor-pointer"
          >
            Filter unknown packets
          </button>
        </div>
        {(data?.unknownSamples ?? []).length === 0 ? (
          <div className="p-4 text-[12px] text-[#70757A] dark:text-[#9AA0A6]">
            All captured packets matched a known protocol dissector.
          </div>
        ) : (
          <table className="w-full border-collapse text-[12px] font-mono tabular-nums">
            <thead>
              <tr className="border-b border-[#DADCE0] dark:border-[#383D43] text-left font-sans text-[11px] text-[#70757A] dark:text-[#9AA0A6]">
                <th className="py-1.5 px-3 text-right w-14">No.</th>
                <th className="py-1.5 px-3">Source</th>
                <th className="py-1.5 px-3">Destination</th>
                <th className="py-1.5 px-3 text-right">Length</th>
                <th className="py-1.5 px-3">Reason / Info</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#DADCE0]/60 dark:divide-[#383D43]/60">
              {data?.unknownSamples.map((pkt) => (
                <tr
                  key={pkt.id}
                  onClick={() => onInspectPacket(pkt)}
                  className="hover:bg-[#DCEBFA] dark:hover:bg-[#263A50] cursor-pointer"
                >
                  <td className="py-1.5 px-3 text-right">{pkt.no}</td>
                  <td className="py-1.5 px-3">{pkt.srcIp}</td>
                  <td className="py-1.5 px-3">{pkt.dstIp}</td>
                  <td className="py-1.5 px-3 text-right">{pkt.length}</td>
                  <td className="py-1.5 px-3">{pkt.info}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </div>
  );
}
