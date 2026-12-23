import { useRef } from 'react';
import { Download, FolderOpen, PlayCircle, Trash2 } from 'lucide-react';
import type { CaptureRecord } from '../../../shared/types';
import { formatBytes, formatTimestamp } from '../../lib/api';

interface CaptureHistoryViewProps {
  captures: CaptureRecord[];
  activeCaptureId: string | null;
  onOpenCapture: (id: string) => void;
  onDeleteCapture: (id: string) => void;
  onUploadFile: (file: File) => void;
}

export function CaptureHistoryView({
  captures,
  activeCaptureId,
  onOpenCapture,
  onDeleteCapture,
  onUploadFile,
}: CaptureHistoryViewProps) {
  const fileRef = useRef<HTMLInputElement>(null);

  return (
    <div className="p-3 space-y-3 overflow-y-auto h-full">
      <div className="pb-2 border-b border-[#DADCE0] dark:border-[#383D43] flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-[15px] font-semibold">Capture History</h1>
          <p className="text-[12px] text-[#70757A] dark:text-[#9AA0A6]">
            Reopen saved captures, download binary PCAP files, upload external captures, or remove old records.
          </p>
        </div>

        <div>
          <input
            ref={fileRef}
            type="file"
            accept=".pcap,.pcapng,.cap"
            className="hidden"
            onChange={(e) => {
              const file = e.target.files?.[0];
              if (file) {
                onUploadFile(file);
                e.target.value = '';
              }
            }}
          />
          <button
            type="button"
            onClick={() => fileRef.current?.click()}
            className="h-7 px-3 flex items-center gap-1.5 bg-[#1D5CA4] hover:bg-[#174C88] text-white text-[12px] font-medium rounded-sm cursor-pointer"
          >
            <FolderOpen className="w-3.5 h-3.5" />
            Upload PCAP / PCAPNG
          </button>
        </div>
      </div>

      <section className="bg-[#FFFFFF] dark:bg-[#202328] border border-[#DADCE0] dark:border-[#383D43]">
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-[12px] tabular-nums">
            <thead>
              <tr className="bg-[#F4F5F6] dark:bg-[#1A1D21] border-b border-[#DADCE0] dark:border-[#383D43] text-left text-[11px] text-[#70757A] dark:text-[#9AA0A6]">
                <th className="py-1.5 px-3">Capture Name</th>
                <th className="py-1.5 px-3">Start Time</th>
                <th className="py-1.5 px-3">End Time</th>
                <th className="py-1.5 px-3">Interface / Source</th>
                <th className="py-1.5 px-3 text-right">Packets</th>
                <th className="py-1.5 px-3 text-right">File Size</th>
                <th className="py-1.5 px-3">Status</th>
                <th className="py-1.5 px-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#DADCE0]/60 dark:divide-[#383D43]/60">
              {captures.map((cap) => {
                const isActive = cap.id === activeCaptureId;
                return (
                  <tr
                    key={cap.id}
                    className={
                      isActive
                        ? 'bg-[#DCEBFA]/70 dark:bg-[#263A50]/70'
                        : 'hover:bg-[#F4F5F6] dark:hover:bg-[#2A2E35]'
                    }
                  >
                    <td className="py-2 px-3">
                      <div className="font-semibold text-[#202124] dark:text-[#E6E8EB]">
                        {cap.name}
                      </div>
                      <div className="text-[11px] text-[#70757A] dark:text-[#9AA0A6] font-mono">
                        {cap.fileName}
                      </div>
                    </td>
                    <td className="py-2 px-3 font-mono text-[11.5px] whitespace-nowrap">
                      {formatTimestamp(cap.startTime)}
                    </td>
                    <td className="py-2 px-3 font-mono text-[11.5px] whitespace-nowrap">
                      {formatTimestamp(cap.endTime)}
                    </td>
                    <td className="py-2 px-3 font-mono text-[11.5px]">{cap.interfaceName}</td>
                    <td className="py-2 px-3 text-right font-mono">{cap.totalPackets.toLocaleString()}</td>
                    <td className="py-2 px-3 text-right font-mono">{formatBytes(cap.fileSizeBytes)}</td>
                    <td className="py-2 px-3 capitalize text-[11.5px]">
                      {cap.status === 'sample' ? 'Sample PCAP' : cap.status}
                    </td>
                    <td className="py-2 px-3">
                      <div className="flex items-center justify-end gap-1.5">
                        <button
                          type="button"
                          onClick={() => onOpenCapture(cap.id)}
                          title="Open and analyze"
                          className="h-6 px-2 flex items-center gap-1 border border-[#DADCE0] dark:border-[#383D43] bg-[#FFFFFF] dark:bg-[#17191C] hover:bg-[#DCEBFA] dark:hover:bg-[#263A50] rounded-xs text-[11px] cursor-pointer"
                        >
                          <PlayCircle className="w-3 h-3" />
                          Analyze
                        </button>
                        <a
                          href={`/api/export/pcap?captureId=${encodeURIComponent(cap.id)}`}
                          download
                          title="Download PCAP"
                          className="h-6 px-2 flex items-center gap-1 border border-[#DADCE0] dark:border-[#383D43] bg-[#FFFFFF] dark:bg-[#17191C] hover:bg-[#F4F5F6] dark:hover:bg-[#2A2E35] rounded-xs text-[11px]"
                        >
                          <Download className="w-3 h-3" />
                          PCAP
                        </a>
                        {cap.status !== 'sample' && (
                          <button
                            type="button"
                            onClick={() => onDeleteCapture(cap.id)}
                            title="Delete capture"
                            className="h-6 w-6 flex items-center justify-center border border-[#DADCE0] dark:border-[#383D43] bg-[#FFFFFF] dark:bg-[#17191C] text-[#B91C1C] dark:text-[#F87171] hover:bg-[#FEF2F2] dark:hover:bg-[#311F21] rounded-xs cursor-pointer"
                          >
                            <Trash2 className="w-3 h-3" />
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
