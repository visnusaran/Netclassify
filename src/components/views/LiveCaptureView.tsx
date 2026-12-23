import { useRef, useState } from 'react';
import {
  AlertTriangle,
  FolderOpen,
  Pause,
  Play,
  RotateCw,
  Save,
  Square,
  Trash2,
} from 'lucide-react';
import type { CaptureRecord, CaptureStatus, NetworkInterfaceInfo } from '../../../shared/types';
import { formatBytes, formatDuration } from '../../lib/api';

interface LiveCaptureViewProps {
  interfaces: NetworkInterfaceInfo[];
  selectedInterface: string;
  onSelectInterface: (name: string) => void;
  status: CaptureStatus | null;
  captures: CaptureRecord[];
  displayPaused: boolean;
  onTogglePauseDisplay: () => void;
  onStart: (captureFilter: string, sampleId?: string) => void;
  onStop: () => void;
  onRestart: () => void;
  onClear: () => void;
  onSave: () => void;
  onUploadFile: (file: File) => void;
  busy: boolean;
}

export function LiveCaptureView({
  interfaces,
  selectedInterface,
  onSelectInterface,
  status,
  captures,
  displayPaused,
  onTogglePauseDisplay,
  onStart,
  onStop,
  onRestart,
  onClear,
  onSave,
  onUploadFile,
  busy,
}: LiveCaptureViewProps) {
  const [captureFilter, setCaptureFilter] = useState(status?.captureFilter || '');
  const [sampleId, setSampleId] = useState('sample-enterprise-mixed');
  const fileRef = useRef<HTMLInputElement>(null);

  const sampleList = captures.filter((c) => c.status === 'sample');
  const running = status?.running ?? false;

  return (
    <div className="p-3 space-y-3 overflow-y-auto h-full">
      <div className="pb-2 border-b border-[#DADCE0] dark:border-[#383D43] flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-[15px] font-semibold text-[#202124] dark:text-[#E6E8EB]">
            Live Capture
          </h1>
          <p className="text-[12px] text-[#70757A] dark:text-[#9AA0A6]">
            Select a network interface, optionally configure a BPF capture filter, and control packet collection.
          </p>
        </div>
        <span
          className={`text-[12px] font-medium font-mono ${
            running ? 'text-[#1E6B3A] dark:text-[#74C690]' : 'text-[#70757A] dark:text-[#9AA0A6]'
          }`}
        >
          {running
            ? status?.mode === 'live'
              ? 'ACTIVE · LIVE INTERFACE'
              : 'ACTIVE · SAMPLE PCAP REPLAY'
            : 'STOPPED'}
        </span>
      </div>

      {/* Honest Privilege / Environment Notice */}
      {!status?.liveCaptureSupported && (
        <div className="p-2.5 bg-[#FCF8E3] dark:bg-[#2E2A1B] border border-[#DADCE0] dark:border-[#383D43] text-[12px] text-[#6B5400] dark:text-[#E6C75A] flex items-start gap-2">
          <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
          <div className="space-y-1">
            <div className="font-semibold">Raw Socket Capture Unavailable — Sample PCAP Mode Active</div>
            <p className="leading-snug">
              {status?.liveCaptureReason} Real packets streamed when clicking Start are parsed from genuine binary <span className="font-mono">.pcap</span> sample files rather than fabricated rows. Live kernel capture requires root/Administrator privileges (<span className="font-mono">CAP_NET_RAW</span>) and <span className="font-mono">tcpdump</span>.
            </p>
          </div>
        </div>
      )}

      {/* Capture Metrics Bar */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 border border-[#DADCE0] dark:border-[#383D43] bg-[#FFFFFF] dark:bg-[#202328]">
        {[
          { label: 'Capture Status', val: running ? (displayPaused ? 'Running (Paused UI)' : 'Running') : 'Stopped' },
          { label: 'Elapsed Time', val: formatDuration(status?.elapsedSeconds ?? 0) },
          { label: 'Total Packets', val: (status?.totalPackets ?? 0).toLocaleString() },
          { label: 'Total Bytes', val: formatBytes(status?.totalBytes ?? 0) },
          { label: 'Packet Rate', val: `${status?.packetRate ?? 0} pkt/s` },
          { label: 'Interface', val: selectedInterface || '—' },
        ].map((item, i) => (
          <div
            key={item.label}
            className={`px-3 py-2 border-r border-b lg:border-b-0 border-[#DADCE0] dark:border-[#383D43] ${
              i === 5 ? 'lg:border-r-0' : ''
            }`}
          >
            <div className="text-[11px] text-[#70757A] dark:text-[#9AA0A6]">{item.label}</div>
            <div className="font-mono text-[13.5px] font-semibold tabular-nums truncate">
              {item.val}
            </div>
          </div>
        ))}
      </div>

      {/* Capture Configuration & Controls */}
      <section className="bg-[#FFFFFF] dark:bg-[#202328] border border-[#DADCE0] dark:border-[#383D43]">
        <div className="h-7 px-3 border-b border-[#DADCE0] dark:border-[#383D43] bg-[#F4F5F6] dark:bg-[#1A1D21] flex items-center text-[11.5px] font-semibold">
          Capture Configuration
        </div>
        <div className="p-3 space-y-3">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            <label className="block space-y-1">
              <span className="text-[11.5px] font-medium text-[#202124] dark:text-[#E6E8EB]">
                Network Interface
              </span>
              <select
                value={selectedInterface}
                onChange={(e) => onSelectInterface(e.target.value)}
                className="w-full h-8 px-2 text-[12px] font-mono bg-[#F4F5F6] dark:bg-[#17191C] border border-[#DADCE0] dark:border-[#383D43] rounded-sm focus:outline-none focus:border-[#1D5CA4]"
              >
                {interfaces.map((iface) => (
                  <option key={iface.name} value={iface.name}>
                    {iface.label}
                  </option>
                ))}
              </select>
            </label>

            <label className="block space-y-1">
              <span className="text-[11.5px] font-medium text-[#202124] dark:text-[#E6E8EB]">
                Capture Filter (BPF Syntax — Pre-Capture)
              </span>
              <input
                type="text"
                value={captureFilter}
                onChange={(e) => setCaptureFilter(e.target.value)}
                placeholder="e.g. tcp or port 443 or host 192.168.1.5"
                className="w-full h-8 px-2 text-[12px] font-mono bg-[#F4F5F6] dark:bg-[#17191C] border border-[#DADCE0] dark:border-[#383D43] rounded-sm focus:outline-none focus:border-[#1D5CA4]"
              />
            </label>

            {!status?.liveCaptureSupported && (
              <label className="block space-y-1">
                <span className="text-[11.5px] font-medium text-[#202124] dark:text-[#E6E8EB]">
                  Sample PCAP Source (Demo Replay)
                </span>
                <select
                  value={sampleId}
                  onChange={(e) => setSampleId(e.target.value)}
                  className="w-full h-8 px-2 text-[12px] bg-[#F4F5F6] dark:bg-[#17191C] border border-[#DADCE0] dark:border-[#383D43] rounded-sm focus:outline-none focus:border-[#1D5CA4]"
                >
                  {sampleList.map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.name} ({s.totalPackets} pkts)
                    </option>
                  ))}
                </select>
              </label>
            )}
          </div>

          <div className="text-[11px] text-[#70757A] dark:text-[#9AA0A6]">
            Capture filters apply <span className="font-medium">before</span> packets enter the buffer (supported BPF subset: <span className="font-mono">tcp, udp, icmp, port N, src port N, dst port N, host IP, and, or, not</span>). Use the Display Filter bar on Packet Analysis for post-capture inspection.
          </div>

          <div className="flex flex-wrap items-center gap-2 pt-1">
            <button
              type="button"
              disabled={running || busy}
              onClick={() => onStart(captureFilter, sampleId)}
              className="h-8 px-3.5 flex items-center gap-1.5 bg-[#1E6B3A] hover:bg-[#17552E] text-white text-[12px] font-medium rounded-sm disabled:opacity-40 cursor-pointer"
            >
              <Play className="w-3.5 h-3.5" />
              Start Capture
            </button>

            <button
              type="button"
              disabled={!running || busy}
              onClick={onStop}
              className="h-8 px-3 flex items-center gap-1.5 bg-[#B91C1C] hover:bg-[#991B1B] text-white text-[12px] font-medium rounded-sm disabled:opacity-40 cursor-pointer"
            >
              <Square className="w-3.5 h-3.5" />
              Stop Capture
            </button>

            <button
              type="button"
              disabled={busy}
              onClick={onRestart}
              className="h-8 px-3 flex items-center gap-1.5 border border-[#DADCE0] dark:border-[#383D43] bg-[#FFFFFF] dark:bg-[#202328] hover:bg-[#F4F5F6] dark:hover:bg-[#2A2E35] text-[12px] rounded-sm cursor-pointer"
            >
              <RotateCw className="w-3.5 h-3.5" />
              Restart
            </button>

            <button
              type="button"
              onClick={onTogglePauseDisplay}
              className={`h-8 px-3 flex items-center gap-1.5 border rounded-sm text-[12px] cursor-pointer ${
                displayPaused
                  ? 'border-[#B7791F] bg-[#FCF8E3] dark:bg-[#2E2A1B] text-[#8A6D00] dark:text-[#E6C75A]'
                  : 'border-[#DADCE0] dark:border-[#383D43] bg-[#FFFFFF] dark:bg-[#202328] hover:bg-[#F4F5F6] dark:hover:bg-[#2A2E35]'
              }`}
            >
              <Pause className="w-3.5 h-3.5" />
              {displayPaused ? 'Resume Display Updates' : 'Pause Display Updates'}
            </button>

            <button
              type="button"
              disabled={busy}
              onClick={onClear}
              className="h-8 px-3 flex items-center gap-1.5 border border-[#DADCE0] dark:border-[#383D43] bg-[#FFFFFF] dark:bg-[#202328] hover:bg-[#F4F5F6] dark:hover:bg-[#2A2E35] text-[12px] rounded-sm cursor-pointer"
            >
              <Trash2 className="w-3.5 h-3.5" />
              Clear Packet List
            </button>

            <button
              type="button"
              disabled={busy || (status?.totalPackets ?? 0) === 0}
              onClick={onSave}
              className="h-8 px-3 flex items-center gap-1.5 border border-[#DADCE0] dark:border-[#383D43] bg-[#FFFFFF] dark:bg-[#202328] hover:bg-[#F4F5F6] dark:hover:bg-[#2A2E35] text-[12px] rounded-sm disabled:opacity-40 cursor-pointer"
            >
              <Save className="w-3.5 h-3.5" />
              Save Packets
            </button>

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
              className="h-8 px-3 flex items-center gap-1.5 border border-[#DADCE0] dark:border-[#383D43] bg-[#FFFFFF] dark:bg-[#202328] hover:bg-[#F4F5F6] dark:hover:bg-[#2A2E35] text-[12px] rounded-sm cursor-pointer"
            >
              <FolderOpen className="w-3.5 h-3.5" />
              Open Existing PCAP
            </button>
          </div>
        </div>
      </section>

      {/* Detected OS Network Interfaces Table */}
      <section className="bg-[#FFFFFF] dark:bg-[#202328] border border-[#DADCE0] dark:border-[#383D43]">
        <div className="h-7 px-3 border-b border-[#DADCE0] dark:border-[#383D43] bg-[#F4F5F6] dark:bg-[#1A1D21] flex items-center justify-between text-[11.5px] font-semibold">
          <span>Detected Network Interfaces</span>
          <span className="font-normal text-[#70757A] dark:text-[#9AA0A6]">{interfaces.length} discovered</span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-[12px]">
            <thead>
              <tr className="bg-[#F4F5F6]/60 dark:bg-[#1A1D21]/60 border-b border-[#DADCE0] dark:border-[#383D43] text-left text-[11px] text-[#70757A] dark:text-[#9AA0A6]">
                <th className="py-1.5 px-3">Interface</th>
                <th className="py-1.5 px-3">Type</th>
                <th className="py-1.5 px-3">IPv4 Address</th>
                <th className="py-1.5 px-3">IPv6 Address</th>
                <th className="py-1.5 px-3">MAC Address</th>
                <th className="py-1.5 px-3">Action</th>
              </tr>
            </thead>
            <tbody className="font-mono divide-y divide-[#DADCE0]/60 dark:divide-[#383D43]/60">
              {interfaces.map((iface) => {
                const selected = iface.name === selectedInterface;
                return (
                  <tr
                    key={iface.name}
                    className={
                      selected
                        ? 'bg-[#DCEBFA] dark:bg-[#263A50]'
                        : 'hover:bg-[#F4F5F6] dark:hover:bg-[#2A2E35]'
                    }
                  >
                    <td className="py-1.5 px-3 font-semibold">{iface.name}</td>
                    <td className="py-1.5 px-3 font-sans">
                      {iface.internal ? 'Loopback' : 'External'}
                    </td>
                    <td className="py-1.5 px-3">{iface.ipv4 || '—'}</td>
                    <td className="py-1.5 px-3 truncate max-w-[200px]">{iface.ipv6 || '—'}</td>
                    <td className="py-1.5 px-3">{iface.mac || '—'}</td>
                    <td className="py-1.5 px-3 font-sans">
                      <button
                        type="button"
                        onClick={() => onSelectInterface(iface.name)}
                        className="text-[11.5px] text-[#1D5CA4] dark:text-[#7AB3F0] hover:underline cursor-pointer"
                      >
                        {selected ? 'Selected' : 'Select'}
                      </button>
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
