import { useRef } from 'react';
import {
  Activity,
  FolderOpen,
  Moon,
  Play,
  RotateCw,
  Save,
  Settings,
  Square,
  Sun,
} from 'lucide-react';
import type { CaptureStatus, NetworkInterfaceInfo } from '../../shared/types';

interface TopBarProps {
  interfaces: NetworkInterfaceInfo[];
  selectedInterface: string;
  onSelectInterface: (name: string) => void;
  status: CaptureStatus | null;
  darkMode: boolean;
  onToggleTheme: () => void;
  onStart: () => void;
  onStop: () => void;
  onRestart: () => void;
  onUploadFile: (file: File) => void;
  onSaveCapture: () => void;
  onOpenSettings: () => void;
  busy: boolean;
}

export function TopBar({
  interfaces,
  selectedInterface,
  onSelectInterface,
  status,
  darkMode,
  onToggleTheme,
  onStart,
  onStop,
  onRestart,
  onUploadFile,
  onSaveCapture,
  onOpenSettings,
  busy,
}: TopBarProps) {
  const fileRef = useRef<HTMLInputElement>(null);
  const running = status?.running ?? false;

  const statusText = running
    ? status?.mode === 'live'
      ? 'Capturing (Live)'
      : 'Replaying (Sample PCAP)'
    : 'Stopped';

  return (
    <header className="h-12 shrink-0 bg-[#FFFFFF] dark:bg-[#202328] border-b border-[#DADCE0] dark:border-[#383D43] px-3 flex items-center justify-between gap-3 select-none">
      {/* Left: Brand & Interface */}
      <div className="flex items-center gap-3 min-w-0">
        <div className="flex items-center gap-2 shrink-0">
          <div className="w-6 h-6 bg-[#1D5CA4] dark:bg-[#3B7AC4] flex items-center justify-center rounded-sm">
            <Activity className="w-3.5 h-3.5 text-white" strokeWidth={2.2} />
          </div>
          <span className="font-semibold text-[14px] tracking-tight text-[#202124] dark:text-[#E6E8EB] whitespace-nowrap">
            NetClassify
          </span>
        </div>

        <span className="h-4 w-px bg-[#DADCE0] dark:bg-[#383D43] shrink-0 hidden sm:block" />

        <div className="hidden md:flex items-center gap-1.5 min-w-0">
          <label htmlFor="topbar-iface" className="text-[11px] text-[#70757A] dark:text-[#9AA0A6] whitespace-nowrap">
            Interface
          </label>
          <select
            id="topbar-iface"
            value={selectedInterface}
            onChange={(e) => onSelectInterface(e.target.value)}
            className="h-7 px-2 text-[12px] font-mono bg-[#F4F5F6] dark:bg-[#17191C] border border-[#DADCE0] dark:border-[#383D43] text-[#202124] dark:text-[#E6E8EB] rounded-sm focus:outline-none focus:border-[#1D5CA4] max-w-[230px] truncate"
          >
            {interfaces.map((iface) => (
              <option key={iface.name} value={iface.name}>
                {iface.name} {iface.ipv4 ? `(${iface.ipv4})` : ''}
              </option>
            ))}
          </select>
        </div>

        <span className="h-4 w-px bg-[#DADCE0] dark:bg-[#383D43] shrink-0 hidden lg:block" />

        <div className="hidden lg:flex items-center gap-2 text-[12px] whitespace-nowrap">
          <span
            className={
              running
                ? 'font-medium text-[#1E6B3A] dark:text-[#74C690]'
                : 'text-[#70757A] dark:text-[#9AA0A6]'
            }
          >
            {statusText}
          </span>
          {!status?.liveCaptureSupported && (
            <>
              <span className="text-[#DADCE0] dark:text-[#383D43]">|</span>
              <span className="text-[11px] text-[#8A6D00] dark:text-[#E6C75A]">
                Sample PCAP Mode
              </span>
            </>
          )}
        </div>
      </div>

      {/* Right: Capture Controls & Utilities */}
      <div className="flex items-center gap-1 shrink-0">
        <button
          onClick={onStart}
          disabled={running || busy}
          title="Start Capture (Sample PCAP stream when raw sockets unavailable)"
          className="h-7 px-2.5 flex items-center gap-1.5 text-[12px] font-medium border border-[#DADCE0] dark:border-[#383D43] rounded-sm bg-[#FFFFFF] dark:bg-[#202328] text-[#1E6B3A] dark:text-[#74C690] hover:bg-[#EDF7F0] dark:hover:bg-[#1C2A22] disabled:opacity-40 disabled:cursor-not-allowed whitespace-nowrap shrink-0 cursor-pointer transition-colors"
        >
          <Play className="w-3.5 h-3.5" />
          <span className="hidden sm:inline">Start</span>
        </button>

        <button
          onClick={onStop}
          disabled={!running || busy}
          title="Stop Capture"
          className="h-7 px-2.5 flex items-center gap-1.5 text-[12px] font-medium border border-[#DADCE0] dark:border-[#383D43] rounded-sm bg-[#FFFFFF] dark:bg-[#202328] text-[#B91C1C] dark:text-[#F87171] hover:bg-[#FEF2F2] dark:hover:bg-[#311F21] disabled:opacity-40 disabled:cursor-not-allowed whitespace-nowrap shrink-0 cursor-pointer transition-colors"
        >
          <Square className="w-3.5 h-3.5" />
          <span className="hidden sm:inline">Stop</span>
        </button>

        <button
          onClick={onRestart}
          disabled={busy}
          title="Restart Capture"
          className="h-7 px-2 flex items-center gap-1.5 text-[12px] border border-[#DADCE0] dark:border-[#383D43] rounded-sm bg-[#FFFFFF] dark:bg-[#202328] text-[#202124] dark:text-[#E6E8EB] hover:bg-[#F4F5F6] dark:hover:bg-[#2A2E35] disabled:opacity-40 whitespace-nowrap shrink-0 cursor-pointer transition-colors"
        >
          <RotateCw className="w-3.5 h-3.5" />
          <span className="hidden xl:inline">Restart</span>
        </button>

        <span className="h-4 w-px bg-[#DADCE0] dark:bg-[#383D43] mx-1 shrink-0" />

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
          onClick={() => fileRef.current?.click()}
          disabled={busy}
          title="Open PCAP or PCAPNG File"
          className="h-7 px-2.5 flex items-center gap-1.5 text-[12px] border border-[#DADCE0] dark:border-[#383D43] rounded-sm bg-[#FFFFFF] dark:bg-[#202328] text-[#202124] dark:text-[#E6E8EB] hover:bg-[#F4F5F6] dark:hover:bg-[#2A2E35] disabled:opacity-40 whitespace-nowrap shrink-0 cursor-pointer transition-colors"
        >
          <FolderOpen className="w-3.5 h-3.5" />
          <span className="hidden md:inline">Open PCAP</span>
        </button>

        <button
          onClick={onSaveCapture}
          disabled={busy || (status?.totalPackets ?? 0) === 0}
          title="Save Current Capture to History"
          className="h-7 px-2.5 flex items-center gap-1.5 text-[12px] border border-[#DADCE0] dark:border-[#383D43] rounded-sm bg-[#FFFFFF] dark:bg-[#202328] text-[#202124] dark:text-[#E6E8EB] hover:bg-[#F4F5F6] dark:hover:bg-[#2A2E35] disabled:opacity-40 whitespace-nowrap shrink-0 cursor-pointer transition-colors"
        >
          <Save className="w-3.5 h-3.5" />
          <span className="hidden md:inline">Save</span>
        </button>

        <span className="h-4 w-px bg-[#DADCE0] dark:bg-[#383D43] mx-1 shrink-0" />

        <button
          onClick={onToggleTheme}
          title={darkMode ? 'Switch to Light Theme' : 'Switch to Dark Theme'}
          className="h-7 w-7 flex items-center justify-center border border-[#DADCE0] dark:border-[#383D43] rounded-sm bg-[#FFFFFF] dark:bg-[#202328] text-[#202124] dark:text-[#E6E8EB] hover:bg-[#F4F5F6] dark:hover:bg-[#2A2E35] cursor-pointer transition-colors"
        >
          {darkMode ? <Sun className="w-3.5 h-3.5" /> : <Moon className="w-3.5 h-3.5" />}
        </button>

        <button
          onClick={onOpenSettings}
          title="Settings"
          className="h-7 w-7 flex items-center justify-center border border-[#DADCE0] dark:border-[#383D43] rounded-sm bg-[#FFFFFF] dark:bg-[#202328] text-[#202124] dark:text-[#E6E8EB] hover:bg-[#F4F5F6] dark:hover:bg-[#2A2E35] cursor-pointer transition-colors"
        >
          <Settings className="w-3.5 h-3.5" />
        </button>
      </div>
    </header>
  );
}
