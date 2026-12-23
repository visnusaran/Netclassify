import {
  ArrowLeftRight,
  BarChart3,
  FileText,
  Globe,
  History,
  Layers,
  LayoutDashboard,
  ListFilter,
  Network,
  Radio,
  Settings,
} from 'lucide-react';

export type NavSection =
  | 'overview'
  | 'live-capture'
  | 'packet-analysis'
  | 'statistics'
  | 'conversations'
  | 'endpoints'
  | 'http-analysis'
  | 'classification'
  | 'history'
  | 'reports'
  | 'settings';

export const NAV_ITEMS: Array<{
  id: NavSection;
  label: string;
  icon: typeof LayoutDashboard;
}> = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'live-capture', label: 'Live Capture', icon: Radio },
  { id: 'packet-analysis', label: 'Packet Analysis', icon: ListFilter },
  { id: 'statistics', label: 'Protocol Statistics', icon: BarChart3 },
  { id: 'conversations', label: 'Conversations', icon: ArrowLeftRight },
  { id: 'endpoints', label: 'Endpoints', icon: Network },
  { id: 'http-analysis', label: 'HTTP Analysis', icon: Globe },
  { id: 'classification', label: 'Traffic Classification', icon: Layers },
  { id: 'history', label: 'Capture History', icon: History },
  { id: 'reports', label: 'Reports', icon: FileText },
  { id: 'settings', label: 'Settings', icon: Settings },
];

interface SidebarProps {
  active: NavSection;
  onSelect: (section: NavSection) => void;
  totalPackets: number;
}

export function Sidebar({ active, onSelect, totalPackets }: SidebarProps) {
  return (
    <aside className="w-[196px] shrink-0 bg-[#FFFFFF] dark:bg-[#202328] border-r border-[#DADCE0] dark:border-[#383D43] flex flex-col justify-between select-none overflow-y-auto">
      <nav className="py-2 flex flex-col">
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          const isActive = active === item.id;
          return (
            <button
              key={item.id}
              onClick={() => onSelect(item.id)}
              className={`h-8 px-3 flex items-center gap-2.5 text-[12.5px] text-left transition-colors cursor-pointer whitespace-nowrap border-y border-transparent ${
                isActive
                  ? 'bg-[#DCEBFA] dark:bg-[#263A50] text-[#1D5CA4] dark:text-[#7AB3F0] font-semibold'
                  : 'text-[#202124] dark:text-[#E6E8EB] hover:bg-[#F4F5F6] dark:hover:bg-[#2A2E35]'
              }`}
            >
              <Icon className="w-3.5 h-3.5 shrink-0 opacity-85" strokeWidth={1.9} />
              <span className="truncate">{item.label}</span>
            </button>
          );
        })}
      </nav>

      <div className="p-3 border-t border-[#DADCE0] dark:border-[#383D43] text-[11px] text-[#70757A] dark:text-[#9AA0A6] tabular-nums space-y-1">
        <div className="flex justify-between">
          <span>Frames</span>
          <span className="font-mono text-[#202124] dark:text-[#E6E8EB]">
            {totalPackets.toLocaleString()}
          </span>
        </div>
        <div className="flex justify-between">
          <span>Engine</span>
          <span className="font-mono text-[#202124] dark:text-[#E6E8EB]">PCAP/L2–L7</span>
        </div>
      </div>
    </aside>
  );
}
