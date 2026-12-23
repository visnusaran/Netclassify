/**
 * Restrained Wireshark-inspired protocol row tints and chart colors
 * calibrated for both light and dark themes.
 */
export function getProtocolRowClass(protocol: string, isSelected: boolean): string {
  if (isSelected) {
    return 'bg-[#DCEBFA] dark:bg-[#263A50] text-[#202124] dark:text-[#E6E8EB]';
  }
  switch (protocol) {
    case 'TCP':
      return 'bg-[#EEF4FC] hover:bg-[#E1ECFA] dark:bg-[#1E2733] dark:hover:bg-[#253242]';
    case 'UDP':
      return 'bg-[#EDF7F0] hover:bg-[#DFF1E5] dark:bg-[#1C2A22] dark:hover:bg-[#22352B]';
    case 'HTTP':
      return 'bg-[#FDF3E8] hover:bg-[#FBE7D0] dark:bg-[#2E251B] dark:hover:bg-[#3A2E21]';
    case 'DNS':
      return 'bg-[#F3F0FA] hover:bg-[#E9E3F5] dark:bg-[#252130] dark:hover:bg-[#2E283D]';
    case 'TLS':
      return 'bg-[#F1F3F5] hover:bg-[#E6E9ED] dark:bg-[#24272C] dark:hover:bg-[#2D3138]';
    case 'ICMP':
      return 'bg-[#FCF8E3] hover:bg-[#F9F0C7] dark:bg-[#2E2A1B] dark:hover:bg-[#3A3420]';
    case 'ARP':
      return 'bg-[#F5F2EB] hover:bg-[#ECE6D8] dark:bg-[#29261F] dark:hover:bg-[#332F25]';
    default:
      return 'bg-[#F8F9FA] hover:bg-[#EDEEF0] dark:bg-[#202328] dark:hover:bg-[#292D33]';
  }
}

export function getProtocolTextColor(protocol: string): string {
  switch (protocol) {
    case 'TCP': return 'text-[#1D5CA4] dark:text-[#7AB3F0]';
    case 'UDP': return 'text-[#1E6B3A] dark:text-[#74C690]';
    case 'HTTP': return 'text-[#A6530A] dark:text-[#F0A868]';
    case 'DNS': return 'text-[#5A3F9E] dark:text-[#B49DF0]';
    case 'TLS': return 'text-[#495057] dark:text-[#B0B6BD]';
    case 'ICMP': return 'text-[#8A6D00] dark:text-[#E6C75A]';
    case 'ARP': return 'text-[#6B5B3E] dark:text-[#C7B390]';
    default: return 'text-[#5F6368] dark:text-[#9AA0A6]';
  }
}

export const PROTOCOL_CHART_COLORS: Record<string, string> = {
  TCP: '#2B6CB0',
  UDP: '#2F855A',
  HTTP: '#C05621',
  TLS: '#6B7280',
  DNS: '#6B46C1',
  ICMP: '#B7791F',
  ARP: '#8B7355',
  Unknown: '#9AA0A6',
};
