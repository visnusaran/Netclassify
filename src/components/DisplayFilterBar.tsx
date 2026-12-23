import { useEffect, useMemo, useRef, useState } from 'react';
import { Check, ChevronDown, HelpCircle, History, Search, X, AlertCircle } from 'lucide-react';
import type { FilterValidationResult } from '../../shared/types';
import { api } from '../lib/api';

const AUTOCOMPLETE_TERMS = [
  'tcp',
  'udp',
  'http',
  'https',
  'tls',
  'dns',
  'icmp',
  'arp',
  'unknown',
  'ip.src ==',
  'ip.dst ==',
  'ip.addr ==',
  'ip.ttl ==',
  'tcp.port ==',
  'tcp.srcport ==',
  'tcp.dstport ==',
  'tcp.flags.syn == 1',
  'tcp.flags.ack == 1',
  'tcp.flags.fin == 1',
  'tcp.flags.rst == 1',
  'udp.port ==',
  'udp.srcport ==',
  'udp.dstport ==',
  'frame.len >',
  'frame.len <',
  'http.request.method == GET',
  'http.request.uri contains',
  'http.response.code == 200',
  'http.host ==',
  'tls.sni contains',
  'dns.qry.name contains',
  'icmp.type == 8',
];

const EXAMPLE_FILTERS = [
  { expr: 'tcp', desc: 'All TCP packets (including HTTP/TLS over TCP)' },
  { expr: 'udp', desc: 'All UDP datagrams (including DNS over UDP)' },
  { expr: 'http', desc: 'Application-layer parsed HTTP requests & responses' },
  { expr: 'tls', desc: 'Encrypted TLS/HTTPS handshake & app data records' },
  { expr: 'dns', desc: 'DNS queries and responses' },
  { expr: 'icmp', desc: 'ICMP echo requests, replies, and control messages' },
  { expr: 'ip.src == 192.168.1.5', desc: 'Packets originating from 192.168.1.5' },
  { expr: 'ip.addr == 192.168.1.20', desc: 'Traffic to or from 192.168.1.20' },
  { expr: 'tcp.port == 443 || udp.port == 53', desc: 'Combined HTTPS/TLS or DNS port filter' },
  { expr: 'tcp && ip.src == 192.168.1.5', desc: 'TCP packets from specific source IP' },
  { expr: 'frame.len > 500', desc: 'Frames larger than 500 bytes' },
  { expr: 'tcp.flags.syn == 1', desc: 'TCP SYN connection initiation packets' },
  { expr: 'tcp.flags.rst == 1', desc: 'TCP reset packets' },
  { expr: 'ip.ttl == 64', desc: 'Packets with TTL equal to 64' },
];

interface DisplayFilterBarProps {
  value: string;
  appliedValue: string;
  onChange: (val: string) => void;
  onApply: (val: string) => void;
  onClear: () => void;
  validation: FilterValidationResult | null;
  history: string[];
  matchCount: number;
  totalCount: number;
  filterTypeLabel?: string;
}

export function DisplayFilterBar({
  value,
  appliedValue,
  onChange,
  onApply,
  onClear,
  validation,
  history,
  matchCount,
  totalCount,
  filterTypeLabel = 'Display Filter',
}: DisplayFilterBarProps) {
  const [liveCheck, setLiveCheck] = useState<FilterValidationResult | null>(validation);
  const [showSuggestions, setShowSuggestions] = useState(false);
  const [showHistory, setShowHistory] = useState(false);
  const [showHelp, setShowHelp] = useState(false);
  const containerRef = useRef<HTMLDivElement>(null);

  // Debounced live syntax validation against backend safe parser
  useEffect(() => {
    const trimmed = value.trim();
    if (!trimmed) {
      setLiveCheck({ valid: true, fieldsUsed: [], normalized: '' });
      return;
    }
    const timer = setTimeout(() => {
      api
        .validateFilter(trimmed)
        .then((res) => setLiveCheck(res))
        .catch(() => {});
    }, 180);
    return () => clearTimeout(timer);
  }, [value]);

  useEffect(() => {
    const handler = (e: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(e.target as Node)) {
        setShowSuggestions(false);
        setShowHistory(false);
        setShowHelp(false);
      }
    };
    document.addEventListener('mousedown', handler);
    return () => document.removeEventListener('mousedown', handler);
  }, []);

  const currentToken = useMemo(() => {
    const parts = value.split(/(?:\s+|&&|\|\||[()])/);
    return (parts[parts.length - 1] || '').toLowerCase();
  }, [value]);

  const suggestions = useMemo(() => {
    if (!currentToken) return AUTOCOMPLETE_TERMS.slice(0, 10);
    return AUTOCOMPLETE_TERMS.filter((t) => t.toLowerCase().includes(currentToken)).slice(0, 10);
  }, [currentToken]);

  const insertSuggestion = (term: string) => {
    const trimmedEnd = value.trimEnd();
    if (!trimmedEnd || trimmedEnd.endsWith('&&') || trimmedEnd.endsWith('||') || trimmedEnd.endsWith('(')) {
      onChange(trimmedEnd ? `${trimmedEnd} ${term} ` : `${term} `);
    } else {
      const idx = Math.max(
        value.lastIndexOf(' '),
        value.lastIndexOf('&&') + 2,
        value.lastIndexOf('||') + 2,
        value.lastIndexOf('(') + 1
      );
      const prefix = idx > 0 ? value.slice(0, idx) : '';
      onChange(`${prefix}${prefix && !prefix.endsWith(' ') ? ' ' : ''}${term} `);
    }
    setShowSuggestions(false);
  };

  const isEmpty = !value.trim();
  const isValid = liveCheck ? liveCheck.valid : true;

  const inputBorderClass = isEmpty
    ? 'border-[#DADCE0] dark:border-[#383D43] bg-[#FFFFFF] dark:bg-[#17191C]'
    : isValid
    ? 'border-[#2F855A] dark:border-[#4EA36E] bg-[#EDF7F0]/60 dark:bg-[#1C2A22]'
    : 'border-[#C53030] dark:border-[#E56B6F] bg-[#FEF2F2]/70 dark:bg-[#311F21]';

  return (
    <div
      ref={containerRef}
      className="relative bg-[#F4F5F6] dark:bg-[#202328] border-b border-[#DADCE0] dark:border-[#383D43] px-2.5 py-1.5 flex flex-col gap-1"
    >
      <div className="flex items-center gap-1.5">
        <span className="text-[11px] font-medium text-[#70757A] dark:text-[#9AA0A6] whitespace-nowrap shrink-0 hidden sm:inline">
          {filterTypeLabel}
        </span>

        {/* Input wrapper */}
        <div className={`relative flex-1 flex items-center h-7 border rounded-sm px-2 ${inputBorderClass}`}>
          <Search className="w-3.5 h-3.5 text-[#70757A] dark:text-[#9AA0A6] mr-1.5 shrink-0" />
          <input
            type="text"
            value={value}
            spellCheck={false}
            autoComplete="off"
            placeholder="Apply a display filter... e.g. tcp && ip.src == 192.168.1.5 or http"
            onFocus={() => setShowSuggestions(true)}
            onChange={(e) => {
              onChange(e.target.value);
              setShowSuggestions(true);
              setShowHistory(false);
              setShowHelp(false);
            }}
            onKeyDown={(e) => {
              if (e.key === 'Enter') {
                setShowSuggestions(false);
                onApply(value);
              } else if (e.key === 'Escape') {
                setShowSuggestions(false);
                setShowHistory(false);
                setShowHelp(false);
              }
            }}
            className="w-full h-full bg-transparent text-[12px] font-mono text-[#202124] dark:text-[#E6E8EB] placeholder:text-[#70757A]/70 focus:outline-none"
          />

          {/* Status icon */}
          {!isEmpty && (
            <span
              className={`ml-1.5 shrink-0 ${
                isValid ? 'text-[#1E6B3A] dark:text-[#74C690]' : 'text-[#B91C1C] dark:text-[#F87171]'
              }`}
              title={isValid ? 'Valid display filter syntax' : liveCheck?.error || 'Invalid syntax'}
            >
              {isValid ? <Check className="w-3.5 h-3.5" /> : <AlertCircle className="w-3.5 h-3.5" />}
            </span>
          )}
        </div>

        {/* History button */}
        <button
          type="button"
          onClick={() => {
            setShowHistory((s) => !s);
            setShowSuggestions(false);
            setShowHelp(false);
          }}
          title="Filter History"
          className="h-7 px-2 flex items-center gap-1 border border-[#DADCE0] dark:border-[#383D43] bg-[#FFFFFF] dark:bg-[#17191C] text-[#202124] dark:text-[#E6E8EB] hover:bg-[#EAECEF] dark:hover:bg-[#2A2E35] rounded-sm text-[11px] cursor-pointer shrink-0"
        >
          <History className="w-3 h-3" />
          <ChevronDown className="w-3 h-3" />
        </button>

        {/* Apply button */}
        <button
          type="button"
          onClick={() => {
            setShowSuggestions(false);
            onApply(value);
          }}
          disabled={!isEmpty && !isValid}
          className="h-7 px-3 bg-[#1D5CA4] hover:bg-[#174C88] dark:bg-[#2F6FB3] dark:hover:bg-[#3A7EC7] text-white text-[12px] font-medium rounded-sm disabled:opacity-40 disabled:cursor-not-allowed cursor-pointer shrink-0 whitespace-nowrap transition-colors"
        >
          Apply
        </button>

        {/* Clear button */}
        <button
          type="button"
          onClick={() => {
            setShowSuggestions(false);
            onClear();
          }}
          disabled={isEmpty && !appliedValue}
          className="h-7 px-2 flex items-center gap-1 border border-[#DADCE0] dark:border-[#383D43] bg-[#FFFFFF] dark:bg-[#17191C] text-[#202124] dark:text-[#E6E8EB] hover:bg-[#EAECEF] dark:hover:bg-[#2A2E35] rounded-sm text-[12px] disabled:opacity-40 cursor-pointer shrink-0 whitespace-nowrap"
        >
          <X className="w-3.5 h-3.5" />
          <span className="hidden sm:inline">Clear</span>
        </button>

        {/* Syntax help */}
        <button
          type="button"
          onClick={() => {
            setShowHelp((s) => !s);
            setShowSuggestions(false);
            setShowHistory(false);
          }}
          title="Filter Syntax Assistance"
          className="h-7 w-7 flex items-center justify-center border border-[#DADCE0] dark:border-[#383D43] bg-[#FFFFFF] dark:bg-[#17191C] text-[#70757A] dark:text-[#9AA0A6] hover:text-[#202124] dark:hover:text-[#E6E8EB] rounded-sm cursor-pointer shrink-0"
        >
          <HelpCircle className="w-3.5 h-3.5" />
        </button>

        {/* Match counter */}
        <span className="hidden lg:inline text-[11px] font-mono tabular-nums text-[#70757A] dark:text-[#9AA0A6] whitespace-nowrap pl-1">
          {appliedValue
            ? `${matchCount.toLocaleString()} / ${totalCount.toLocaleString()} matched`
            : `${totalCount.toLocaleString()} packets`}
        </span>
      </div>

      {/* Inline error message when syntax is invalid */}
      {!isEmpty && !isValid && liveCheck?.error && (
        <div className="text-[11px] font-mono text-[#B91C1C] dark:text-[#F87171] px-1">
          Syntax error: {liveCheck.error}
        </div>
      )}

      {/* Autocomplete dropdown */}
      {showSuggestions && suggestions.length > 0 && (
        <div className="absolute left-2.5 right-2.5 sm:left-[88px] sm:max-w-[520px] top-[34px] z-30 bg-[#FFFFFF] dark:bg-[#202328] border border-[#DADCE0] dark:border-[#383D43] shadow-sm max-h-56 overflow-y-auto">
          <div className="px-2 py-1 text-[10.5px] font-medium text-[#70757A] dark:text-[#9AA0A6] border-b border-[#DADCE0] dark:border-[#383D43] bg-[#F4F5F6] dark:bg-[#17191C]">
            Suggestions (display filter syntax)
          </div>
          {suggestions.map((term) => (
            <button
              key={term}
              type="button"
              onMouseDown={(e) => {
                e.preventDefault();
                insertSuggestion(term);
              }}
              className="w-full px-2.5 py-1 text-left text-[12px] font-mono text-[#202124] dark:text-[#E6E8EB] hover:bg-[#DCEBFA] dark:hover:bg-[#263A50] cursor-pointer block"
            >
              {term}
            </button>
          ))}
        </div>
      )}

      {/* History dropdown */}
      {showHistory && (
        <div className="absolute right-2.5 top-[34px] z-30 w-[380px] max-w-[92vw] bg-[#FFFFFF] dark:bg-[#202328] border border-[#DADCE0] dark:border-[#383D43] shadow-sm max-h-64 overflow-y-auto">
          <div className="px-2.5 py-1.5 text-[11px] font-medium text-[#70757A] dark:text-[#9AA0A6] border-b border-[#DADCE0] dark:border-[#383D43] bg-[#F4F5F6] dark:bg-[#17191C]">
            Recent Filter History
          </div>
          {history.length === 0 ? (
            <div className="px-3 py-3 text-[12px] text-[#70757A] dark:text-[#9AA0A6]">
              No filters applied yet.
            </div>
          ) : (
            history.map((expr) => (
              <button
                key={expr}
                type="button"
                onClick={() => {
                  onChange(expr);
                  onApply(expr);
                  setShowHistory(false);
                }}
                className="w-full px-2.5 py-1.5 text-left text-[12px] font-mono text-[#202124] dark:text-[#E6E8EB] hover:bg-[#DCEBFA] dark:hover:bg-[#263A50] border-b border-[#DADCE0]/50 dark:border-[#383D43]/50 last:border-b-0 cursor-pointer truncate block"
              >
                {expr}
              </button>
            ))
          )}
        </div>
      )}

      {/* Syntax help popover */}
      {showHelp && (
        <div className="absolute right-2.5 top-[34px] z-30 w-[480px] max-w-[94vw] bg-[#FFFFFF] dark:bg-[#202328] border border-[#DADCE0] dark:border-[#383D43] shadow-sm max-h-80 overflow-y-auto">
          <div className="px-3 py-2 border-b border-[#DADCE0] dark:border-[#383D43] bg-[#F4F5F6] dark:bg-[#17191C]">
            <div className="text-[12px] font-semibold text-[#202124] dark:text-[#E6E8EB]">
              Display Filter Syntax Reference
            </div>
            <div className="text-[11px] text-[#70757A] dark:text-[#9AA0A6] mt-0.5">
              Operators: <span className="font-mono">== != &gt; &lt; &gt;= &lt;= contains && || !</span>. Evaluated safely without code execution. Click any example to apply.
            </div>
          </div>
          <div className="divide-y divide-[#DADCE0]/60 dark:divide-[#383D43]/60">
            {EXAMPLE_FILTERS.map((ex) => (
              <button
                key={ex.expr}
                type="button"
                onClick={() => {
                  onChange(ex.expr);
                  onApply(ex.expr);
                  setShowHelp(false);
                }}
                className="w-full px-3 py-1.5 text-left hover:bg-[#DCEBFA] dark:hover:bg-[#263A50] flex items-center justify-between gap-3 cursor-pointer"
              >
                <span className="font-mono text-[11.5px] text-[#1D5CA4] dark:text-[#7AB3F0] whitespace-nowrap">
                  {ex.expr}
                </span>
                <span className="text-[11px] text-[#70757A] dark:text-[#9AA0A6] truncate text-right">
                  {ex.desc}
                </span>
              </button>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
