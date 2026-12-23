import { useCallback, useEffect, useRef, useState } from 'react';
import { X } from 'lucide-react';
import type {
  AppSettings,
  CaptureRecord,
  CaptureStatus,
  ClassificationSummary,
  ConversationEntry,
  EndpointEntry,
  FilterValidationResult,
  HttpAnalysisResponse,
  NetworkInterfaceInfo,
  PacketDetail,
  PacketSummary,
  StatisticsResponse,
} from '../shared/types';
import { api } from './lib/api';
import { Sidebar, type NavSection } from './components/Sidebar';
import { TopBar } from './components/TopBar';
import { CaptureHistoryView } from './components/views/CaptureHistoryView';
import { ClassificationView } from './components/views/ClassificationView';
import { ConversationsView } from './components/views/ConversationsView';
import { EndpointsView } from './components/views/EndpointsView';
import { HttpAnalysisView } from './components/views/HttpAnalysisView';
import { LiveCaptureView } from './components/views/LiveCaptureView';
import { OverviewView } from './components/views/OverviewView';
import { PacketAnalysisView } from './components/views/PacketAnalysisView';
import { ReportsView } from './components/views/ReportsView';
import { SettingsView } from './components/views/SettingsView';
import { StatisticsView } from './components/views/StatisticsView';

const HISTORY_KEY = 'netclassify_filter_history';
const THEME_KEY = 'netclassify_theme';

export default function App() {
  const [darkMode, setDarkMode] = useState<boolean>(() => {
    try {
      return localStorage.getItem(THEME_KEY) === 'dark';
    } catch {
      return false;
    }
  });

  const [section, setSection] = useState<NavSection>('overview');
  const [interfaces, setInterfaces] = useState<NetworkInterfaceInfo[]>([]);
  const [selectedInterface, setSelectedInterface] = useState<string>('');
  const [status, setStatus] = useState<CaptureStatus | null>(null);
  const [settings, setSettings] = useState<AppSettings | null>(null);
  const [busy, setBusy] = useState(false);
  const [displayPaused, setDisplayPaused] = useState(false);
  const displayPausedRef = useRef(false);

  // Packet table & filter state
  const [packets, setPackets] = useState<PacketSummary[]>([]);
  const [totalPackets, setTotalPackets] = useState(0);
  const [filteredTotal, setFilteredTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const [limit, setLimit] = useState(50);
  const [sortBy, setSortBy] = useState('no');
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('asc');
  const [filterDraft, setFilterDraft] = useState('');
  const [appliedFilter, setAppliedFilter] = useState('');
  const [filterValidation, setFilterValidation] = useState<FilterValidationResult | null>(null);
  const [listLoading, setListLoading] = useState(false);

  const [filterHistory, setFilterHistory] = useState<string[]>(() => {
    try {
      const saved = localStorage.getItem(HISTORY_KEY);
      return saved ? (JSON.parse(saved) as string[]) : [];
    } catch {
      return [];
    }
  });

  // Packet inspection state
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [selectedIds, setSelectedIds] = useState<Set<number>>(new Set());
  const [packetDetail, setPacketDetail] = useState<PacketDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);

  // Analytics & history state
  const [statsInterval, setStatsInterval] = useState(1);
  const [stats, setStats] = useState<StatisticsResponse | null>(null);
  const [conversations, setConversations] = useState<ConversationEntry[]>([]);
  const [endpoints, setEndpoints] = useState<EndpointEntry[]>([]);
  const [httpData, setHttpData] = useState<HttpAnalysisResponse | null>(null);
  const [classification, setClassification] = useState<ClassificationSummary | null>(null);
  const [captures, setCaptures] = useState<CaptureRecord[]>([]);

  const [notice, setNotice] = useState<{ kind: 'info' | 'error'; text: string } | null>(null);

  const showNotice = useCallback((text: string, kind: 'info' | 'error' = 'info') => {
    setNotice({ kind, text });
  }, []);

  useEffect(() => {
    if (!notice) return;
    const t = setTimeout(() => setNotice(null), 5000);
    return () => clearTimeout(t);
  }, [notice]);

  useEffect(() => {
    displayPausedRef.current = displayPaused;
  }, [displayPaused]);

  // Sync Tailwind v4 `.dark` class on <html>
  useEffect(() => {
    const root = document.documentElement;
    if (darkMode) root.classList.add('dark');
    else root.classList.remove('dark');
    try {
      localStorage.setItem(THEME_KEY, darkMode ? 'dark' : 'light');
    } catch {
      // ignore storage errors
    }
  }, [darkMode]);

  const loadPacketDetail = useCallback(async (id: number) => {
    setDetailLoading(true);
    try {
      const detail = await api.getPacketDetail(id);
      setPacketDetail(detail);
    } catch (err) {
      showNotice((err as Error).message, 'error');
    } finally {
      setDetailLoading(false);
    }
  }, [showNotice]);

  const refreshPackets = useCallback(
    async (opts?: {
      filter?: string;
      offset?: number;
      limit?: number;
      sortBy?: string;
      sortDir?: 'asc' | 'desc';
    }) => {
      const f = opts?.filter ?? appliedFilter;
      const o = opts?.offset ?? offset;
      const l = opts?.limit ?? limit;
      const sb = opts?.sortBy ?? sortBy;
      const sd = opts?.sortDir ?? sortDir;
      setListLoading(true);
      try {
        const res = await api.filterPackets({
          filter: f,
          offset: o,
          limit: l,
          sortBy: sb,
          sortDir: sd,
        });
        setPackets(res.packets);
        setTotalPackets(res.total);
        setFilteredTotal(res.filteredTotal);
        setFilterValidation(res.validation);
      } catch (err) {
        showNotice((err as Error).message, 'error');
      } finally {
        setListLoading(false);
      }
    },
    [appliedFilter, offset, limit, sortBy, sortDir, showNotice]
  );

  const refreshAnalytics = useCallback(async (intervalOverride?: number) => {
    try {
      const [s, c, e, h, cl, caps] = await Promise.all([
        api.getStatistics(intervalOverride ?? statsInterval),
        api.getConversations(),
        api.getEndpoints(),
        api.getHttpAnalysis(),
        api.getClassification(),
        api.getCaptures(),
      ]);
      setStats(s);
      setConversations(c.conversations);
      setEndpoints(e.endpoints);
      setHttpData(h);
      setClassification(cl);
      setCaptures(caps.captures);
    } catch {
      // silent during background refresh
    }
  }, [statsInterval]);

  const refreshAll = useCallback(async () => {
    await Promise.all([refreshPackets(), refreshAnalytics()]);
  }, [refreshPackets, refreshAnalytics]);

  // Initial bootstrap
  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const [ifaceRes, setRes] = await Promise.all([
          api.getInterfaces(),
          api.getSettings(),
        ]);
        if (!active) return;
        setInterfaces(ifaceRes.interfaces);
        setStatus(ifaceRes.status);
        setSelectedInterface(ifaceRes.status.interfaceName || ifaceRes.interfaces[0]?.name || '');
        setSettings(setRes);
        setLimit(setRes.defaultPageSize || 50);

        const pktRes = await api.getPackets({ offset: 0, limit: setRes.defaultPageSize || 50 });
        if (!active) return;
        setPackets(pktRes.packets);
        setTotalPackets(pktRes.total);
        setFilteredTotal(pktRes.filteredTotal);
        setFilterValidation(pktRes.validation);
        if (pktRes.packets.length > 0) {
          const first = pktRes.packets[0];
          setSelectedId(first.id);
          setSelectedIds(new Set([first.id]));
          loadPacketDetail(first.id);
        }
        await refreshAnalytics();
      } catch (err) {
        showNotice((err as Error).message, 'error');
      }
    })();
    return () => {
      active = false;
    };
  }, []);

  // Real WebSocket stream with auto-reconnect
  const refreshAllRef = useRef(refreshAll);
  refreshAllRef.current = refreshAll;

  useEffect(() => {
    let ws: WebSocket | null = null;
    let closed = false;
    let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
    let refreshThrottle: ReturnType<typeof setTimeout> | null = null;

    const connect = () => {
      if (closed) return;
      const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      ws = new WebSocket(`${proto}//${window.location.host}/ws`);

      ws.onmessage = (event) => {
        try {
          const msg = JSON.parse(event.data);
          if (msg.type === 'capture:status' && msg.status) {
            setStatus(msg.status);
            setTotalPackets(msg.status.totalPackets);
          } else if (msg.type === 'packets:batch') {
            if (msg.status) {
              setStatus(msg.status);
              setTotalPackets(msg.status.totalPackets);
            }
            if (!displayPausedRef.current && !refreshThrottle) {
              refreshThrottle = setTimeout(() => {
                refreshThrottle = null;
                refreshAllRef.current();
              }, 350);
            }
          }
        } catch {
          // ignore malformed messages
        }
      };

      ws.onclose = () => {
        if (!closed) {
          reconnectTimer = setTimeout(connect, 2500);
        }
      };
    };

    connect();
    return () => {
      closed = true;
      if (reconnectTimer) clearTimeout(reconnectTimer);
      if (refreshThrottle) clearTimeout(refreshThrottle);
      ws?.close();
    };
  }, []);

  const handleApplyFilter = (expr: string) => {
    const trimmed = expr.trim();
    setAppliedFilter(trimmed);
    setOffset(0);
    if (trimmed) {
      setFilterHistory((prev) => {
        const next = [trimmed, ...prev.filter((x) => x !== trimmed)].slice(0, 18);
        try {
          localStorage.setItem(HISTORY_KEY, JSON.stringify(next));
        } catch {
          // ignore
        }
        return next;
      });
    }
    refreshPackets({ filter: trimmed, offset: 0 });
  };

  const handleClearFilter = () => {
    setFilterDraft('');
    setAppliedFilter('');
    setOffset(0);
    refreshPackets({ filter: '', offset: 0 });
  };

  const handleSelectPacket = useCallback(
    (pkt: PacketSummary, multiKey: boolean, rangeKey: boolean) => {
      setSelectedId(pkt.id);
      if (multiKey) {
        setSelectedIds((prev) => {
          const next = new Set(prev);
          if (next.has(pkt.id)) next.delete(pkt.id);
          else next.add(pkt.id);
          return next;
        });
      } else if (rangeKey && selectedId !== null) {
        const idxA = packets.findIndex((p) => p.id === selectedId);
        const idxB = packets.findIndex((p) => p.id === pkt.id);
        if (idxA !== -1 && idxB !== -1) {
          const start = Math.min(idxA, idxB);
          const end = Math.max(idxA, idxB);
          setSelectedIds(new Set(packets.slice(start, end + 1).map((p) => p.id)));
        }
      } else {
        setSelectedIds(new Set([pkt.id]));
      }
      loadPacketDetail(pkt.id);
    },
    [packets, selectedId, loadPacketDetail]
  );

  const handleSortChange = (col: string) => {
    const nextDir = sortBy === col && sortDir === 'asc' ? 'desc' : 'asc';
    setSortBy(col);
    setSortDir(nextDir);
    refreshPackets({ sortBy: col, sortDir: nextDir, offset: 0 });
    setOffset(0);
  };

  const handlePageChange = (newOffset: number) => {
    setOffset(newOffset);
    refreshPackets({ offset: newOffset });
  };

  const handleStartCapture = async (captureFilter = '', sampleId?: string) => {
    setBusy(true);
    try {
      const next = await api.startCapture(selectedInterface, captureFilter, sampleId);
      setStatus(next);
      showNotice(
        next.mode === 'live'
          ? `Live capture started on ${next.interfaceName}.`
          : `Sample PCAP stream started (${next.displaySource}).`
      );
    } catch (err) {
      showNotice((err as Error).message, 'error');
    } finally {
      setBusy(false);
    }
  };

  const handleStopCapture = async () => {
    setBusy(true);
    try {
      const next = await api.stopCapture();
      setStatus(next);
      await refreshAll();
      showNotice('Capture stopped.');
    } catch (err) {
      showNotice((err as Error).message, 'error');
    } finally {
      setBusy(false);
    }
  };

  const handleRestartCapture = async () => {
    setBusy(true);
    try {
      const next = await api.restartCapture();
      setStatus(next);
      setSelectedId(null);
      setPacketDetail(null);
      setOffset(0);
      await refreshAll();
      showNotice('Capture restarted.');
    } catch (err) {
      showNotice((err as Error).message, 'error');
    } finally {
      setBusy(false);
    }
  };

  const handleClearPackets = async () => {
    setBusy(true);
    try {
      const next = await api.clearPackets();
      setStatus(next);
      setSelectedId(null);
      setSelectedIds(new Set());
      setPacketDetail(null);
      setOffset(0);
      await refreshAll();
      showNotice('Packet buffer cleared.');
    } catch (err) {
      showNotice((err as Error).message, 'error');
    } finally {
      setBusy(false);
    }
  };

  const handleSaveCapture = async () => {
    setBusy(true);
    try {
      const { record } = await api.saveCapture();
      await refreshAnalytics();
      showNotice(`Saved capture "${record.name}" (${record.totalPackets} packets) to Capture History.`);
    } catch (err) {
      showNotice((err as Error).message, 'error');
    } finally {
      setBusy(false);
    }
  };

  const handleUploadPcap = async (file: File) => {
    setBusy(true);
    try {
      const res = await api.uploadPcap(file);
      setStatus(res.status);
      setAppliedFilter('');
      setFilterDraft('');
      setOffset(0);
      setSelectedId(null);
      setPacketDetail(null);
      await refreshAll();
      const firstList = await api.getPackets({ offset: 0, limit });
      if (firstList.packets.length > 0) {
        setSelectedId(firstList.packets[0].id);
        loadPacketDetail(firstList.packets[0].id);
      }
      setSection('packet-analysis');
      showNotice(`Loaded ${res.record.name} (${res.record.totalPackets} packets).`);
    } catch (err) {
      showNotice((err as Error).message, 'error');
    } finally {
      setBusy(false);
    }
  };

  const handleOpenCapture = async (id: string) => {
    setBusy(true);
    try {
      const res = await api.openCapture(id);
      setStatus(res.status);
      setAppliedFilter('');
      setFilterDraft('');
      setOffset(0);
      setSelectedId(null);
      setPacketDetail(null);
      await refreshAll();
      setSection('packet-analysis');
      showNotice(`Opened "${res.record.name}" (${res.record.totalPackets} packets).`);
    } catch (err) {
      showNotice((err as Error).message, 'error');
    } finally {
      setBusy(false);
    }
  };

  const handleDeleteCapture = async (id: string) => {
    try {
      await api.deleteCapture(id);
      await refreshAnalytics();
      showNotice('Capture deleted.');
    } catch (err) {
      showNotice((err as Error).message, 'error');
    }
  };

  const handleNavigateWithFilter = (expr = '') => {
    setFilterDraft(expr);
    setAppliedFilter(expr);
    setOffset(0);
    setSection('packet-analysis');
    refreshPackets({ filter: expr, offset: 0 });
  };

  const handleInspectPacket = (pkt: PacketSummary) => {
    setSelectedId(pkt.id);
    setSelectedIds(new Set([pkt.id]));
    loadPacketDetail(pkt.id);
    setSection('packet-analysis');
  };

  const handleInspectPacketId = (packetId: number) => {
    setSelectedId(packetId);
    setSelectedIds(new Set([packetId]));
    loadPacketDetail(packetId);
    setSection('packet-analysis');
  };

  const handleSaveSettings = async (partial: Partial<AppSettings>) => {
    try {
      const updated = await api.updateSettings(partial);
      setSettings(updated);
      setLimit(updated.defaultPageSize);
      await refreshAll();
    } catch (err) {
      showNotice((err as Error).message, 'error');
    }
  };

  return (
    <div className="h-screen w-screen overflow-hidden flex flex-col bg-[#F4F5F6] dark:bg-[#17191C] text-[#202124] dark:text-[#E6E8EB]">
      <TopBar
        interfaces={interfaces}
        selectedInterface={selectedInterface}
        onSelectInterface={setSelectedInterface}
        status={status}
        darkMode={darkMode}
        onToggleTheme={() => setDarkMode((d) => !d)}
        onStart={() => handleStartCapture(status?.captureFilter || '')}
        onStop={handleStopCapture}
        onRestart={handleRestartCapture}
        onUploadFile={handleUploadPcap}
        onSaveCapture={handleSaveCapture}
        onOpenSettings={() => setSection('settings')}
        busy={busy}
      />

      {notice && (
        <div
          className={`shrink-0 px-3 py-1.5 text-[12px] border-b border-[#DADCE0] dark:border-[#383D43] flex items-center justify-between ${
            notice.kind === 'error'
              ? 'bg-[#FEF2F2] dark:bg-[#311F21] text-[#B91C1C] dark:text-[#F87171]'
              : 'bg-[#DCEBFA] dark:bg-[#263A50] text-[#1D5CA4] dark:text-[#7AB3F0]'
          }`}
        >
          <span>{notice.text}</span>
          <button
            type="button"
            onClick={() => setNotice(null)}
            className="cursor-pointer opacity-75 hover:opacity-100"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      )}

      <div className="flex-1 flex min-h-0 overflow-hidden">
        <Sidebar
          active={section}
          onSelect={setSection}
          totalPackets={totalPackets}
        />

        <main className="flex-1 min-w-0 min-h-0 overflow-hidden">
          {section === 'overview' && (
            <OverviewView
              stats={stats}
              status={status}
              recentPackets={packets}
              darkMode={darkMode}
              onInspectPacket={handleInspectPacket}
              onNavigatePackets={handleNavigateWithFilter}
            />
          )}

          {section === 'live-capture' && (
            <LiveCaptureView
              interfaces={interfaces}
              selectedInterface={selectedInterface}
              onSelectInterface={setSelectedInterface}
              status={status}
              captures={captures}
              displayPaused={displayPaused}
              onTogglePauseDisplay={() => setDisplayPaused((p) => !p)}
              onStart={handleStartCapture}
              onStop={handleStopCapture}
              onRestart={handleRestartCapture}
              onClear={handleClearPackets}
              onSave={handleSaveCapture}
              onUploadFile={handleUploadPcap}
              busy={busy}
            />
          )}

          {section === 'packet-analysis' && (
            <PacketAnalysisView
              packets={packets}
              totalPackets={totalPackets}
              filteredTotal={filteredTotal}
              offset={offset}
              limit={limit}
              onPageChange={handlePageChange}
              sortBy={sortBy}
              sortDir={sortDir}
              onSortChange={handleSortChange}
              filterDraft={filterDraft}
              appliedFilter={appliedFilter}
              filterValidation={filterValidation}
              filterHistory={filterHistory}
              onFilterDraftChange={setFilterDraft}
              onApplyFilter={handleApplyFilter}
              onClearFilter={handleClearFilter}
              selectedId={selectedId}
              selectedIds={selectedIds}
              onSelectPacket={handleSelectPacket}
              packetDetail={packetDetail}
              detailLoading={detailLoading}
              listLoading={listLoading}
            />
          )}

          {section === 'statistics' && (
            <StatisticsView
              stats={stats}
              interval={statsInterval}
              onChangeInterval={(sec) => {
                setStatsInterval(sec);
                refreshAnalytics(sec);
              }}
              darkMode={darkMode}
              onFilterPackets={handleNavigateWithFilter}
            />
          )}

          {section === 'conversations' && (
            <ConversationsView
              conversations={conversations}
              onInspectConversation={handleNavigateWithFilter}
            />
          )}

          {section === 'endpoints' && (
            <EndpointsView
              endpoints={endpoints}
              onFilterEndpoint={(ip) => handleNavigateWithFilter(`ip.addr == ${ip}`)}
            />
          )}

          {section === 'http-analysis' && (
            <HttpAnalysisView
              data={httpData}
              darkMode={darkMode}
              onInspectPacketId={handleInspectPacketId}
            />
          )}

          {section === 'classification' && (
            <ClassificationView
              data={classification}
              onInspectPacket={handleInspectPacket}
              onFilterPackets={handleNavigateWithFilter}
            />
          )}

          {section === 'history' && (
            <CaptureHistoryView
              captures={captures}
              activeCaptureId={status?.activeCaptureId ?? null}
              onOpenCapture={handleOpenCapture}
              onDeleteCapture={handleDeleteCapture}
              onUploadFile={handleUploadPcap}
            />
          )}

          {section === 'reports' && (
            <ReportsView
              stats={stats}
              status={status}
              appliedFilter={appliedFilter}
              filteredPackets={packets}
            />
          )}

          {section === 'settings' && (
            <SettingsView
              settings={settings}
              interfaces={interfaces}
              status={status}
              darkMode={darkMode}
              onToggleTheme={() => setDarkMode((d) => !d)}
              onSaveSettings={handleSaveSettings}
            />
          )}
        </main>
      </div>
    </div>
  );
}
