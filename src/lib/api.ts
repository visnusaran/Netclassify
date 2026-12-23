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
  PacketListResponse,
  StatisticsResponse,
} from '../../shared/types';

async function fetchJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, init);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error((data as { error?: string }).error || `Request failed (${res.status})`);
  }
  return data as T;
}

export const api = {
  getInterfaces: () =>
    fetchJson<{ interfaces: NetworkInterfaceInfo[]; status: CaptureStatus }>('/api/interfaces'),

  getStatus: () => fetchJson<CaptureStatus>('/api/capture/status'),

  startCapture: (interfaceName: string, captureFilter: string, sampleId?: string) =>
    fetchJson<CaptureStatus>('/api/capture/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ interfaceName, captureFilter, sampleId }),
    }),

  stopCapture: () =>
    fetchJson<CaptureStatus>('/api/capture/stop', { method: 'POST' }),

  restartCapture: () =>
    fetchJson<CaptureStatus>('/api/capture/restart', { method: 'POST' }),

  clearPackets: () =>
    fetchJson<CaptureStatus>('/api/capture/clear', { method: 'POST' }),

  saveCapture: (name?: string) =>
    fetchJson<{ record: CaptureRecord }>('/api/capture/save', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name }),
    }),

  getPackets: (params: {
    filter?: string;
    offset?: number;
    limit?: number;
    sortBy?: string;
    sortDir?: 'asc' | 'desc';
  }) => {
    const qs = new URLSearchParams();
    if (params.filter) qs.set('filter', params.filter);
    qs.set('offset', String(params.offset ?? 0));
    qs.set('limit', String(params.limit ?? 100));
    if (params.sortBy) qs.set('sortBy', params.sortBy);
    if (params.sortDir) qs.set('sortDir', params.sortDir);
    return fetchJson<PacketListResponse>(`/api/packets?${qs.toString()}`);
  },

  filterPackets: (params: {
    filter: string;
    offset?: number;
    limit?: number;
    sortBy?: string;
    sortDir?: 'asc' | 'desc';
  }) =>
    fetchJson<PacketListResponse>('/api/packets/filter', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(params),
    }),

  validateFilter: (filter: string) =>
    fetchJson<FilterValidationResult & { fields: string[] }>('/api/filter/validate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ filter }),
    }),

  getPacketDetail: (id: number) => fetchJson<PacketDetail>(`/api/packets/${id}`),

  getStatistics: (interval = 1, filter = '') => {
    const qs = new URLSearchParams({ interval: String(interval) });
    if (filter.trim()) qs.set('filter', filter.trim());
    return fetchJson<StatisticsResponse>(`/api/statistics?${qs.toString()}`);
  },

  getConversations: () =>
    fetchJson<{ conversations: ConversationEntry[] }>('/api/conversations'),

  getEndpoints: () => fetchJson<{ endpoints: EndpointEntry[] }>('/api/endpoints'),

  getHttpAnalysis: () => fetchJson<HttpAnalysisResponse>('/api/http'),

  getClassification: () => fetchJson<ClassificationSummary>('/api/classification'),

  getCaptures: () => fetchJson<{ captures: CaptureRecord[] }>('/api/captures'),

  openCapture: (id: string) =>
    fetchJson<{ record: CaptureRecord; status: CaptureStatus }>(`/api/captures/${encodeURIComponent(id)}/open`, {
      method: 'POST',
    }),

  deleteCapture: (id: string) =>
    fetchJson<{ deleted: boolean }>(`/api/captures/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  uploadPcap: async (file: File) => {
    const buf = await file.arrayBuffer();
    return fetchJson<{ record: CaptureRecord; warnings: string[]; status: CaptureStatus }>(
      '/api/pcap/upload',
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/octet-stream',
          'x-file-name': file.name,
        },
        body: buf,
      }
    );
  },

  getSettings: () => fetchJson<AppSettings>('/api/settings'),

  updateSettings: (partial: Partial<AppSettings>) =>
    fetchJson<AppSettings>('/api/settings', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(partial),
    }),
};

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function formatDuration(seconds: number): string {
  const s = Math.max(0, Math.floor(seconds));
  const hrs = Math.floor(s / 3600);
  const mins = Math.floor((s % 3600) / 60);
  const secs = s % 60;
  if (hrs > 0) return `${hrs}h ${String(mins).padStart(2, '0')}m ${String(secs).padStart(2, '0')}s`;
  return `${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
}

export function formatTimestamp(ms: number): string {
  if (!ms) return '—';
  return new Date(ms).toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}
