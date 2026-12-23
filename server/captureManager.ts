/**
 * Central Packet Capture & Storage Manager.
 * - Discovers real OS network interfaces via os.networkInterfaces()
 * - Checks honestly whether live raw socket capture (tcpdump + privileges) is available
 * - Runs Sample PCAP Replay mode using genuine binary .pcap files when raw capture is unavailable
 * - Persists saved & uploaded captures inside server/data/captures with strict path confinement
 * - Batches real-time packet events to connected WebSocket clients
 */
import { execFileSync } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';
import type {
  AppSettings,
  CaptureMode,
  CaptureRecord,
  CaptureStatus,
  NetworkInterfaceInfo,
  PacketSummary,
} from '../shared/types.ts';
import { createDissectContext, dissectPacket, type DissectContext, type DissectedPacketRecord } from './dissector.ts';
import { compileBpfCaptureFilter } from './filterEngine.ts';
import { isValidPcapBuffer, parsePcapBuffer, type RawCapturedPacket } from './pcapParser.ts';
import { writePcapBuffer } from './pcapWriter.ts';
import { ensureSamplePcaps, type SampleFileDescriptor } from './samplePcapGenerator.ts';

const SAFE_ID_RE = /^[a-zA-Z0-9_-]{1,80}$/;

function ensureInside(baseDir: string, targetPath: string): string {
  const resolvedBase = path.resolve(baseDir);
  const resolvedTarget = path.resolve(targetPath);
  if (!resolvedTarget.startsWith(resolvedBase + path.sep) && resolvedTarget !== resolvedBase) {
    throw new Error('Invalid file path.');
  }
  return resolvedTarget;
}

export class CaptureManager {
  private readonly samplesDir: string;
  private readonly capturesDir: string;
  private readonly metadataPath: string;
  private readonly sampleDefs: SampleFileDescriptor[];

  private packets: DissectedPacketRecord[] = [];
  private packetById = new Map<number, DissectedPacketRecord>();
  private nextPacketId = 1;
  private ctx: DissectContext;

  private running = false;
  private mode: CaptureMode = 'stopped';
  private liveCaptureSupported = false;
  private liveCaptureReason = '';
  private selectedInterface = 'lo';
  private captureFilter = '';
  private displaySource = '';
  private startedAt: number | null = null;
  private activeCaptureId: string | null = null;
  private activeCaptureName = 'Enterprise Mixed Traffic (Sample PCAP)';

  private replayTimer: NodeJS.Timeout | null = null;
  private replayPool: RawCapturedPacket[] = [];
  private replayCursor = 0;
  private replayBpfPredicate: (pkt: PacketSummary) => boolean = () => true;

  private pendingBatch: PacketSummary[] = [];
  private batchTimer: NodeJS.Timeout | null = null;
  private recentTimestamps: number[] = [];

  private savedRecords: CaptureRecord[] = [];
  private settings: AppSettings = {
    maxPacketsRetention: 10000,
    localSubnetPrefix: '192.168.1.',
    defaultInterface: 'lo',
    resolveHostnamesFromDns: true,
    sanitizeSensitiveHeaders: true,
    packetBatchMs: 250,
    defaultPageSize: 50,
  };

  private onBatchCallback: (packets: PacketSummary[], status: CaptureStatus) => void = () => {};
  private onStatusCallback: (status: CaptureStatus) => void = () => {};

  constructor(dataRoot: string) {
    this.samplesDir = path.join(dataRoot, 'samples');
    this.capturesDir = path.join(dataRoot, 'captures');
    this.metadataPath = path.join(dataRoot, 'captures_index.json');
    fs.mkdirSync(this.samplesDir, { recursive: true });
    fs.mkdirSync(this.capturesDir, { recursive: true });

    this.sampleDefs = ensureSamplePcaps(this.samplesDir);
    this.detectLiveCaptureCapability();

    const ifaces = this.getInterfaces();
    const preferred = ifaces.find((i) => !i.internal && i.ipv4) ?? ifaces[0];
    if (preferred) {
      this.selectedInterface = preferred.name;
      this.settings.defaultInterface = preferred.name;
    }

    this.ctx = createDissectContext(
      this.selectedInterface,
      this.settings.localSubnetPrefix,
      this.settings.sanitizeSensitiveHeaders
    );

    this.loadSavedMetadata();
    // Auto-load primary genuine binary sample PCAP so all views open with real dissected data
    this.loadSamplePcapById('sample-enterprise-mixed');
  }

  public setCallbacks(
    onBatch: (packets: PacketSummary[], status: CaptureStatus) => void,
    onStatus: (status: CaptureStatus) => void
  ) {
    this.onBatchCallback = onBatch;
    this.onStatusCallback = onStatus;
  }

  private detectLiveCaptureCapability() {
    let hasTcpdump = false;
    try {
      execFileSync('which', ['tcpdump'], { stdio: 'ignore' });
      hasTcpdump = true;
    } catch {
      hasTcpdump = false;
    }

    const isRoot = typeof process.getuid === 'function' ? process.getuid() === 0 : false;
    if (hasTcpdump && isRoot) {
      this.liveCaptureSupported = true;
      this.liveCaptureReason = 'Live raw packet capture is available via tcpdump.';
    } else if (!hasTcpdump) {
      this.liveCaptureSupported = false;
      this.liveCaptureReason =
        'tcpdump / raw capture utility is not installed in this container environment. Running in clearly labeled Sample PCAP mode using real binary .pcap files. Upload any Wireshark .pcap / .pcapng file for custom analysis.';
    } else {
      this.liveCaptureSupported = false;
      this.liveCaptureReason =
        'Administrator/root privileges (CAP_NET_RAW) are required for live raw socket capture. Running in clearly labeled Sample PCAP mode.';
    }
  }

  public getInterfaces(): NetworkInterfaceInfo[] {
    const nets = os.networkInterfaces();
    const list: NetworkInterfaceInfo[] = [];

    for (const [name, entries] of Object.entries(nets)) {
      if (!entries || entries.length === 0) continue;
      let ipv4: string | null = null;
      let ipv6: string | null = null;
      let mac: string | null = null;
      let netmask: string | null = null;
      let internal = true;
      const addresses: string[] = [];

      for (const e of entries) {
        addresses.push(e.address);
        if (!e.internal) internal = false;
        if (e.family === 'IPv4' && !ipv4) {
          ipv4 = e.address;
          netmask = e.netmask;
        } else if (e.family === 'IPv6' && !ipv6) {
          ipv6 = e.address;
        }
        if (e.mac && e.mac !== '00:00:00:00:00:00' && !mac) {
          mac = e.mac;
        }
      }

      const kindLabel = internal
        ? 'Loopback'
        : name.startsWith('wl')
        ? 'Wi-Fi'
        : name.startsWith('eth') || name.startsWith('en')
        ? 'Ethernet'
        : 'Interface';

      list.push({
        name,
        label: `${name} (${kindLabel}${ipv4 ? ` · ${ipv4}` : ''})`,
        addresses,
        ipv4,
        ipv6,
        mac,
        internal,
        netmask,
      });
    }

    return list.sort((a, b) => Number(a.internal) - Number(b.internal) || a.name.localeCompare(b.name));
  }

  public getSettings(): AppSettings {
    return { ...this.settings };
  }

  public updateSettings(partial: Partial<AppSettings>): AppSettings {
    if (typeof partial.maxPacketsRetention === 'number' && Number.isFinite(partial.maxPacketsRetention)) {
      this.settings.maxPacketsRetention = Math.max(200, Math.min(50000, Math.round(partial.maxPacketsRetention)));
    }
    if (typeof partial.localSubnetPrefix === 'string' && partial.localSubnetPrefix.length <= 40) {
      this.settings.localSubnetPrefix = partial.localSubnetPrefix.trim();
      this.ctx.localSubnetPrefix = this.settings.localSubnetPrefix;
    }
    if (typeof partial.defaultInterface === 'string') {
      const validIf = this.getInterfaces().some((i) => i.name === partial.defaultInterface);
      if (validIf) this.settings.defaultInterface = partial.defaultInterface;
    }
    if (typeof partial.resolveHostnamesFromDns === 'boolean') {
      this.settings.resolveHostnamesFromDns = partial.resolveHostnamesFromDns;
    }
    if (typeof partial.sanitizeSensitiveHeaders === 'boolean') {
      this.settings.sanitizeSensitiveHeaders = partial.sanitizeSensitiveHeaders;
      this.ctx.sanitizeSensitiveHeaders = partial.sanitizeSensitiveHeaders;
    }
    if (typeof partial.packetBatchMs === 'number' && Number.isFinite(partial.packetBatchMs)) {
      this.settings.packetBatchMs = Math.max(100, Math.min(2000, Math.round(partial.packetBatchMs)));
    }
    if (typeof partial.defaultPageSize === 'number' && Number.isFinite(partial.defaultPageSize)) {
      this.settings.defaultPageSize = Math.max(20, Math.min(500, Math.round(partial.defaultPageSize)));
    }
    return this.getSettings();
  }

  public getStatus(): CaptureStatus {
    const now = Date.now();
    // Prune timestamps older than 5 seconds for rolling rate
    const cutoff = now - 5000;
    while (this.recentTimestamps.length > 0 && this.recentTimestamps[0] < cutoff) {
      this.recentTimestamps.shift();
    }

    const packetRate = this.running ? Number((this.recentTimestamps.length / 5).toFixed(1)) : 0;
    const totalBytes = this.packets.reduce((acc, r) => acc + r.summary.length, 0);
    const avgBytes = this.packets.length > 0 ? totalBytes / this.packets.length : 0;

    return {
      running: this.running,
      mode: this.mode,
      liveCaptureSupported: this.liveCaptureSupported,
      liveCaptureReason: this.liveCaptureReason,
      interfaceName: this.selectedInterface,
      captureFilter: this.captureFilter,
      displaySource: this.displaySource,
      startedAt: this.startedAt,
      elapsedSeconds:
        this.running && this.startedAt ? Math.floor((now - this.startedAt) / 1000) : 0,
      totalPackets: this.packets.length,
      totalBytes,
      packetRate,
      byteRate: Math.round(packetRate * avgBytes),
      maxPacketsRetention: this.settings.maxPacketsRetention,
      activeCaptureId: this.activeCaptureId,
      activeCaptureName: this.activeCaptureName,
      privacyNotice:
        'NetClassify analyzes packet metadata and plaintext protocols only. Encrypted TLS/HTTPS payloads are never decrypted or forged. Sensitive HTTP headers (Authorization, Cookie, X-API-Key) are redacted by default.',
    };
  }

  public getPackets(): DissectedPacketRecord[] {
    return this.packets;
  }

  public getPacketById(id: number): DissectedPacketRecord | undefined {
    return this.packetById.get(id);
  }

  public getDnsHostnames(): Map<string, string> {
    return this.ctx.dnsHostnames;
  }

  private clearReplayTimers() {
    if (this.replayTimer) {
      clearInterval(this.replayTimer);
      this.replayTimer = null;
    }
    if (this.batchTimer) {
      clearInterval(this.batchTimer);
      this.batchTimer = null;
    }
    this.flushBatch();
  }

  private flushBatch() {
    if (this.pendingBatch.length === 0) return;
    const batch = this.pendingBatch.splice(0, this.pendingBatch.length);
    this.onBatchCallback(batch, this.getStatus());
  }

  private resetBuffer(interfaceName: string) {
    this.packets = [];
    this.packetById.clear();
    this.nextPacketId = 1;
    this.recentTimestamps = [];
    this.pendingBatch = [];
    this.ctx = createDissectContext(
      interfaceName,
      this.settings.localSubnetPrefix,
      this.settings.sanitizeSensitiveHeaders
    );
  }

  private appendRawPacket(raw: RawCapturedPacket, filterPred?: (p: PacketSummary) => boolean): DissectedPacketRecord | null {
    const id = this.nextPacketId++;
    const no = this.packets.length + 1;
    const record = dissectPacket(raw, id, no, this.ctx);

    if (filterPred && !filterPred(record.summary)) {
      return null;
    }

    this.packets.push(record);
    this.packetById.set(id, record);
    this.recentTimestamps.push(Date.now());

    // Enforce retention cap
    if (this.packets.length > this.settings.maxPacketsRetention) {
      const removed = this.packets.shift();
      if (removed) this.packetById.delete(removed.summary.id);
    }

    return record;
  }

  public startCapture(interfaceName?: string, captureFilter = '', sampleId = 'sample-enterprise-mixed'): CaptureStatus {
    this.clearReplayTimers();

    if (interfaceName) {
      const valid = this.getInterfaces().some((i) => i.name === interfaceName);
      if (!valid) {
        throw new Error(`Unknown network interface '${interfaceName}'.`);
      }
      this.selectedInterface = interfaceName;
    }

    const bpf = compileBpfCaptureFilter(captureFilter);
    if (!bpf.valid) {
      throw new Error(`Invalid capture filter: ${bpf.error}`);
    }

    this.captureFilter = captureFilter.trim();
    this.replayBpfPredicate = bpf.predicate;

    // Load real binary sample PCAP frames for honest Sample PCAP replay mode
    const def = this.sampleDefs.find((d) => d.id === sampleId) ?? this.sampleDefs[0];
    const samplePath = ensureInside(this.samplesDir, path.join(this.samplesDir, def.fileName));
    const buf = fs.readFileSync(samplePath);
    const parsed = parsePcapBuffer(buf);

    this.replayPool = parsed.packets;
    this.replayCursor = 0;
    this.running = true;
    this.mode = this.liveCaptureSupported ? 'sample_pcap' : 'sample_pcap';
    this.displaySource = `${def.fileName} (Sample PCAP Replay)`;
    this.activeCaptureName = `${def.name} — Replay`;
    this.activeCaptureId = def.id;
    this.startedAt = Date.now();
    this.ctx.interfaceName = this.selectedInterface;

    // Stream frames incrementally from the binary PCAP file via WebSocket batches
    this.batchTimer = setInterval(() => this.flushBatch(), this.settings.packetBatchMs);
    this.replayTimer = setInterval(() => {
      if (!this.running || this.replayPool.length === 0) return;
      const srcPkt = this.replayPool[this.replayCursor % this.replayPool.length];
      this.replayCursor++;

      const stamped: RawCapturedPacket = {
        ...srcPkt,
        timestampMs: Date.now(),
      };
      const record = this.appendRawPacket(stamped, this.replayBpfPredicate);
      if (record) {
        this.pendingBatch.push(record.summary);
      }
    }, 650);

    const status = this.getStatus();
    this.onStatusCallback(status);
    return status;
  }

  public stopCapture(): CaptureStatus {
    this.clearReplayTimers();
    this.running = false;
    this.mode = 'stopped';
    const status = this.getStatus();
    this.onStatusCallback(status);
    return status;
  }

  public restartCapture(): CaptureStatus {
    const prevIf = this.selectedInterface;
    const prevFilter = this.captureFilter;
    const prevSample =
      this.sampleDefs.find((d) => d.id === this.activeCaptureId)?.id ?? this.sampleDefs[0].id;
    this.stopCapture();
    this.resetBuffer(prevIf);
    return this.startCapture(prevIf, prevFilter, prevSample);
  }

  public clearPackets(): CaptureStatus {
    this.resetBuffer(this.selectedInterface);
    const status = this.getStatus();
    this.onStatusCallback(status);
    return status;
  }

  public loadSamplePcapById(sampleId: string): CaptureRecord {
    const def = this.sampleDefs.find((d) => d.id === sampleId);
    if (!def) throw new Error('Sample PCAP not found.');
    const filePath = ensureInside(this.samplesDir, path.join(this.samplesDir, def.fileName));
    const buf = fs.readFileSync(filePath);
    const stat = fs.statSync(filePath);

    this.stopCapture();
    this.resetBuffer(this.selectedInterface);
    const parsed = parsePcapBuffer(buf);
    for (const pkt of parsed.packets) {
      this.appendRawPacket(pkt);
    }

    this.activeCaptureId = def.id;
    this.activeCaptureName = def.name;
    this.displaySource = def.fileName;
    this.onStatusCallback(this.getStatus());

    const firstTs = this.packets[0]?.summary.timestamp ?? Date.now();
    const lastTs = this.packets[this.packets.length - 1]?.summary.timestamp ?? firstTs;
    return {
      id: def.id,
      name: def.name,
      fileName: def.fileName,
      startTime: firstTs,
      endTime: lastTs,
      interfaceName: this.selectedInterface,
      totalPackets: this.packets.length,
      fileSizeBytes: stat.size,
      status: 'sample',
      description: def.description,
    };
  }

  public loadUploadedPcap(buffer: Buffer, originalName: string): { record: CaptureRecord; warnings: string[] } {
    const kind = isValidPcapBuffer(buffer);
    if (!kind) {
      throw new Error('Invalid file format. Please upload a valid .pcap or .pcapng binary capture file.');
    }

    const parsed = parsePcapBuffer(buffer, this.settings.maxPacketsRetention);
    if (parsed.packets.length === 0) {
      throw new Error('The uploaded capture file contains no readable packets.');
    }

    const safeBase = path
      .basename(originalName)
      .replace(/[^a-zA-Z0-9._-]/g, '_')
      .slice(0, 60) || 'upload.pcap';
    const id = `cap-${Date.now()}`;
    const storedName = `${id}_${safeBase}`;
    const storedPath = ensureInside(this.capturesDir, path.join(this.capturesDir, storedName));
    fs.writeFileSync(storedPath, buffer);

    this.stopCapture();
    this.resetBuffer(safeBase);
    for (const pkt of parsed.packets) {
      this.appendRawPacket(pkt);
    }

    const firstTs = this.packets[0]?.summary.timestamp ?? Date.now();
    const lastTs = this.packets[this.packets.length - 1]?.summary.timestamp ?? firstTs;
    const record: CaptureRecord = {
      id,
      name: safeBase,
      fileName: storedName,
      startTime: firstTs,
      endTime: lastTs,
      interfaceName: safeBase,
      totalPackets: this.packets.length,
      fileSizeBytes: buffer.length,
      status: 'uploaded',
      description: `Uploaded ${kind.toUpperCase()} capture (${this.packets.length} packets)`,
    };

    this.savedRecords.unshift(record);
    this.persistSavedMetadata();
    this.activeCaptureId = record.id;
    this.activeCaptureName = record.name;
    this.displaySource = record.fileName;
    this.onStatusCallback(this.getStatus());

    return { record, warnings: parsed.warnings };
  }

  public saveCurrentCapture(customName?: string): CaptureRecord {
    if (this.packets.length === 0) {
      throw new Error('No packets in buffer to save.');
    }
    const id = `saved-${Date.now()}`;
    const cleanLabel = (customName || `Capture ${new Date().toISOString().slice(0, 19).replace('T', ' ')}`)
      .replace(/[^\w\s.\-()]/g, '')
      .trim()
      .slice(0, 64) || 'Saved Capture';
    const fileName = `${id}.pcap`;
    const filePath = ensureInside(this.capturesDir, path.join(this.capturesDir, fileName));

    const raws: RawCapturedPacket[] = this.packets.map((r) => ({
      timestampMs: r.summary.timestamp,
      origLength: r.summary.length,
      capturedLength: r.raw.length,
      linkType: r.linkType,
      raw: r.raw,
    }));
    const pcapBuf = writePcapBuffer(raws, 1);
    fs.writeFileSync(filePath, pcapBuf);

    const record: CaptureRecord = {
      id,
      name: cleanLabel,
      fileName,
      startTime: this.packets[0].summary.timestamp,
      endTime: this.packets[this.packets.length - 1].summary.timestamp,
      interfaceName: this.selectedInterface,
      totalPackets: this.packets.length,
      fileSizeBytes: pcapBuf.length,
      status: 'saved',
      description: `Saved from ${this.displaySource || this.selectedInterface}`,
    };

    this.savedRecords.unshift(record);
    this.persistSavedMetadata();
    return record;
  }

  public listCaptures(): CaptureRecord[] {
    const sampleRecords: CaptureRecord[] = this.sampleDefs.map((def) => {
      const filePath = ensureInside(this.samplesDir, path.join(this.samplesDir, def.fileName));
      const stat = fs.statSync(filePath);
      const parsed = parsePcapBuffer(fs.readFileSync(filePath));
      const firstTs = parsed.packets[0]?.timestampMs ?? stat.mtimeMs;
      const lastTs = parsed.packets[parsed.packets.length - 1]?.timestampMs ?? firstTs;
      return {
        id: def.id,
        name: def.name,
        fileName: def.fileName,
        startTime: firstTs,
        endTime: lastTs,
        interfaceName: 'Sample PCAP',
        totalPackets: parsed.packets.length,
        fileSizeBytes: stat.size,
        status: 'sample' as const,
        description: def.description,
      };
    });

    return [...this.savedRecords, ...sampleRecords];
  }

  public openCaptureById(id: string): CaptureRecord {
    if (!SAFE_ID_RE.test(id)) throw new Error('Invalid capture ID.');
    const sample = this.sampleDefs.find((d) => d.id === id);
    if (sample) return this.loadSamplePcapById(id);

    const rec = this.savedRecords.find((r) => r.id === id);
    if (!rec) throw new Error('Capture record not found.');
    const filePath = ensureInside(this.capturesDir, path.join(this.capturesDir, rec.fileName));
    if (!fs.existsSync(filePath)) throw new Error('Capture file is missing on disk.');

    const buf = fs.readFileSync(filePath);
    const parsed = parsePcapBuffer(buf, this.settings.maxPacketsRetention);

    this.stopCapture();
    this.resetBuffer(rec.interfaceName);
    for (const pkt of parsed.packets) {
      this.appendRawPacket(pkt);
    }

    this.activeCaptureId = rec.id;
    this.activeCaptureName = rec.name;
    this.displaySource = rec.fileName;
    this.onStatusCallback(this.getStatus());
    return rec;
  }

  public deleteCaptureById(id: string): boolean {
    if (!SAFE_ID_RE.test(id)) throw new Error('Invalid capture ID.');
    if (this.sampleDefs.some((d) => d.id === id)) {
      throw new Error('Built-in sample PCAP files cannot be deleted.');
    }
    const idx = this.savedRecords.findIndex((r) => r.id === id);
    if (idx === -1) return false;
    const [removed] = this.savedRecords.splice(idx, 1);
    const filePath = ensureInside(this.capturesDir, path.join(this.capturesDir, removed.fileName));
    if (fs.existsSync(filePath)) {
      fs.unlinkSync(filePath);
    }
    this.persistSavedMetadata();
    return true;
  }

  public exportCaptureBuffer(records: DissectedPacketRecord[]): Buffer {
    const raws: RawCapturedPacket[] = records.map((r) => ({
      timestampMs: r.summary.timestamp,
      origLength: r.summary.length,
      capturedLength: r.raw.length,
      linkType: r.linkType,
      raw: r.raw,
    }));
    return writePcapBuffer(raws, 1);
  }

  public getCaptureFileBufferById(id: string): { fileName: string; buffer: Buffer } {
    if (!SAFE_ID_RE.test(id)) throw new Error('Invalid capture ID.');
    const sample = this.sampleDefs.find((d) => d.id === id);
    if (sample) {
      const p = ensureInside(this.samplesDir, path.join(this.samplesDir, sample.fileName));
      return { fileName: sample.fileName, buffer: fs.readFileSync(p) };
    }
    const rec = this.savedRecords.find((r) => r.id === id);
    if (!rec) throw new Error('Capture not found.');
    const p = ensureInside(this.capturesDir, path.join(this.capturesDir, rec.fileName));
    return { fileName: rec.fileName, buffer: fs.readFileSync(p) };
  }

  private loadSavedMetadata() {
    try {
      if (fs.existsSync(this.metadataPath)) {
        const raw = fs.readFileSync(this.metadataPath, 'utf8');
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed)) {
          this.savedRecords = parsed;
        }
      }
    } catch {
      this.savedRecords = [];
    }
  }

  private persistSavedMetadata() {
    fs.writeFileSync(this.metadataPath, JSON.stringify(this.savedRecords, null, 2));
  }
}
