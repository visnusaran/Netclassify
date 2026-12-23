import express from 'express';
import http from 'http';
import path from 'path';
import { WebSocket, WebSocketServer } from 'ws';
import { createServer as createViteServer } from 'vite';
import type { PacketListResponse, PacketSummary } from './shared/types.ts';
import {
  computeClassificationSummary,
  computeConversations,
  computeEndpoints,
  computeHttpAnalysis,
  computeStatistics,
} from './server/analytics.ts';
import { CaptureManager } from './server/captureManager.ts';
import type { DissectedPacketRecord } from './server/dissector.ts';
import { compileDisplayFilter, SUPPORTED_FILTER_FIELDS } from './server/filterEngine.ts';

const PORT = Number(process.env.PORT || 3000);
const MAX_UPLOAD_BYTES = 25 * 1024 * 1024; // 25 MB limit
const DATA_ROOT = path.resolve(process.cwd(), 'server', 'data');

function csvSafeCell(val: unknown): string {
  const s = String(val ?? '');
  const guarded = /^[=+\-@\t\r]/.test(s) ? `'${s}` : s;
  return `"${guarded.replace(/"/g, '""')}"`;
}

function sortRecords(
  records: DissectedPacketRecord[],
  sortBy: string,
  sortDir: string
): DissectedPacketRecord[] {
  const dir = sortDir === 'desc' ? -1 : 1;
  return [...records].sort((a, b) => {
    const pa = a.summary;
    const pb = b.summary;
    switch (sortBy) {
      case 'no': return (pa.no - pb.no) * dir;
      case 'time': return (pa.timestamp - pb.timestamp) * dir;
      case 'srcIp': return pa.srcIp.localeCompare(pb.srcIp) * dir;
      case 'dstIp': return pa.dstIp.localeCompare(pb.dstIp) * dir;
      case 'protocol': return pa.protocol.localeCompare(pb.protocol) * dir;
      case 'length': return (pa.length - pb.length) * dir;
      case 'info': return pa.info.localeCompare(pb.info) * dir;
      default: return (pa.no - pb.no) * dir;
    }
  });
}

function queryPackets(
  manager: CaptureManager,
  filter: string,
  offset = 0,
  limit = 100,
  sortBy = 'no',
  sortDir = 'asc'
): PacketListResponse {
  const all = manager.getPackets();
  const compiled = compileDisplayFilter(filter);
  const filtered = compiled.validation.valid
    ? all.filter((r) => compiled.predicate(r.summary))
    : [];
  const sorted = sortRecords(filtered, sortBy, sortDir);
  const safeOffset = Math.max(0, Math.floor(offset));
  const safeLimit = Math.max(1, Math.min(500, Math.floor(limit)));

  return {
    packets: sorted.slice(safeOffset, safeOffset + safeLimit).map((r) => r.summary),
    total: all.length,
    filteredTotal: filtered.length,
    offset: safeOffset,
    limit: safeLimit,
    filter,
    validation: compiled.validation,
  };
}

async function startServer() {
  const app = express();
  app.disable('x-powered-by');
  app.use(express.json({ limit: '2mb' }));

  const server = http.createServer(app);
  const wss = new WebSocketServer({ server, path: '/ws' });
  const manager = new CaptureManager(DATA_ROOT);

  const broadcast = (payload: unknown) => {
    const msg = JSON.stringify(payload);
    for (const client of wss.clients) {
      if (client.readyState === WebSocket.OPEN) {
        client.send(msg);
      }
    }
  };

  manager.setCallbacks(
    (packets: PacketSummary[], status) => {
      broadcast({ type: 'packets:batch', packets, status });
    },
    (status) => {
      broadcast({ type: 'capture:status', status });
    }
  );

  wss.on('connection', (ws) => {
    ws.send(JSON.stringify({ type: 'capture:status', status: manager.getStatus() }));
  });

  // --- API Routes ---

  app.get('/api/interfaces', (_req, res) => {
    res.json({
      interfaces: manager.getInterfaces(),
      status: manager.getStatus(),
    });
  });

  app.get('/api/capture/status', (_req, res) => {
    res.json(manager.getStatus());
  });

  app.post('/api/capture/start', (req, res) => {
    try {
      const { interfaceName, captureFilter, sampleId } = req.body ?? {};
      const status = manager.startCapture(
        typeof interfaceName === 'string' ? interfaceName : undefined,
        typeof captureFilter === 'string' ? captureFilter : '',
        typeof sampleId === 'string' ? sampleId : undefined
      );
      res.json(status);
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  app.post('/api/capture/stop', (_req, res) => {
    res.json(manager.stopCapture());
  });

  app.post('/api/capture/restart', (_req, res) => {
    try {
      res.json(manager.restartCapture());
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  app.post('/api/capture/clear', (_req, res) => {
    res.json(manager.clearPackets());
  });

  app.post('/api/capture/save', (req, res) => {
    try {
      const name = typeof req.body?.name === 'string' ? req.body.name : undefined;
      const record = manager.saveCurrentCapture(name);
      res.json({ record });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  app.get('/api/packets', (req, res) => {
    const filter = typeof req.query.filter === 'string' ? req.query.filter : '';
    const offset = Number(req.query.offset ?? 0);
    const limit = Number(req.query.limit ?? 100);
    const sortBy = typeof req.query.sortBy === 'string' ? req.query.sortBy : 'no';
    const sortDir = typeof req.query.sortDir === 'string' ? req.query.sortDir : 'asc';
    res.json(queryPackets(manager, filter, offset, limit, sortBy, sortDir));
  });

  app.post('/api/packets/filter', (req, res) => {
    const filter = typeof req.body?.filter === 'string' ? req.body.filter : '';
    const offset = Number(req.body?.offset ?? 0);
    const limit = Number(req.body?.limit ?? 100);
    const sortBy = typeof req.body?.sortBy === 'string' ? req.body.sortBy : 'no';
    const sortDir = typeof req.body?.sortDir === 'string' ? req.body.sortDir : 'asc';
    res.json(queryPackets(manager, filter, offset, limit, sortBy, sortDir));
  });

  app.post('/api/filter/validate', (req, res) => {
    const filter = typeof req.body?.filter === 'string' ? req.body.filter : '';
    const compiled = compileDisplayFilter(filter);
    res.json({
      ...compiled.validation,
      fields: SUPPORTED_FILTER_FIELDS,
    });
  });

  app.get('/api/packets/:id', (req, res) => {
    const id = Number(req.params.id);
    if (!Number.isFinite(id)) {
      res.status(400).json({ error: 'Invalid packet ID.' });
      return;
    }
    const record = manager.getPacketById(id);
    if (!record) {
      res.status(404).json({ error: 'Packet not found.' });
      return;
    }
    res.json(record.detail);
  });

  app.get('/api/statistics', (req, res) => {
    const intervalSec = Number(req.query.interval ?? 1);
    const filter = typeof req.query.filter === 'string' ? req.query.filter : '';
    let records = manager.getPackets();
    if (filter.trim()) {
      const compiled = compileDisplayFilter(filter);
      if (compiled.validation.valid) {
        records = records.filter((r) => compiled.predicate(r.summary));
      }
    }
    res.json(computeStatistics(records, intervalSec));
  });

  app.get('/api/conversations', (_req, res) => {
    res.json({ conversations: computeConversations(manager.getPackets()) });
  });

  app.get('/api/endpoints', (_req, res) => {
    const settings = manager.getSettings();
    res.json({
      endpoints: computeEndpoints(
        manager.getPackets(),
        manager.getDnsHostnames(),
        settings.resolveHostnamesFromDns
      ),
    });
  });

  app.get('/api/http', (_req, res) => {
    res.json(computeHttpAnalysis(manager.getPackets()));
  });

  app.get('/api/classification', (_req, res) => {
    res.json(computeClassificationSummary(manager.getPackets()));
  });

  app.get('/api/captures', (_req, res) => {
    res.json({ captures: manager.listCaptures() });
  });

  app.post('/api/captures/:id/open', (req, res) => {
    try {
      const record = manager.openCaptureById(req.params.id);
      res.json({ record, status: manager.getStatus() });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  app.delete('/api/captures/:id', (req, res) => {
    try {
      const deleted = manager.deleteCaptureById(req.params.id);
      if (!deleted) {
        res.status(404).json({ error: 'Capture not found.' });
        return;
      }
      res.json({ deleted: true });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  // Binary PCAP / PCAPNG upload (raw application/octet-stream with size cap)
  app.post(
    '/api/pcap/upload',
    express.raw({ type: 'application/octet-stream', limit: MAX_UPLOAD_BYTES }),
    (req, res) => {
      try {
        const rawName = String(req.headers['x-file-name'] || 'capture.pcap');
        const buf = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);
        if (buf.length === 0) {
          res.status(400).json({ error: 'Uploaded file is empty.' });
          return;
        }
        if (buf.length > MAX_UPLOAD_BYTES) {
          res.status(413).json({ error: 'File exceeds maximum upload size (25 MB).' });
          return;
        }
        const result = manager.loadUploadedPcap(buf, rawName);
        res.json({
          record: result.record,
          warnings: result.warnings,
          status: manager.getStatus(),
        });
      } catch (err) {
        res.status(400).json({ error: (err as Error).message });
      }
    }
  );

  app.get('/api/export/csv', (req, res) => {
    const filter = typeof req.query.filter === 'string' ? req.query.filter : '';
    const compiled = compileDisplayFilter(filter);
    const records = compiled.validation.valid
      ? manager.getPackets().filter((r) => compiled.predicate(r.summary))
      : manager.getPackets();

    const header = ['No.', 'Timestamp', 'Time', 'Source', 'SrcPort', 'Destination', 'DstPort', 'Protocol', 'Layers', 'Length', 'Direction', 'Confidence', 'Info'].join(',');
    const rows = records.map((r) => {
      const p = r.summary;
      return [
        p.no,
        new Date(p.timestamp).toISOString(),
        p.timeStr,
        p.srcIp,
        p.srcPort ?? '',
        p.dstIp,
        p.dstPort ?? '',
        p.protocol,
        p.layers.join(' > '),
        p.length,
        p.direction,
        p.classificationConfidence,
        p.info,
      ].map(csvSafeCell).join(',');
    });

    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="netclassify_packets.csv"');
    res.send([header, ...rows].join('\n'));
  });

  app.get('/api/export/json', (req, res) => {
    const filter = typeof req.query.filter === 'string' ? req.query.filter : '';
    const compiled = compileDisplayFilter(filter);
    const records = compiled.validation.valid
      ? manager.getPackets().filter((r) => compiled.predicate(r.summary))
      : manager.getPackets();

    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="netclassify_packets.json"');
    res.send(JSON.stringify({
      exportedAt: new Date().toISOString(),
      filter: filter || null,
      capture: manager.getStatus(),
      statistics: computeStatistics(records, 1),
      packets: records.map((r) => r.summary),
    }, null, 2));
  });

  app.get('/api/export/pcap', (req, res) => {
    try {
      const captureId = typeof req.query.captureId === 'string' ? req.query.captureId : '';
      if (captureId) {
        const file = manager.getCaptureFileBufferById(captureId);
        res.setHeader('Content-Type', 'application/vnd.tcpdump.pcap');
        res.setHeader('Content-Disposition', `attachment; filename="${file.fileName.replace(/[^a-zA-Z0-9._-]/g, '_')}"`);
        res.send(file.buffer);
        return;
      }

      const filter = typeof req.query.filter === 'string' ? req.query.filter : '';
      const compiled = compileDisplayFilter(filter);
      const records = compiled.validation.valid
        ? manager.getPackets().filter((r) => compiled.predicate(r.summary))
        : manager.getPackets();
      const buf = manager.exportCaptureBuffer(records);
      res.setHeader('Content-Type', 'application/vnd.tcpdump.pcap');
      res.setHeader('Content-Disposition', 'attachment; filename="netclassify_capture.pcap"');
      res.send(buf);
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  app.get('/api/settings', (_req, res) => {
    res.json(manager.getSettings());
  });

  app.put('/api/settings', (req, res) => {
    const updated = manager.updateSettings(req.body ?? {});
    res.json(updated);
  });

  // --- Frontend Serving ---
  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  server.listen(PORT, '0.0.0.0', () => {
    console.log(`NetClassify server running at http://localhost:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start NetClassify server:', err);
  process.exit(1);
});
