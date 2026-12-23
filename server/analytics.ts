/**
 * Computes real-time statistics, conversations, endpoints, HTTP transactions,
 * and layered traffic classification summaries directly from captured packet records.
 */
import type {
  ClassificationConfidence,
  ClassificationSummary,
  ConversationEntry,
  EndpointEntry,
  HttpAnalysisResponse,
  HttpTransaction,
  StatisticsResponse,
  TimeBucketStat,
  TopEntry,
} from '../shared/types.ts';
import type { DissectedPacketRecord } from './dissector.ts';

function topEntries(
  map: Map<string, { packets: number; bytes: number; label?: string }>,
  totalPackets: number,
  limit = 10
): TopEntry[] {
  return Array.from(map.entries())
    .sort((a, b) => b[1].bytes - a[1].bytes || b[1].packets - a[1].packets)
    .slice(0, limit)
    .map(([key, v]) => ({
      key,
      label: v.label,
      packets: v.packets,
      bytes: v.bytes,
      percentage: totalPackets > 0 ? Number(((v.packets / totalPackets) * 100).toFixed(1)) : 0,
    }));
}

export function computeStatistics(
  records: DissectedPacketRecord[],
  intervalSec = 1
): StatisticsResponse {
  const totalPackets = records.length;
  let totalBytes = 0;
  let inboundPackets = 0;
  let inboundBytes = 0;
  let outboundPackets = 0;
  let outboundBytes = 0;
  let internalPackets = 0;
  let internalBytes = 0;

  let tcpCount = 0;
  let udpCount = 0;
  let httpRequestCount = 0;
  let httpResponseCount = 0;
  let dnsCount = 0;
  let icmpCount = 0;
  let unknownCount = 0;
  const tlsFlows = new Set<string>();

  let tcpPackets = 0;
  let tcpBytes = 0;
  const tcpConns = new Set<string>();
  let synCount = 0;
  let ackCount = 0;
  let finCount = 0;
  let rstCount = 0;
  let pshCount = 0;
  let retransmissionCount = 0;

  let udpPackets = 0;
  let udpBytes = 0;
  const udpFlows = new Set<string>();
  const udpEndpointMap = new Map<string, { packets: number; bytes: number }>();
  const udpPortMap = new Map<string, { packets: number; bytes: number }>();

  const protoMap = new Map<string, { count: number; bytes: number }>();
  const srcIpMap = new Map<string, { packets: number; bytes: number }>();
  const dstIpMap = new Map<string, { packets: number; bytes: number }>();
  const srcPortMap = new Map<string, { packets: number; bytes: number }>();
  const dstPortMap = new Map<string, { packets: number; bytes: number }>();
  const bucketMap = new Map<number, TimeBucketStat>();

  let minTs = Infinity;
  let maxTs = -Infinity;
  const bucketWidth = Math.max(1, Math.min(60, intervalSec));

  for (const r of records) {
    const p = r.summary;
    totalBytes += p.length;
    if (p.timestamp < minTs) minTs = p.timestamp;
    if (p.timestamp > maxTs) maxTs = p.timestamp;

    if (p.direction === 'inbound') {
      inboundPackets++;
      inboundBytes += p.length;
    } else if (p.direction === 'outbound') {
      outboundPackets++;
      outboundBytes += p.length;
    } else if (p.direction === 'internal') {
      internalPackets++;
      internalBytes += p.length;
    }

    const pEntry = protoMap.get(p.protocol) ?? { count: 0, bytes: 0 };
    pEntry.count++;
    pEntry.bytes += p.length;
    protoMap.set(p.protocol, pEntry);

    if (p.transportProtocol === 'TCP') {
      tcpCount++;
      tcpPackets++;
      tcpBytes += p.length;
      if (p.streamId) tcpConns.add(p.streamId);
      if (p.tcpFlags?.syn) synCount++;
      if (p.tcpFlags?.ack) ackCount++;
      if (p.tcpFlags?.fin) finCount++;
      if (p.tcpFlags?.rst) rstCount++;
      if (p.tcpFlags?.psh) pshCount++;
      if (p.isRetransmission) retransmissionCount++;
    }
    if (p.transportProtocol === 'UDP') {
      udpCount++;
      udpPackets++;
      udpBytes += p.length;
      if (p.streamId) udpFlows.add(p.streamId);
      const uEp = udpEndpointMap.get(p.srcIp) ?? { packets: 0, bytes: 0 };
      uEp.packets++;
      uEp.bytes += p.length;
      udpEndpointMap.set(p.srcIp, uEp);
      if (p.dstPort !== null) {
        const upKey = String(p.dstPort);
        const up = udpPortMap.get(upKey) ?? { packets: 0, bytes: 0 };
        up.packets++;
        up.bytes += p.length;
        udpPortMap.set(upKey, up);
      }
    }
    if (p.protocol === 'HTTP') {
      if (p.httpMethod) httpRequestCount++;
      else if (p.httpStatus !== null) httpResponseCount++;
    }
    if (p.protocol === 'TLS') {
      tlsFlows.add(p.streamId || `${p.srcIp}-${p.dstIp}:${p.dstPort}`);
    }
    if (p.protocol === 'DNS') dnsCount++;
    if (p.protocol === 'ICMP') icmpCount++;
    if (p.protocol === 'Unknown') unknownCount++;

    const sip = srcIpMap.get(p.srcIp) ?? { packets: 0, bytes: 0 };
    sip.packets++;
    sip.bytes += p.length;
    srcIpMap.set(p.srcIp, sip);

    const dip = dstIpMap.get(p.dstIp) ?? { packets: 0, bytes: 0 };
    dip.packets++;
    dip.bytes += p.length;
    dstIpMap.set(p.dstIp, dip);

    if (p.srcPort !== null) {
      const spKey = `${p.srcPort}/${p.transportProtocol}`;
      const sp = srcPortMap.get(spKey) ?? { packets: 0, bytes: 0 };
      sp.packets++;
      sp.bytes += p.length;
      srcPortMap.set(spKey, sp);
    }
    if (p.dstPort !== null) {
      const dpKey = `${p.dstPort}/${p.transportProtocol}`;
      const dp = dstPortMap.get(dpKey) ?? { packets: 0, bytes: 0 };
      dp.packets++;
      dp.bytes += p.length;
      dstPortMap.set(dpKey, dp);
    }

    const epochSec = Math.floor(p.timestamp / (bucketWidth * 1000)) * bucketWidth;
    let b = bucketMap.get(epochSec);
    if (!b) {
      const d = new Date(epochSec * 1000);
      const time = `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}:${String(d.getSeconds()).padStart(2, '0')}`;
      b = { time, epochSec, packets: 0, bytes: 0, tcp: 0, udp: 0, http: 0, tls: 0, dns: 0, icmp: 0, unknown: 0 };
      bucketMap.set(epochSec, b);
    }
    b.packets++;
    b.bytes += p.length;
    if (p.transportProtocol === 'TCP') b.tcp++;
    if (p.transportProtocol === 'UDP') b.udp++;
    if (p.protocol === 'HTTP') b.http++;
    if (p.protocol === 'TLS') b.tls++;
    if (p.protocol === 'DNS') b.dns++;
    if (p.protocol === 'ICMP') b.icmp++;
    if (p.protocol === 'Unknown') b.unknown++;
  }

  const durationSeconds =
    totalPackets > 1 && Number.isFinite(minTs) && Number.isFinite(maxTs)
      ? Math.max(0.1, Number(((maxTs - minTs) / 1000).toFixed(2)))
      : totalPackets === 1
      ? 1
      : 0;

  const protocolDistribution = Array.from(protoMap.entries())
    .sort((a, b) => b[1].count - a[1].count)
    .map(([protocol, v]) => ({
      protocol,
      count: v.count,
      percentage: totalPackets > 0 ? Number(((v.count / totalPackets) * 100).toFixed(1)) : 0,
      bytes: v.bytes,
      bytePercentage: totalBytes > 0 ? Number(((v.bytes / totalBytes) * 100).toFixed(1)) : 0,
    }));

  const timeSeries = Array.from(bucketMap.values())
    .sort((a, b) => a.epochSec - b.epochSec)
    .slice(-120);

  return {
    totalPackets,
    totalBytes,
    durationSeconds,
    packetsPerSecond: durationSeconds > 0 ? Number((totalPackets / durationSeconds).toFixed(2)) : 0,
    bytesPerSecond: durationSeconds > 0 ? Math.round(totalBytes / durationSeconds) : 0,
    inboundPackets,
    inboundBytes,
    outboundPackets,
    outboundBytes,
    internalPackets,
    internalBytes,
    tcpCount,
    udpCount,
    httpRequestCount,
    httpResponseCount,
    tlsFlowCount: tlsFlows.size,
    dnsCount,
    icmpCount,
    unknownCount,
    protocolDistribution,
    timeSeries,
    topSourceIps: topEntries(srcIpMap, totalPackets, 8),
    topDestinationIps: topEntries(dstIpMap, totalPackets, 8),
    topSourcePorts: topEntries(srcPortMap, totalPackets, 8),
    topDestinationPorts: topEntries(dstPortMap, totalPackets, 8),
    tcpAnalysis: {
      totalPackets: tcpPackets,
      connectionCount: tcpConns.size,
      synCount,
      ackCount,
      finCount,
      rstCount,
      pshCount,
      retransmissionCount,
      totalBytes: tcpBytes,
    },
    udpAnalysis: {
      totalPackets: udpPackets,
      flowCount: udpFlows.size,
      totalBytes: udpBytes,
      avgPacketLength: udpPackets > 0 ? Math.round(udpBytes / udpPackets) : 0,
      topEndpoints: topEntries(udpEndpointMap, udpPackets, 6),
      topPorts: topEntries(udpPortMap, udpPackets, 6),
    },
  };
}

export function computeConversations(records: DissectedPacketRecord[]): ConversationEntry[] {
  const map = new Map<string, ConversationEntry>();

  for (const r of records) {
    const p = r.summary;
    const epA = `${p.srcIp}:${p.srcPort ?? '-'}`;
    const epB = `${p.dstIp}:${p.dstPort ?? '-'}`;
    const canonical =
      epA <= epB
        ? `${p.transportProtocol}|${epA}|${epB}`
        : `${p.transportProtocol}|${epB}|${epA}`;

    let conv = map.get(canonical);
    if (!conv) {
      const filterExpression =
        p.srcPort !== null && p.dstPort !== null && (p.transportProtocol === 'TCP' || p.transportProtocol === 'UDP')
          ? `ip.addr == ${p.srcIp} && ip.addr == ${p.dstIp} && ${p.transportProtocol.toLowerCase()}.port == ${p.dstPort}`
          : `ip.addr == ${p.srcIp} && ip.addr == ${p.dstIp}`;

      conv = {
        id: canonical,
        srcIp: p.srcIp,
        dstIp: p.dstIp,
        srcPort: p.srcPort,
        dstPort: p.dstPort,
        protocol: p.protocol,
        transportProtocol: p.transportProtocol,
        packetsSent: 0,
        packetsReceived: 0,
        totalPackets: 0,
        bytesSent: 0,
        bytesReceived: 0,
        totalBytes: 0,
        durationSeconds: 0,
        firstSeen: p.timestamp,
        lastSeen: p.timestamp,
        filterExpression,
      };
      map.set(canonical, conv);
    }

    // Upgrade display protocol if an application protocol is identified on this flow
    if (
      (p.protocol === 'HTTP' || p.protocol === 'TLS' || p.protocol === 'DNS') &&
      conv.protocol !== p.protocol
    ) {
      conv.protocol = p.protocol;
    }

    if (p.srcIp === conv.srcIp && p.srcPort === conv.srcPort) {
      conv.packetsSent++;
      conv.bytesSent += p.length;
    } else {
      conv.packetsReceived++;
      conv.bytesReceived += p.length;
    }
    conv.totalPackets++;
    conv.totalBytes += p.length;
    if (p.timestamp < conv.firstSeen) conv.firstSeen = p.timestamp;
    if (p.timestamp > conv.lastSeen) conv.lastSeen = p.timestamp;
    conv.durationSeconds = Number(Math.max(0, (conv.lastSeen - conv.firstSeen) / 1000).toFixed(3));
  }

  return Array.from(map.values()).sort((a, b) => b.totalBytes - a.totalBytes);
}

export function computeEndpoints(
  records: DissectedPacketRecord[],
  dnsHostnames: Map<string, string>,
  resolveHostnames: boolean
): EndpointEntry[] {
  const map = new Map<
    string,
    {
      ip: string;
      mac: string | null;
      packetsSent: number;
      packetsReceived: number;
      bytes: number;
      protocols: Set<string>;
      firstSeen: number;
      lastSeen: number;
    }
  >();

  const ensure = (ip: string, mac: string | null, ts: number) => {
    let e = map.get(ip);
    if (!e) {
      e = {
        ip,
        mac,
        packetsSent: 0,
        packetsReceived: 0,
        bytes: 0,
        protocols: new Set(),
        firstSeen: ts,
        lastSeen: ts,
      };
      map.set(ip, e);
    }
    if (!e.mac && mac) e.mac = mac;
    if (ts < e.firstSeen) e.firstSeen = ts;
    if (ts > e.lastSeen) e.lastSeen = ts;
    return e;
  };

  for (const r of records) {
    const p = r.summary;
    const src = ensure(p.srcIp, p.srcMac, p.timestamp);
    src.packetsSent++;
    src.bytes += p.length;
    src.protocols.add(p.protocol);

    const dst = ensure(p.dstIp, p.dstMac, p.timestamp);
    dst.packetsReceived++;
    dst.bytes += p.length;
    dst.protocols.add(p.protocol);
  }

  return Array.from(map.values())
    .map((e) => ({
      ip: e.ip,
      hostname: resolveHostnames ? dnsHostnames.get(e.ip) ?? null : null,
      mac: e.mac,
      packets: e.packetsSent + e.packetsReceived,
      packetsSent: e.packetsSent,
      packetsReceived: e.packetsReceived,
      bytes: e.bytes,
      protocols: Array.from(e.protocols),
      firstSeen: e.firstSeen,
      lastSeen: e.lastSeen,
    }))
    .sort((a, b) => b.bytes - a.bytes);
}

export function computeHttpAnalysis(records: DissectedPacketRecord[]): HttpAnalysisResponse {
  let requestCount = 0;
  let responseCount = 0;
  let getCount = 0;
  let postCount = 0;
  let otherMethodCount = 0;

  const statusMap = new Map<string, number>();
  const hostMap = new Map<string, { packets: number; bytes: number }>();
  const pathMap = new Map<string, { packets: number; bytes: number }>();
  const contentTypeMap = new Map<string, { packets: number; bytes: number }>();
  const transactions: HttpTransaction[] = [];

  const tlsMap = new Map<
    string,
    {
      id: string;
      srcIp: string;
      dstIp: string;
      dstPort: number;
      sni: string | null;
      version: string | null;
      handshakes: Set<string>;
      packets: number;
      bytes: number;
    }
  >();

  for (const r of records) {
    const p = r.summary;
    if (p.protocol === 'HTTP') {
      const isRequest = p.httpMethod !== null;
      if (isRequest) {
        requestCount++;
        if (p.httpMethod === 'GET') getCount++;
        else if (p.httpMethod === 'POST') postCount++;
        else otherMethodCount++;

        if (p.httpHost) {
          const h = hostMap.get(p.httpHost) ?? { packets: 0, bytes: 0 };
          h.packets++;
          h.bytes += p.length;
          hostMap.set(p.httpHost, h);
        }
        if (p.httpUri) {
          const cleanPath = p.httpUri.split('?')[0];
          const u = pathMap.get(cleanPath) ?? { packets: 0, bytes: 0 };
          u.packets++;
          u.bytes += p.length;
          pathMap.set(cleanPath, u);
        }
      } else {
        responseCount++;
        if (p.httpStatus !== null) {
          const codeStr = String(p.httpStatus);
          statusMap.set(codeStr, (statusMap.get(codeStr) ?? 0) + 1);
        }
        if (p.httpContentType) {
          const ct = contentTypeMap.get(p.httpContentType) ?? { packets: 0, bytes: 0 };
          ct.packets++;
          ct.bytes += p.length;
          contentTypeMap.set(p.httpContentType, ct);
        }
      }

      transactions.push({
        id: `http-${p.id}`,
        packetNo: p.no,
        packetId: p.id,
        timestamp: p.timestamp,
        timeStr: p.timeStr,
        kind: isRequest ? 'request' : 'response',
        method: p.httpMethod,
        uri: p.httpUri,
        host: p.httpHost,
        version: r.httpVersion,
        statusCode: p.httpStatus,
        reasonPhrase: r.httpReasonPhrase,
        contentType: p.httpContentType,
        contentLength: r.httpContentLength,
        srcIp: p.srcIp,
        dstIp: p.dstIp,
        srcPort: p.srcPort,
        dstPort: p.dstPort,
        length: p.length,
        headers: r.httpHeaders,
        reassembled: r.httpReassembled,
        pairedPacketId: r.httpPairedPacketId,
        responseStatus: r.httpResponseStatus,
      });
    } else if (p.protocol === 'TLS') {
      const key = p.streamId || `${p.srcIp}-${p.dstIp}:${p.dstPort}`;
      let entry = tlsMap.get(key);
      if (!entry) {
        entry = {
          id: key,
          srcIp: p.srcIp,
          dstIp: p.dstIp,
          dstPort: p.dstPort ?? 443,
          sni: p.tlsSni,
          version: p.tlsVersion,
          handshakes: new Set(),
          packets: 0,
          bytes: 0,
        };
        tlsMap.set(key, entry);
      }
      if (!entry.sni && p.tlsSni) entry.sni = p.tlsSni;
      if (!entry.version && p.tlsVersion) entry.version = p.tlsVersion;
      if (p.tlsHandshakeType) entry.handshakes.add(p.tlsHandshakeType);
      entry.packets++;
      entry.bytes += p.length;
    }
  }

  return {
    requestCount,
    responseCount,
    getCount,
    postCount,
    otherMethodCount,
    statusDistribution: Array.from(statusMap.entries())
      .sort((a, b) => a[0].localeCompare(b[0]))
      .map(([status, count]) => ({ status, count })),
    topHosts: topEntries(hostMap, requestCount, 8),
    topPaths: topEntries(pathMap, requestCount, 8),
    contentTypes: topEntries(contentTypeMap, responseCount, 8),
    transactions,
    tlsConnections: Array.from(tlsMap.values()).map((t) => ({
      id: t.id,
      srcIp: t.srcIp,
      dstIp: t.dstIp,
      dstPort: t.dstPort,
      sni: t.sni,
      version: t.version,
      handshakeSummary: Array.from(t.handshakes).join(', ') || 'Encrypted flow',
      packets: t.packets,
      bytes: t.bytes,
    })),
  };
}

export function computeClassificationSummary(
  records: DissectedPacketRecord[]
): ClassificationSummary {
  const totalPackets = records.length;
  const l2Map = new Map<string, number>();
  const l3Map = new Map<string, number>();
  const l4Map = new Map<string, number>();
  const l7Map = new Map<string, number>();
  const confMap = new Map<ClassificationConfidence, number>([
    ['High', 0],
    ['Medium', 0],
    ['Low', 0],
  ]);
  const methodMap = new Map<string, number>();
  const stackMap = new Map<string, { count: number; bytes: number }>();
  const unknownSamples = [];

  for (const r of records) {
    const p = r.summary;
    if (p.layers.includes('ETH')) l2Map.set('Ethernet II', (l2Map.get('Ethernet II') ?? 0) + 1);
    if (p.layers.includes('SLL')) l2Map.set('Linux SLL', (l2Map.get('Linux SLL') ?? 0) + 1);

    if (p.layers.includes('IPv4')) l3Map.set('IPv4', (l3Map.get('IPv4') ?? 0) + 1);
    if (p.layers.includes('IPv6')) l3Map.set('IPv6', (l3Map.get('IPv6') ?? 0) + 1);
    if (p.layers.includes('ARP')) l3Map.set('ARP', (l3Map.get('ARP') ?? 0) + 1);

    if (p.layers.includes('TCP')) l4Map.set('TCP', (l4Map.get('TCP') ?? 0) + 1);
    if (p.layers.includes('UDP')) l4Map.set('UDP', (l4Map.get('UDP') ?? 0) + 1);
    if (p.layers.includes('ICMP')) l4Map.set('ICMP', (l4Map.get('ICMP') ?? 0) + 1);

    if (p.layers.includes('HTTP')) l7Map.set('HTTP', (l7Map.get('HTTP') ?? 0) + 1);
    if (p.layers.includes('TLS')) l7Map.set('TLS / HTTPS', (l7Map.get('TLS / HTTPS') ?? 0) + 1);
    if (p.layers.includes('DNS')) l7Map.set('DNS', (l7Map.get('DNS') ?? 0) + 1);
    if (p.protocol === 'Unknown') l7Map.set('Unknown', (l7Map.get('Unknown') ?? 0) + 1);

    confMap.set(p.classificationConfidence, (confMap.get(p.classificationConfidence) ?? 0) + 1);
    methodMap.set(p.detectionMethod, (methodMap.get(p.detectionMethod) ?? 0) + 1);

    const stack = p.layers.filter((l) => l !== 'FRAME').join(' → ');
    const st = stackMap.get(stack) ?? { count: 0, bytes: 0 };
    st.count++;
    st.bytes += p.length;
    stackMap.set(stack, st);

    if (p.protocol === 'Unknown' && unknownSamples.length < 25) {
      unknownSamples.push(p);
    }
  }

  const formatLayer = (m: Map<string, number>) =>
    Array.from(m.entries())
      .sort((a, b) => b[1] - a[1])
      .map(([name, count]) => ({
        name,
        count,
        percentage: totalPackets > 0 ? Number(((count / totalPackets) * 100).toFixed(1)) : 0,
      }));

  return {
    totalPackets,
    layerBreakdown: [
      { layer: 'L2 Link', protocols: formatLayer(l2Map) },
      { layer: 'L3 Network', protocols: formatLayer(l3Map) },
      { layer: 'L4 Transport', protocols: formatLayer(l4Map) },
      { layer: 'L7 Application', protocols: formatLayer(l7Map) },
    ],
    confidenceBreakdown: (['High', 'Medium', 'Low'] as ClassificationConfidence[]).map((level) => {
      const count = confMap.get(level) ?? 0;
      return {
        level,
        count,
        percentage: totalPackets > 0 ? Number(((count / totalPackets) * 100).toFixed(1)) : 0,
      };
    }),
    methodBreakdown: Array.from(methodMap.entries())
      .sort((a, b) => b[1] - a[1])
      .map(([method, count]) => ({
        method,
        count,
        percentage: totalPackets > 0 ? Number(((count / totalPackets) * 100).toFixed(1)) : 0,
      })),
    multiLayerCombinations: Array.from(stackMap.entries())
      .sort((a, b) => b[1].count - a[1].count)
      .slice(0, 12)
      .map(([stack, v]) => ({
        stack,
        count: v.count,
        bytes: v.bytes,
        percentage: totalPackets > 0 ? Number(((v.count / totalPackets) * 100).toFixed(1)) : 0,
      })),
    unknownSamples,
  };
}
