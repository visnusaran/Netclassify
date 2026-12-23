/**
 * Layered protocol dissector and traffic classification engine.
 * Parses Ethernet II, ARP, IPv4, IPv6, ICMP, TCP, UDP, HTTP, TLS, and DNS.
 * Maintains strict separation between transport-layer and application-layer metadata.
 * Never claims decrypted content for TLS/HTTPS traffic.
 */
import type {
  ClassificationConfidence,
  PacketDetail,
  PacketDetailSection,
  PacketSummary,
  ProtocolName,
  TcpFlags,
} from '../shared/types.ts';
import type { RawCapturedPacket } from './pcapParser.ts';

const HTTP_METHODS = ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS', 'TRACE', 'CONNECT'];

const SENSITIVE_HEADER_NAMES = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'set-cookie',
  'x-api-key',
  'x-auth-token',
]);

const DNS_TYPES: Record<number, string> = {
  1: 'A',
  2: 'NS',
  5: 'CNAME',
  6: 'SOA',
  12: 'PTR',
  15: 'MX',
  16: 'TXT',
  28: 'AAAA',
  33: 'SRV',
  65: 'HTTPS',
  255: 'ANY',
};

const TLS_VERSIONS: Record<number, string> = {
  0x0300: 'SSL 3.0',
  0x0301: 'TLS 1.0',
  0x0302: 'TLS 1.1',
  0x0303: 'TLS 1.2',
  0x0304: 'TLS 1.3',
};

const TLS_HANDSHAKE_TYPES: Record<number, string> = {
  0: 'Hello Request',
  1: 'Client Hello',
  2: 'Server Hello',
  4: 'New Session Ticket',
  8: 'Encrypted Extensions',
  11: 'Certificate',
  12: 'Server Key Exchange',
  13: 'Certificate Request',
  14: 'Server Hello Done',
  15: 'Certificate Verify',
  16: 'Client Key Exchange',
  20: 'Finished',
};

const ICMP_TYPES: Record<number, string> = {
  0: 'Echo (ping) reply',
  3: 'Destination unreachable',
  4: 'Source quench',
  5: 'Redirect',
  8: 'Echo (ping) request',
  11: 'Time exceeded',
};

export interface DissectContext {
  localSubnetPrefix: string;
  sanitizeSensitiveHeaders: boolean;
  seenTcpSeqs: Map<string, Set<string>>;
  dnsHostnames: Map<string, string>;
  httpStreamRequests: Map<string, { packetId: number; method: string; uri: string; host: string | null }>;
  interfaceName: string;
  baseTimestampMs: number;
}

export function createDissectContext(
  interfaceName: string,
  localSubnetPrefix = '192.168.1.',
  sanitizeSensitiveHeaders = true
): DissectContext {
  return {
    localSubnetPrefix,
    sanitizeSensitiveHeaders,
    seenTcpSeqs: new Map(),
    dnsHostnames: new Map(),
    httpStreamRequests: new Map(),
    interfaceName,
    baseTimestampMs: 0,
  };
}

export interface DissectedPacketRecord {
  summary: PacketSummary;
  detail: PacketDetail;
  raw: Buffer;
  linkType: number;
  httpHeaders: Array<{ name: string; value: string }>;
  httpReasonPhrase: string | null;
  httpContentLength: number | null;
  httpVersion: string | null;
  httpReassembled: boolean;
  httpPairedPacketId: number | null;
  httpResponseStatus: number | null;
}

function formatMac(buf: Buffer, offset: number): string {
  const parts: string[] = [];
  for (let i = 0; i < 6; i++) {
    parts.push(buf[offset + i].toString(16).padStart(2, '0'));
  }
  return parts.join(':');
}

function formatIpv4(buf: Buffer, offset: number): string {
  return `${buf[offset]}.${buf[offset + 1]}.${buf[offset + 2]}.${buf[offset + 3]}`;
}

function formatIpv6(buf: Buffer, offset: number): string {
  const groups: string[] = [];
  for (let i = 0; i < 16; i += 2) {
    groups.push(buf.readUInt16BE(offset + i).toString(16));
  }
  return groups.join(':').replace(/\b:?(?:0+:?){2,}/, '::');
}

function formatTimeOfDay(ms: number): string {
  const d = new Date(ms);
  const hh = String(d.getHours()).padStart(2, '0');
  const mm = String(d.getMinutes()).padStart(2, '0');
  const ss = String(d.getSeconds()).padStart(2, '0');
  const mmm = String(d.getMilliseconds()).padStart(3, '0');
  return `${hh}:${mm}:${ss}.${mmm}`;
}

function isLocalIp(ip: string, prefix: string): boolean {
  if (!ip) return false;
  if (prefix && ip.startsWith(prefix)) return true;
  if (ip === '127.0.0.1' || ip === '::1') return true;
  return false;
}

function sanitizeText(input: string, maxLen = 200): string {
  return input
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, '.')
    .slice(0, maxLen);
}

function buildHexDump(buf: Buffer): { hexBytes: string[]; asciiChars: string[] } {
  const hexBytes: string[] = [];
  const asciiChars: string[] = [];
  const limit = Math.min(buf.length, 4096);
  for (let i = 0; i < limit; i++) {
    const b = buf[i];
    hexBytes.push(b.toString(16).padStart(2, '0'));
    asciiChars.push(b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : '.');
  }
  return { hexBytes, asciiChars };
}

function parseDnsName(buf: Buffer, start: number, msgStart: number): { name: string; nextOffset: number } {
  const labels: string[] = [];
  let off = start;
  let nextOffset = start;
  let jumped = false;
  let guard = 0;

  while (off < buf.length && guard++ < 64) {
    const len = buf[off];
    if (len === 0) {
      if (!jumped) nextOffset = off + 1;
      break;
    }
    if ((len & 0xc0) === 0xc0) {
      if (off + 1 >= buf.length) break;
      const ptr = ((len & 0x3f) << 8) | buf[off + 1];
      if (!jumped) nextOffset = off + 2;
      jumped = true;
      off = msgStart + ptr;
      continue;
    }
    off += 1;
    if (off + len > buf.length) break;
    labels.push(sanitizeText(buf.subarray(off, off + len).toString('ascii'), 63));
    off += len;
    if (!jumped) nextOffset = off;
  }

  return { name: labels.join('.') || '.', nextOffset };
}

function extractTlsSni(buf: Buffer, offset: number, end: number): string | null {
  try {
    // Handshake body starts at offset (after 4-byte handshake header)
    if (offset + 34 > end) return null;
    let p = offset + 2 + 32; // version (2) + random (32)
    if (p >= end) return null;
    const sessionIdLen = buf[p];
    p += 1 + sessionIdLen;
    if (p + 2 > end) return null;
    const cipherLen = buf.readUInt16BE(p);
    p += 2 + cipherLen;
    if (p >= end) return null;
    const compLen = buf[p];
    p += 1 + compLen;
    if (p + 2 > end) return null;
    const extTotalLen = buf.readUInt16BE(p);
    p += 2;
    const extEnd = Math.min(p + extTotalLen, end);

    while (p + 4 <= extEnd) {
      const extType = buf.readUInt16BE(p);
      const extLen = buf.readUInt16BE(p + 2);
      p += 4;
      if (extType === 0x0000 && p + 5 <= extEnd) {
        // Server Name Indication
        const listLen = buf.readUInt16BE(p);
        const nameType = buf[p + 2];
        const nameLen = buf.readUInt16BE(p + 3);
        if (nameType === 0 && listLen >= nameLen + 3 && p + 5 + nameLen <= extEnd) {
          return sanitizeText(buf.subarray(p + 5, p + 5 + nameLen).toString('ascii'), 120);
        }
      }
      p += extLen;
    }
  } catch {
    return null;
  }
  return null;
}

function parseHttpPayload(
  payload: Buffer,
  sanitizeHeaders: boolean
): {
  kind: 'request' | 'response';
  method: string | null;
  uri: string | null;
  version: string | null;
  statusCode: number | null;
  reasonPhrase: string | null;
  host: string | null;
  contentType: string | null;
  contentLength: number | null;
  headers: Array<{ name: string; value: string }>;
  bodyPreview: string | null;
} | null {
  if (payload.length < 10) return null;
  const text = payload.toString('utf8', 0, Math.min(payload.length, 4096));
  const headerEndIdx = text.indexOf('\r\n\r\n');
  const altHeaderEndIdx = headerEndIdx === -1 ? text.indexOf('\n\n') : headerEndIdx;
  const headerText = altHeaderEndIdx !== -1 ? text.slice(0, altHeaderEndIdx) : text;
  const lines = headerText.split(/\r?\n/);
  if (lines.length === 0) return null;

  const firstLine = lines[0];
  let kind: 'request' | 'response' | null = null;
  let method: string | null = null;
  let uri: string | null = null;
  let version: string | null = null;
  let statusCode: number | null = null;
  let reasonPhrase: string | null = null;

  const reqMatch = firstLine.match(/^([A-Z]{3,10})\s+(\S+)\s+(HTTP\/\d\.\d)$/);
  const resMatch = firstLine.match(/^(HTTP\/\d\.\d)\s+(\d{3})\s*(.*)$/);

  if (reqMatch && HTTP_METHODS.includes(reqMatch[1])) {
    kind = 'request';
    method = reqMatch[1];
    uri = sanitizeText(reqMatch[2], 180);
    version = reqMatch[3];
  } else if (resMatch) {
    kind = 'response';
    version = resMatch[1];
    statusCode = parseInt(resMatch[2], 10);
    reasonPhrase = sanitizeText(resMatch[3] || '', 64);
  } else {
    return null;
  }

  const headers: Array<{ name: string; value: string }> = [];
  let host: string | null = null;
  let contentType: string | null = null;
  let contentLength: number | null = null;

  for (let i = 1; i < lines.length; i++) {
    const colon = lines[i].indexOf(':');
    if (colon <= 0) continue;
    const rawName = lines[i].slice(0, colon).trim();
    const rawValue = lines[i].slice(colon + 1).trim();
    const lower = rawName.toLowerCase();

    let value = sanitizeText(rawValue, 180);
    if (sanitizeHeaders && SENSITIVE_HEADER_NAMES.has(lower)) {
      value = '[redacted for privacy]';
    }

    headers.push({ name: sanitizeText(rawName, 64), value });
    if (lower === 'host') host = value;
    if (lower === 'content-type') contentType = value.split(';')[0].trim();
    if (lower === 'content-length') {
      const parsed = parseInt(rawValue, 10);
      if (Number.isFinite(parsed)) contentLength = parsed;
    }
  }

  let bodyPreview: string | null = null;
  if (altHeaderEndIdx !== -1) {
    const bodyStart = altHeaderEndIdx + (headerEndIdx !== -1 ? 4 : 2);
    if (bodyStart < text.length) {
      bodyPreview = sanitizeText(text.slice(bodyStart, bodyStart + 240), 240);
    }
  }

  return {
    kind,
    method,
    uri,
    version,
    statusCode,
    reasonPhrase,
    host,
    contentType,
    contentLength,
    headers,
    bodyPreview,
  };
}

export function dissectPacket(
  pkt: RawCapturedPacket,
  id: number,
  no: number,
  ctx: DissectContext
): DissectedPacketRecord {
  const buf = pkt.raw;
  if (ctx.baseTimestampMs === 0) {
    ctx.baseTimestampMs = pkt.timestampMs;
  }

  const layers: string[] = ['FRAME'];
  const sections: PacketDetailSection[] = [];
  const notes: string[] = [];

  sections.push({
    id: 'frame',
    title: 'Frame Details',
    summary: `Frame ${no}: ${pkt.origLength} bytes on wire, ${pkt.capturedLength} bytes captured`,
    fields: [
      { label: 'Frame Number', value: String(no) },
      { label: 'Capture Timestamp', value: new Date(pkt.timestampMs).toISOString() },
      { label: 'Relative Time', value: `${((pkt.timestampMs - ctx.baseTimestampMs) / 1000).toFixed(6)} s` },
      { label: 'Frame Length', value: `${pkt.origLength} bytes` },
      { label: 'Captured Length', value: `${pkt.capturedLength} bytes` },
      { label: 'Interface', value: ctx.interfaceName },
      { label: 'Link Type', value: pkt.linkType === 1 ? 'Ethernet (1)' : pkt.linkType === 101 ? 'Raw IP (101)' : String(pkt.linkType) },
    ],
  });

  let offset = 0;
  let etherType = 0;
  let srcMac: string | null = null;
  let dstMac: string | null = null;

  // Layer 2 parsing
  if (pkt.linkType === 1 && buf.length >= 14) {
    dstMac = formatMac(buf, 0);
    srcMac = formatMac(buf, 6);
    etherType = buf.readUInt16BE(12);
    offset = 14;
    if (etherType === 0x8100 && buf.length >= 18) {
      // 802.1Q VLAN tag
      etherType = buf.readUInt16BE(16);
      offset = 18;
    }
    layers.push('ETH');
    sections.push({
      id: 'ethernet',
      title: 'Ethernet II',
      summary: `Src: ${srcMac}, Dst: ${dstMac}`,
      fields: [
        { label: 'Destination MAC', value: dstMac },
        { label: 'Source MAC', value: srcMac },
        { label: 'EtherType', value: `0x${etherType.toString(16).padStart(4, '0')} (${etherType === 0x0800 ? 'IPv4' : etherType === 0x86dd ? 'IPv6' : etherType === 0x0806 ? 'ARP' : 'Other'})` },
      ],
      byteRange: [0, offset],
    });
  } else if (pkt.linkType === 113 && buf.length >= 16) {
    // Linux cooked capture (SLL)
    etherType = buf.readUInt16BE(14);
    offset = 16;
    layers.push('SLL');
  } else if (pkt.linkType === 101 && buf.length >= 1) {
    // Raw IP
    const ver = buf[0] >> 4;
    etherType = ver === 6 ? 0x86dd : 0x0800;
    offset = 0;
  } else if (pkt.linkType === 0 && buf.length >= 4) {
    const family = buf.readUInt32LE(0);
    etherType = family === 2 ? 0x0800 : 0x86dd;
    offset = 4;
  }

  let srcIp = '';
  let dstIp = '';
  let srcPort: number | null = null;
  let dstPort: number | null = null;
  let ttl: number | null = null;
  let ipVersion: number | null = null;
  let ipProto: number | null = null;
  let transportProtocol: PacketSummary['transportProtocol'] = 'Other';
  let protocol: ProtocolName = 'Unknown';
  let classificationConfidence: ClassificationConfidence = 'Low';
  let detectionMethod = 'Unclassified';
  let info = 'Unclassified packet';

  let tcpFlags: TcpFlags | null = null;
  let tcpSeq: number | null = null;
  let tcpAck: number | null = null;
  let tcpWindow: number | null = null;
  let isRetransmission = false;
  let streamId: string | null = null;

  let httpMethod: string | null = null;
  let httpUri: string | null = null;
  let httpHost: string | null = null;
  let httpStatus: number | null = null;
  let httpContentType: string | null = null;
  let httpHeaders: Array<{ name: string; value: string }> = [];
  let httpReasonPhrase: string | null = null;
  let httpContentLength: number | null = null;
  let httpVersion: string | null = null;
  let httpReassembled = false;
  let httpPairedPacketId: number | null = null;
  let httpResponseStatus: number | null = null;

  let tlsHandshakeType: string | null = null;
  let tlsSni: string | null = null;
  let tlsVersion: string | null = null;

  let dnsQueryName: string | null = null;
  let dnsQueryType: string | null = null;
  let dnsIsResponse: boolean | null = null;

  let icmpType: number | null = null;
  let icmpCode: number | null = null;

  let payloadOffset = offset;
  let l4Offset = offset;
  let l3End = buf.length;

  // Layer 3 parsing
  if (etherType === 0x0806 && buf.length >= offset + 28) {
    // ARP
    layers.push('ARP');
    protocol = 'ARP';
    transportProtocol = 'ARP';
    classificationConfidence = 'High';
    detectionMethod = 'EtherType 0x0806';
    const op = buf.readUInt16BE(offset + 6);
    const sha = formatMac(buf, offset + 8);
    srcIp = formatIpv4(buf, offset + 14);
    dstIp = formatIpv4(buf, offset + 24);
    info = op === 1 ? `Who has ${dstIp}? Tell ${srcIp}` : `${srcIp} is at ${sha}`;
    payloadOffset = offset + 28;
    sections.push({
      id: 'arp',
      title: 'Address Resolution Protocol (ARP)',
      summary: info,
      fields: [
        { label: 'Opcode', value: op === 1 ? 'Request (1)' : op === 2 ? 'Reply (2)' : String(op) },
        { label: 'Sender MAC', value: sha },
        { label: 'Sender IP', value: srcIp },
        { label: 'Target IP', value: dstIp },
      ],
      byteRange: [offset, offset + 28],
    });
  } else if (etherType === 0x0800 && buf.length >= offset + 20) {
    // IPv4
    const verIhl = buf[offset];
    ipVersion = verIhl >> 4;
    const ihl = (verIhl & 0x0f) * 4;
    const totalLen = buf.readUInt16BE(offset + 2);
    const ident = buf.readUInt16BE(offset + 4);
    const flagsFrag = buf.readUInt16BE(offset + 6);
    const df = Boolean(flagsFrag & 0x4000);
    const mf = Boolean(flagsFrag & 0x2000);
    const fragOffset = (flagsFrag & 0x1fff) * 8;
    ttl = buf[offset + 8];
    ipProto = buf[offset + 9];
    const hdrChecksum = buf.readUInt16BE(offset + 10);
    srcIp = formatIpv4(buf, offset + 12);
    dstIp = formatIpv4(buf, offset + 16);

    l4Offset = offset + Math.max(20, ihl);
    l3End = Math.min(buf.length, offset + (totalLen > 0 ? totalLen : buf.length - offset));
    payloadOffset = l4Offset;
    layers.push('IPv4');

    sections.push({
      id: 'ip',
      title: 'Internet Protocol Version 4',
      summary: `Src: ${srcIp}, Dst: ${dstIp}`,
      fields: [
        { label: 'Version', value: '4' },
        { label: 'Header Length', value: `${ihl} bytes` },
        { label: 'Total Length', value: `${totalLen} bytes` },
        { label: 'Identification', value: `0x${ident.toString(16).padStart(4, '0')} (${ident})` },
        { label: 'Flags', value: `${df ? 'DF ' : ''}${mf ? 'MF ' : ''}${!df && !mf ? 'None' : ''}`.trim() },
        { label: 'Fragment Offset', value: String(fragOffset) },
        { label: 'Time to Live (TTL)', value: String(ttl) },
        { label: 'Protocol', value: `${ipProto} (${ipProto === 6 ? 'TCP' : ipProto === 17 ? 'UDP' : ipProto === 1 ? 'ICMP' : 'Other'})` },
        { label: 'Header Checksum', value: `0x${hdrChecksum.toString(16).padStart(4, '0')}` },
        { label: 'Source IP', value: srcIp },
        { label: 'Destination IP', value: dstIp },
      ],
      byteRange: [offset, l4Offset],
    });
  } else if (etherType === 0x86dd && buf.length >= offset + 40) {
    // IPv6
    ipVersion = 6;
    const payloadLen = buf.readUInt16BE(offset + 4);
    ipProto = buf[offset + 6];
    ttl = buf[offset + 7]; // hop limit
    srcIp = formatIpv6(buf, offset + 8);
    dstIp = formatIpv6(buf, offset + 24);
    l4Offset = offset + 40;
    l3End = Math.min(buf.length, l4Offset + payloadLen);
    payloadOffset = l4Offset;
    layers.push('IPv6');

    sections.push({
      id: 'ip',
      title: 'Internet Protocol Version 6',
      summary: `Src: ${srcIp}, Dst: ${dstIp}`,
      fields: [
        { label: 'Version', value: '6' },
        { label: 'Payload Length', value: `${payloadLen} bytes` },
        { label: 'Next Header', value: `${ipProto}` },
        { label: 'Hop Limit', value: String(ttl) },
        { label: 'Source IP', value: srcIp },
        { label: 'Destination IP', value: dstIp },
      ],
      byteRange: [offset, l4Offset],
    });
  }

  // Layer 4 parsing
  if (ipProto === 1 && l4Offset + 8 <= buf.length) {
    // ICMP
    transportProtocol = 'ICMP';
    protocol = 'ICMP';
    classificationConfidence = 'High';
    detectionMethod = 'IP protocol number 1';
    layers.push('ICMP');
    icmpType = buf[l4Offset];
    icmpCode = buf[l4Offset + 1];
    const checksum = buf.readUInt16BE(l4Offset + 2);
    const ident = buf.readUInt16BE(l4Offset + 4);
    const seq = buf.readUInt16BE(l4Offset + 6);
    const typeLabel = ICMP_TYPES[icmpType] ?? `Type ${icmpType}`;
    info = `${typeLabel} id=0x${ident.toString(16).padStart(4, '0')}, seq=${seq}`;
    payloadOffset = l4Offset + 8;

    sections.push({
      id: 'icmp',
      title: 'Internet Control Message Protocol',
      summary: `${typeLabel} (code ${icmpCode})`,
      fields: [
        { label: 'Type', value: `${icmpType} (${typeLabel})` },
        { label: 'Code', value: String(icmpCode) },
        { label: 'Checksum', value: `0x${checksum.toString(16).padStart(4, '0')}` },
        { label: 'Identifier', value: `0x${ident.toString(16).padStart(4, '0')} (${ident})` },
        { label: 'Sequence Number', value: String(seq) },
      ],
      byteRange: [l4Offset, payloadOffset],
    });
  } else if (ipProto === 6 && l4Offset + 20 <= buf.length) {
    // TCP
    transportProtocol = 'TCP';
    protocol = 'TCP';
    classificationConfidence = 'High';
    detectionMethod = 'IP protocol number 6';
    layers.push('TCP');

    srcPort = buf.readUInt16BE(l4Offset);
    dstPort = buf.readUInt16BE(l4Offset + 2);
    tcpSeq = buf.readUInt32BE(l4Offset + 4);
    tcpAck = buf.readUInt32BE(l4Offset + 8);
    const dataOffset = (buf[l4Offset + 12] >> 4) * 4;
    const tcpHeaderLen = Math.max(20, Math.min(dataOffset, 60));
    const flagsByte = buf[l4Offset + 13];
    tcpFlags = {
      fin: Boolean(flagsByte & 0x01),
      syn: Boolean(flagsByte & 0x02),
      rst: Boolean(flagsByte & 0x04),
      psh: Boolean(flagsByte & 0x08),
      ack: Boolean(flagsByte & 0x10),
      urg: Boolean(flagsByte & 0x20),
      ece: Boolean(flagsByte & 0x40),
      cwr: Boolean(flagsByte & 0x80),
    };
    tcpWindow = buf.readUInt16BE(l4Offset + 14);
    const tcpChecksum = buf.readUInt16BE(l4Offset + 16);
    const urgentPtr = buf.readUInt16BE(l4Offset + 18);

    payloadOffset = Math.min(buf.length, l4Offset + tcpHeaderLen);
    const tcpPayload = buf.subarray(payloadOffset, l3End);
    const flagList = [
      tcpFlags.syn ? 'SYN' : '',
      tcpFlags.ack ? 'ACK' : '',
      tcpFlags.fin ? 'FIN' : '',
      tcpFlags.rst ? 'RST' : '',
      tcpFlags.psh ? 'PSH' : '',
      tcpFlags.urg ? 'URG' : '',
    ].filter(Boolean);

    const streamA = `${srcIp}:${srcPort}`;
    const streamB = `${dstIp}:${dstPort}`;
    streamId = streamA < streamB ? `${streamA}<->${streamB}` : `${streamB}<->${streamA}`;

    // Retransmission detection for non-zero payload or SYN/FIN
    const dirKey = `${streamA}->${streamB}`;
    if (tcpPayload.length > 0 || tcpFlags.syn || tcpFlags.fin) {
      let seen = ctx.seenTcpSeqs.get(dirKey);
      if (!seen) {
        seen = new Set();
        ctx.seenTcpSeqs.set(dirKey, seen);
      }
      const sig = `${tcpSeq}:${tcpPayload.length}:${tcpFlags.syn ? 1 : 0}:${tcpFlags.fin ? 1 : 0}`;
      if (seen.has(sig)) {
        isRetransmission = true;
        notes.push('Possible TCP retransmission: identical sequence number and payload length observed earlier on this flow.');
      } else {
        seen.add(sig);
      }
    }

    info = `${srcPort} → ${dstPort} [${flagList.join(', ') || 'NONE'}] Seq=${tcpSeq} Ack=${tcpAck} Win=${tcpWindow} Len=${tcpPayload.length}${isRetransmission ? ' [TCP Retransmission]' : ''}`;

    sections.push({
      id: 'tcp',
      title: 'Transmission Control Protocol',
      summary: `Src Port: ${srcPort}, Dst Port: ${dstPort}, Flags: ${flagList.join(', ') || 'NONE'}, Len: ${tcpPayload.length}`,
      fields: [
        { label: 'Source Port', value: String(srcPort) },
        { label: 'Destination Port', value: String(dstPort) },
        { label: 'Sequence Number', value: String(tcpSeq) },
        { label: 'Acknowledgement Number', value: String(tcpAck) },
        { label: 'Header Length', value: `${tcpHeaderLen} bytes` },
        { label: 'Flags', value: `0x${flagsByte.toString(16).padStart(2, '0')} (${flagList.join(', ') || 'None'})` },
        { label: 'SYN', value: tcpFlags.syn ? '1 (Set)' : '0 (Not set)' },
        { label: 'ACK', value: tcpFlags.ack ? '1 (Set)' : '0 (Not set)' },
        { label: 'FIN', value: tcpFlags.fin ? '1 (Set)' : '0 (Not set)' },
        { label: 'RST', value: tcpFlags.rst ? '1 (Set)' : '0 (Not set)' },
        { label: 'PSH', value: tcpFlags.psh ? '1 (Set)' : '0 (Not set)' },
        { label: 'URG', value: tcpFlags.urg ? '1 (Set)' : '0 (Not set)' },
        { label: 'Window Size', value: String(tcpWindow) },
        { label: 'Checksum', value: `0x${tcpChecksum.toString(16).padStart(4, '0')}` },
        { label: 'Urgent Pointer', value: String(urgentPtr) },
        { label: 'Payload Length', value: `${tcpPayload.length} bytes` },
      ],
      byteRange: [l4Offset, payloadOffset],
    });

    // Application-layer classification for TCP (payload inspection first, NOT port-only)
    if (tcpPayload.length > 0) {
      // 1. Check HTTP payload signature
      const parsedHttp = parseHttpPayload(tcpPayload, ctx.sanitizeSensitiveHeaders);
      if (parsedHttp) {
        layers.push('HTTP');
        protocol = 'HTTP';
        classificationConfidence = 'High';
        detectionMethod = 'Payload signature (HTTP/1.x)';
        httpMethod = parsedHttp.method;
        httpUri = parsedHttp.uri;
        httpHost = parsedHttp.host;
        httpStatus = parsedHttp.statusCode;
        httpContentType = parsedHttp.contentType;
        httpHeaders = parsedHttp.headers;
        httpReasonPhrase = parsedHttp.reasonPhrase;
        httpContentLength = parsedHttp.contentLength;
        httpVersion = parsedHttp.version;

        const reverseDirKey = `${streamB}->${streamA}`;
        if (parsedHttp.kind === 'request') {
          ctx.httpStreamRequests.set(dirKey, {
            packetId: id,
            method: parsedHttp.method || 'GET',
            uri: parsedHttp.uri || '/',
            host: parsedHttp.host,
          });
          info = `${parsedHttp.method} ${parsedHttp.uri} ${parsedHttp.version}`;
        } else {
          const prevReq = ctx.httpStreamRequests.get(reverseDirKey);
          if (prevReq) {
            httpReassembled = true;
            httpPairedPacketId = prevReq.packetId;
          }
          httpResponseStatus = parsedHttp.statusCode;
          info = `${parsedHttp.version} ${parsedHttp.statusCode} ${parsedHttp.reasonPhrase || ''}${parsedHttp.contentType ? ` (${parsedHttp.contentType})` : ''}`.trim();
        }

        const httpFields: Array<{ label: string; value: string }> = [
          { label: 'Message Type', value: parsedHttp.kind === 'request' ? 'HTTP Request' : 'HTTP Response' },
          { label: 'HTTP Version', value: parsedHttp.version || 'Unknown' },
        ];
        if (parsedHttp.method) httpFields.push({ label: 'Request Method', value: parsedHttp.method });
        if (parsedHttp.uri) httpFields.push({ label: 'Request URI', value: parsedHttp.uri });
        if (parsedHttp.host) httpFields.push({ label: 'Host', value: parsedHttp.host });
        if (parsedHttp.statusCode !== null) httpFields.push({ label: 'Status Code', value: `${parsedHttp.statusCode} ${parsedHttp.reasonPhrase || ''}`.trim() });
        if (parsedHttp.contentType) httpFields.push({ label: 'Content-Type', value: parsedHttp.contentType });
        if (parsedHttp.contentLength !== null) httpFields.push({ label: 'Content-Length', value: `${parsedHttp.contentLength} bytes` });
        for (const h of parsedHttp.headers.slice(0, 14)) {
          httpFields.push({ label: `Header: ${h.name}`, value: h.value });
        }
        if (httpReassembled && httpPairedPacketId) {
          httpFields.push({ label: 'Stream Correlation', value: `Paired with Request Packet ID ${httpPairedPacketId}` });
        }
        if (parsedHttp.bodyPreview) {
          httpFields.push({ label: 'Body Preview', value: parsedHttp.bodyPreview });
        }

        sections.push({
          id: 'http',
          title: 'Hypertext Transfer Protocol',
          summary: info,
          fields: httpFields,
          byteRange: [payloadOffset, l3End],
        });
      } else if (
        tcpPayload.length >= 5 &&
        tcpPayload[0] >= 0x14 &&
        tcpPayload[0] <= 0x17 &&
        tcpPayload[1] === 0x03 &&
        tcpPayload[2] <= 0x04
      ) {
        // 2. TLS Record Layer detection
        const contentType = tcpPayload[0];
        const recordVer = tcpPayload.readUInt16BE(1);
        const recordLen = tcpPayload.readUInt16BE(3);
        tlsVersion = TLS_VERSIONS[recordVer] ?? `0x${recordVer.toString(16)}`;
        layers.push('TLS');
        protocol = 'TLS';
        classificationConfidence = 'High';
        detectionMethod = 'TLS record header parse';

        const tlsFields: Array<{ label: string; value: string }> = [
          { label: 'Record Version', value: tlsVersion },
          { label: 'Record Length', value: `${recordLen} bytes` },
        ];

        if (contentType === 0x16 && tcpPayload.length >= 9) {
          const hsType = tcpPayload[5];
          const hsLabel = TLS_HANDSHAKE_TYPES[hsType] ?? `Handshake (${hsType})`;
          tlsHandshakeType = hsLabel;
          tlsFields.unshift({ label: 'Content Type', value: 'Handshake (22)' });
          tlsFields.push({ label: 'Handshake Type', value: hsLabel });
          if (hsType === 1) {
            const sni = extractTlsSni(tcpPayload, 9, tcpPayload.length);
            if (sni) {
              tlsSni = sni;
              tlsFields.push({ label: 'Server Name (SNI)', value: sni });
            }
            if (tcpPayload.length >= 11) {
              const clientVer = TLS_VERSIONS[tcpPayload.readUInt16BE(9)] ?? tlsVersion;
              tlsFields.push({ label: 'Legacy/Client Version', value: clientVer });
            }
          }
          info = `${hsLabel}${tlsSni ? ` (SNI=${tlsSni})` : ''}`;
        } else if (contentType === 0x17) {
          tlsHandshakeType = 'Application Data';
          tlsFields.unshift({ label: 'Content Type', value: 'Application Data (23)' });
          tlsFields.push({ label: 'Encryption Notice', value: 'Encrypted payload — HTTP paths and body cannot be inspected without authorized TLS keys.' });
          info = `Application Data (${recordLen} bytes, encrypted)`;
        } else if (contentType === 0x14) {
          tlsHandshakeType = 'Change Cipher Spec';
          tlsFields.unshift({ label: 'Content Type', value: 'Change Cipher Spec (20)' });
          info = 'Change Cipher Spec';
        } else if (contentType === 0x15) {
          tlsHandshakeType = 'Alert';
          tlsFields.unshift({ label: 'Content Type', value: 'Alert (21)' });
          info = 'TLS Alert';
        }

        sections.push({
          id: 'tls',
          title: 'Transport Layer Security (TLS)',
          summary: `${tlsVersion} ${tlsHandshakeType || ''}`.trim(),
          fields: tlsFields,
          byteRange: [payloadOffset, l3End],
        });
      } else if (srcPort === 443 || dstPort === 443) {
        detectionMethod = 'Well-known port hint (443) — payload encrypted or continuation';
        classificationConfidence = 'Medium';
        info = `${info} [HTTPS/TLS port hint]`;
      } else if (srcPort === 80 || dstPort === 80) {
        detectionMethod = 'Well-known port hint (80) — non-header TCP segment';
        classificationConfidence = 'Medium';
      }
    }
  } else if (ipProto === 17 && l4Offset + 8 <= buf.length) {
    // UDP
    transportProtocol = 'UDP';
    protocol = 'UDP';
    classificationConfidence = 'High';
    detectionMethod = 'IP protocol number 17';
    layers.push('UDP');

    srcPort = buf.readUInt16BE(l4Offset);
    dstPort = buf.readUInt16BE(l4Offset + 2);
    const udpLen = buf.readUInt16BE(l4Offset + 4);
    const udpChecksum = buf.readUInt16BE(l4Offset + 6);
    payloadOffset = l4Offset + 8;
    const udpPayload = buf.subarray(payloadOffset, l3End);

    const streamA = `${srcIp}:${srcPort}`;
    const streamB = `${dstIp}:${dstPort}`;
    streamId = streamA < streamB ? `${streamA}<->${streamB}` : `${streamB}<->${streamA}`;
    info = `${srcPort} → ${dstPort} Len=${udpPayload.length}`;

    sections.push({
      id: 'udp',
      title: 'User Datagram Protocol',
      summary: `Src Port: ${srcPort}, Dst Port: ${dstPort}, Length: ${udpLen}`,
      fields: [
        { label: 'Source Port', value: String(srcPort) },
        { label: 'Destination Port', value: String(dstPort) },
        { label: 'Length', value: `${udpLen} bytes` },
        { label: 'Checksum', value: `0x${udpChecksum.toString(16).padStart(4, '0')}` },
        { label: 'Payload Length', value: `${udpPayload.length} bytes` },
      ],
      byteRange: [l4Offset, payloadOffset],
    });

    // Application-layer inspection over UDP
    if ((srcPort === 53 || dstPort === 53 || srcPort === 5353 || dstPort === 5353) && udpPayload.length >= 12) {
      try {
        const txId = udpPayload.readUInt16BE(0);
        const flags = udpPayload.readUInt16BE(2);
        const qr = Boolean(flags & 0x8000);
        const qdCount = udpPayload.readUInt16BE(4);
        const anCount = udpPayload.readUInt16BE(6);
        let qOff = 12;
        const answers: string[] = [];

        if (qdCount > 0 && qOff < udpPayload.length) {
          const parsedQ = parseDnsName(udpPayload, qOff, 0);
          dnsQueryName = parsedQ.name;
          qOff = parsedQ.nextOffset;
          if (qOff + 4 <= udpPayload.length) {
            const qTypeNum = udpPayload.readUInt16BE(qOff);
            dnsQueryType = DNS_TYPES[qTypeNum] ?? `TYPE${qTypeNum}`;
            qOff += 4;
          }
        }

        // Parse A records in responses for hostname resolution
        if (qr && anCount > 0) {
          for (let a = 0; a < Math.min(anCount, 8) && qOff < udpPayload.length; a++) {
            const aName = parseDnsName(udpPayload, qOff, 0);
            qOff = aName.nextOffset;
            if (qOff + 10 > udpPayload.length) break;
            const rType = udpPayload.readUInt16BE(qOff);
            const rdLen = udpPayload.readUInt16BE(qOff + 8);
            qOff += 10;
            if (qOff + rdLen > udpPayload.length) break;
            if (rType === 1 && rdLen === 4) {
              const resolvedIp = formatIpv4(udpPayload, qOff);
              answers.push(`A ${resolvedIp}`);
              if (dnsQueryName && dnsQueryName !== '.') {
                ctx.dnsHostnames.set(resolvedIp, dnsQueryName);
              }
            } else if (rType === 28 && rdLen === 16) {
              answers.push(`AAAA ${formatIpv6(udpPayload, qOff)}`);
            } else if (rType === 5) {
              const cname = parseDnsName(udpPayload, qOff, 0);
              answers.push(`CNAME ${cname.name}`);
            }
            qOff += rdLen;
          }
        }

        layers.push('DNS');
        protocol = 'DNS';
        dnsIsResponse = qr;
        classificationConfidence = 'High';
        detectionMethod = 'DNS header & question parse';
        info = qr
          ? `Standard query response 0x${txId.toString(16).padStart(4, '0')} ${dnsQueryType || ''} ${dnsQueryName || ''}${answers.length ? ` → ${answers.join(', ')}` : ''}`
          : `Standard query 0x${txId.toString(16).padStart(4, '0')} ${dnsQueryType || ''} ${dnsQueryName || ''}`;

        sections.push({
          id: 'dns',
          title: 'Domain Name System (DNS)',
          summary: info,
          fields: [
            { label: 'Transaction ID', value: `0x${txId.toString(16).padStart(4, '0')}` },
            { label: 'Message Type', value: qr ? 'Response' : 'Query' },
            { label: 'Questions', value: String(qdCount) },
            { label: 'Answers', value: String(anCount) },
            { label: 'Query Name', value: dnsQueryName || '—' },
            { label: 'Query Type', value: dnsQueryType || '—' },
            ...(answers.length > 0 ? [{ label: 'Resolved Records', value: answers.join('; ') }] : []),
          ],
          byteRange: [payloadOffset, l3End],
        });
      } catch {
        // Leave as UDP if malformed
      }
    } else if (
      udpPayload.length >= 4 &&
      udpPayload[0] === 0x55 &&
      udpPayload[1] === 0xaa
    ) {
      // Unrecognized custom binary UDP framing — classify as Unknown
      protocol = 'Unknown';
      classificationConfidence = 'Low';
      detectionMethod = 'Unclassified binary payload over UDP';
      info = `Unknown UDP payload (${udpPayload.length} bytes, port ${srcPort} → ${dstPort})`;
    } else if (srcPort === 123 || dstPort === 123) {
      classificationConfidence = 'Medium';
      detectionMethod = 'Well-known port hint (123 NTP)';
      info = `NTP time sync ${srcPort} → ${dstPort} (${udpPayload.length} bytes)`;
    } else if (dstPort === 9999 || srcPort === 9999 || dstPort === 31337 || srcPort === 31337) {
      protocol = 'Unknown';
      classificationConfidence = 'Low';
      detectionMethod = 'Unclassified UDP traffic';
      info = `Unclassified UDP packet ${srcPort} → ${dstPort} (${udpPayload.length} bytes)`;
    }
  } else if (etherType !== 0x0806) {
    protocol = 'Unknown';
    transportProtocol = 'Other';
    classificationConfidence = 'Low';
    detectionMethod = 'Unsupported or unidentified protocol';
    info = `Unknown protocol (EtherType 0x${etherType.toString(16).padStart(4, '0')}, ${buf.length} bytes)`;
  }

  // Payload section
  const payloadLen = Math.max(0, buf.length - payloadOffset);
  if (payloadLen > 0) {
    sections.push({
      id: 'payload',
      title: 'Payload Details',
      summary: `${payloadLen} bytes starting at offset 0x${payloadOffset.toString(16).padStart(4, '0')}`,
      fields: [
        { label: 'Payload Offset', value: `${payloadOffset} (0x${payloadOffset.toString(16).padStart(4, '0')})` },
        { label: 'Payload Length', value: `${payloadLen} bytes` },
        {
          label: 'Content Classification',
          value: protocol === 'TLS' ? 'Encrypted TLS record (not decrypted)' : protocol === 'HTTP' ? 'Plaintext HTTP message' : 'Raw binary / protocol data',
        },
      ],
      byteRange: [payloadOffset, buf.length],
    });
  }

  // Determine direction relative to local subnet
  const srcLocal = isLocalIp(srcIp, ctx.localSubnetPrefix);
  const dstLocal = isLocalIp(dstIp, ctx.localSubnetPrefix);
  let direction: PacketSummary['direction'] = 'unknown';
  if (srcLocal && dstLocal) direction = 'internal';
  else if (srcLocal && !dstLocal && dstIp) direction = 'outbound';
  else if (!srcLocal && dstLocal && srcIp) direction = 'inbound';

  const { hexBytes, asciiChars } = buildHexDump(buf);

  const summary: PacketSummary = {
    id,
    no,
    timestamp: pkt.timestampMs,
    timeStr: formatTimeOfDay(pkt.timestampMs),
    relativeTime: Number(((pkt.timestampMs - ctx.baseTimestampMs) / 1000).toFixed(4)),
    srcIp: srcIp || srcMac || '—',
    dstIp: dstIp || dstMac || '—',
    srcPort,
    dstPort,
    protocol,
    transportProtocol,
    layers,
    length: pkt.origLength || buf.length,
    capturedLength: pkt.capturedLength,
    info,
    ttl,
    ipVersion,
    ipProto,
    srcMac,
    dstMac,
    tcpFlags,
    tcpSeq,
    tcpAck,
    tcpWindow,
    isRetransmission,
    direction,
    classificationConfidence,
    detectionMethod,
    interfaceName: ctx.interfaceName,
    httpMethod,
    httpUri,
    httpHost,
    httpStatus,
    httpContentType,
    tlsHandshakeType,
    tlsSni,
    tlsVersion,
    dnsQueryName,
    dnsQueryType,
    dnsIsResponse,
    icmpType,
    icmpCode,
    streamId,
  };

  const detail: PacketDetail = {
    ...summary,
    sections,
    payloadOffset,
    payloadLength: payloadLen,
    hexBytes,
    asciiChars,
    notes,
  };

  return {
    summary,
    detail,
    raw: buf,
    linkType: pkt.linkType,
    httpHeaders,
    httpReasonPhrase,
    httpContentLength,
    httpVersion,
    httpReassembled,
    httpPairedPacketId,
    httpResponseStatus,
  };
}
