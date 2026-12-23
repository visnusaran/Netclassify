/**
 * Generates authentic, spec-compliant binary .pcap sample files on disk.
 * All frames contain real Ethernet II, IPv4 (with valid header checksums),
 * TCP, UDP, ICMP, DNS, HTTP/1.1, and TLS 1.2/1.3 record bytes so that
 * they are parsed through the exact same binary PCAP dissector as user uploads.
 */
import fs from 'fs';
import path from 'path';
import type { RawCapturedPacket } from './pcapParser.ts';
import { writePcapBuffer } from './pcapWriter.ts';

function macBytes(mac: string): Buffer {
  return Buffer.from(mac.split(':').map((h) => parseInt(h, 16)));
}

function ipBytes(ip: string): Buffer {
  return Buffer.from(ip.split('.').map((n) => parseInt(n, 10)));
}

function ipv4Checksum(hdr: Buffer): number {
  let sum = 0;
  for (let i = 0; i < hdr.length; i += 2) {
    sum += hdr.readUInt16BE(i);
  }
  while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
  return (~sum) & 0xffff;
}

function buildEthIpv4(
  srcMac: string,
  dstMac: string,
  srcIp: string,
  dstIp: string,
  proto: number,
  ttl: number,
  id: number,
  l4: Buffer
): Buffer {
  const eth = Buffer.alloc(14);
  macBytes(dstMac).copy(eth, 0);
  macBytes(srcMac).copy(eth, 6);
  eth.writeUInt16BE(0x0800, 12);

  const ip = Buffer.alloc(20);
  ip[0] = 0x45;
  ip[1] = 0;
  ip.writeUInt16BE(20 + l4.length, 2);
  ip.writeUInt16BE(id & 0xffff, 4);
  ip.writeUInt16BE(0x4000, 6); // DF
  ip[8] = ttl;
  ip[9] = proto;
  ip.writeUInt16BE(0, 10);
  ipBytes(srcIp).copy(ip, 12);
  ipBytes(dstIp).copy(ip, 16);
  ip.writeUInt16BE(ipv4Checksum(ip), 10);

  return Buffer.concat([eth, ip, l4]);
}

function buildTcpSegment(
  srcPort: number,
  dstPort: number,
  seq: number,
  ack: number,
  flags: number,
  win: number,
  payload: Buffer = Buffer.alloc(0)
): Buffer {
  const tcp = Buffer.alloc(20);
  tcp.writeUInt16BE(srcPort, 0);
  tcp.writeUInt16BE(dstPort, 2);
  tcp.writeUInt32BE(seq >>> 0, 4);
  tcp.writeUInt32BE(ack >>> 0, 8);
  tcp[12] = 0x50; // 20 byte header
  tcp[13] = flags;
  tcp.writeUInt16BE(win, 14);
  tcp.writeUInt16BE(0, 16);
  tcp.writeUInt16BE(0, 18);
  return Buffer.concat([tcp, payload]);
}

function buildUdpDatagram(srcPort: number, dstPort: number, payload: Buffer): Buffer {
  const udp = Buffer.alloc(8);
  udp.writeUInt16BE(srcPort, 0);
  udp.writeUInt16BE(dstPort, 2);
  udp.writeUInt16BE(8 + payload.length, 4);
  udp.writeUInt16BE(0, 6);
  return Buffer.concat([udp, payload]);
}

function buildIcmpEcho(type: number, code: number, id: number, seq: number, text = 'abcdefghijklmnopqrstuvwabcdefghi'): Buffer {
  const body = Buffer.from(text, 'ascii');
  const hdr = Buffer.alloc(8);
  hdr[0] = type;
  hdr[1] = code;
  hdr.writeUInt16BE(0, 2);
  hdr.writeUInt16BE(id, 4);
  hdr.writeUInt16BE(seq, 6);
  const full = Buffer.concat([hdr, body]);
  full.writeUInt16BE(ipv4Checksum(full.length % 2 === 0 ? full : Buffer.concat([full, Buffer.from([0])])), 2);
  return full;
}

function encodeDnsName(domain: string): Buffer {
  const parts = domain.split('.').map((label) => {
    const b = Buffer.from(label, 'ascii');
    return Buffer.concat([Buffer.from([b.length]), b]);
  });
  return Buffer.concat([...parts, Buffer.from([0])]);
}

function buildDnsPacket(txId: number, domain: string, qType: number, isResponse: boolean, answerIp?: string): Buffer {
  const hdr = Buffer.alloc(12);
  hdr.writeUInt16BE(txId, 0);
  hdr.writeUInt16BE(isResponse ? 0x8180 : 0x0100, 2);
  hdr.writeUInt16BE(1, 4); // qdcount
  hdr.writeUInt16BE(isResponse && answerIp ? 1 : 0, 6); // ancount
  const qName = encodeDnsName(domain);
  const qMeta = Buffer.alloc(4);
  qMeta.writeUInt16BE(qType, 0);
  qMeta.writeUInt16BE(1, 2); // IN

  if (!isResponse || !answerIp) {
    return Buffer.concat([hdr, qName, qMeta]);
  }

  const ans = Buffer.alloc(16);
  ans.writeUInt16BE(0xc00c, 0); // pointer to question name
  ans.writeUInt16BE(1, 2); // A
  ans.writeUInt16BE(1, 4); // IN
  ans.writeUInt32BE(300, 6); // TTL
  ans.writeUInt16BE(4, 10); // rdlength
  ipBytes(answerIp).copy(ans, 12);
  return Buffer.concat([hdr, qName, qMeta, ans]);
}

function buildTlsClientHello(sni: string): Buffer {
  const sniBytes = Buffer.from(sni, 'ascii');
  const sniExtData = Buffer.alloc(5 + sniBytes.length);
  sniExtData.writeUInt16BE(3 + sniBytes.length, 0);
  sniExtData[2] = 0; // host_name
  sniExtData.writeUInt16BE(sniBytes.length, 3);
  sniBytes.copy(sniExtData, 5);

  const ext = Buffer.alloc(4);
  ext.writeUInt16BE(0x0000, 0); // server_name
  ext.writeUInt16BE(sniExtData.length, 2);
  const extensions = Buffer.concat([ext, sniExtData]);
  const extLenBuf = Buffer.alloc(2);
  extLenBuf.writeUInt16BE(extensions.length, 0);

  const body = Buffer.concat([
    Buffer.from([0x03, 0x03]), // TLS 1.2 legacy version
    Buffer.alloc(32, 0x2a), // client random
    Buffer.from([0x00]), // session id len
    Buffer.from([0x00, 0x04, 0x13, 0x01, 0xc0, 0x2f]), // cipher suites
    Buffer.from([0x01, 0x00]), // compression methods
    extLenBuf,
    extensions,
  ]);

  const hs = Buffer.alloc(4);
  hs[0] = 0x01; // Client Hello
  hs[1] = (body.length >> 16) & 0xff;
  hs[2] = (body.length >> 8) & 0xff;
  hs[3] = body.length & 0xff;

  const hsFull = Buffer.concat([hs, body]);
  const rec = Buffer.alloc(5);
  rec[0] = 0x16; // Handshake
  rec.writeUInt16BE(0x0301, 1);
  rec.writeUInt16BE(hsFull.length, 3);
  return Buffer.concat([rec, hsFull]);
}

function buildTlsServerHello(): Buffer {
  const body = Buffer.concat([
    Buffer.from([0x03, 0x03]),
    Buffer.alloc(32, 0x7b),
    Buffer.from([0x00]),
    Buffer.from([0x13, 0x01]),
    Buffer.from([0x00]),
  ]);
  const hs = Buffer.alloc(4);
  hs[0] = 0x02; // Server Hello
  hs[1] = (body.length >> 16) & 0xff;
  hs[2] = (body.length >> 8) & 0xff;
  hs[3] = body.length & 0xff;
  const hsFull = Buffer.concat([hs, body]);
  const rec = Buffer.alloc(5);
  rec[0] = 0x16;
  rec.writeUInt16BE(0x0303, 1);
  rec.writeUInt16BE(hsFull.length, 3);
  return Buffer.concat([rec, hsFull]);
}

function buildTlsAppData(len: number): Buffer {
  const rec = Buffer.alloc(5);
  rec[0] = 0x17; // Application Data
  rec.writeUInt16BE(0x0303, 1);
  rec.writeUInt16BE(len, 3);
  const opaque = Buffer.alloc(len);
  for (let i = 0; i < len; i++) {
    opaque[i] = (i * 73 + 0x5c) & 0xff;
  }
  return Buffer.concat([rec, opaque]);
}

const F_SYN = 0x02;
const F_ACK = 0x10;
const F_SYN_ACK = 0x12;
const F_PSH_ACK = 0x18;
const F_FIN_ACK = 0x11;
const F_RST_ACK = 0x14;

const WORKSTATION_MAC = 'a4:5e:60:c1:42:10';
const GATEWAY_MAC = '00:1a:2b:3c:4d:5e';
const SERVER_MAC = '52:54:00:88:12:34';
const CLIENT_IP = '192.168.1.5';
const CLIENT2_IP = '192.168.1.10';
const WEB_SERVER = '192.168.1.20';
const DNS_IP = '8.8.8.8';
const GOOGLE_IP = '142.250.1.1';
const CDN_IP = '104.18.32.7';
const NTP_IP = '129.6.15.28';

function createEnterpriseMixedPackets(baseTime: number): RawCapturedPacket[] {
  const pkts: RawCapturedPacket[] = [];
  let t = baseTime;
  let id = 1000;

  const push = (raw: Buffer, deltaMs: number) => {
    t += deltaMs;
    pkts.push({
      timestampMs: t,
      origLength: raw.length,
      capturedLength: raw.length,
      linkType: 1,
      raw,
    });
  };

  // DNS lookups
  push(buildEthIpv4(WORKSTATION_MAC, GATEWAY_MAC, CLIENT_IP, DNS_IP, 17, 64, id++, buildUdpDatagram(53120, 53, buildDnsPacket(0x1a01, 'api.internal.example', 1, false))), 40);
  push(buildEthIpv4(GATEWAY_MAC, WORKSTATION_MAC, DNS_IP, CLIENT_IP, 17, 56, id++, buildUdpDatagram(53, 53120, buildDnsPacket(0x1a01, 'api.internal.example', 1, true, WEB_SERVER))), 22);
  push(buildEthIpv4(WORKSTATION_MAC, GATEWAY_MAC, CLIENT_IP, DNS_IP, 17, 64, id++, buildUdpDatagram(53121, 53, buildDnsPacket(0x1a02, 'docs.example.org', 1, false))), 55);
  push(buildEthIpv4(GATEWAY_MAC, WORKSTATION_MAC, DNS_IP, CLIENT_IP, 17, 56, id++, buildUdpDatagram(53, 53121, buildDnsPacket(0x1a02, 'docs.example.org', 1, true, GOOGLE_IP))), 18);
  push(buildEthIpv4(WORKSTATION_MAC, GATEWAY_MAC, CLIENT2_IP, DNS_IP, 17, 64, id++, buildUdpDatagram(54102, 53, buildDnsPacket(0x1a03, 'static.cdn.example', 1, false))), 35);
  push(buildEthIpv4(GATEWAY_MAC, WORKSTATION_MAC, DNS_IP, CLIENT2_IP, 17, 56, id++, buildUdpDatagram(53, 54102, buildDnsPacket(0x1a03, 'static.cdn.example', 1, true, CDN_IP))), 19);

  // TCP 3-way handshake + TLS 1.3 session to docs.example.org:443
  push(buildEthIpv4(WORKSTATION_MAC, GATEWAY_MAC, CLIENT_IP, GOOGLE_IP, 6, 64, id++, buildTcpSegment(51420, 443, 1000, 0, F_SYN, 64240)), 65);
  push(buildEthIpv4(GATEWAY_MAC, WORKSTATION_MAC, GOOGLE_IP, CLIENT_IP, 6, 58, id++, buildTcpSegment(443, 51420, 5000, 1001, F_SYN_ACK, 65535)), 26);
  push(buildEthIpv4(WORKSTATION_MAC, GATEWAY_MAC, CLIENT_IP, GOOGLE_IP, 6, 64, id++, buildTcpSegment(51420, 443, 1001, 5001, F_ACK, 64240)), 2);
  push(buildEthIpv4(WORKSTATION_MAC, GATEWAY_MAC, CLIENT_IP, GOOGLE_IP, 6, 64, id++, buildTcpSegment(51420, 443, 1001, 5001, F_PSH_ACK, 64240, buildTlsClientHello('docs.example.org'))), 8);
  push(buildEthIpv4(GATEWAY_MAC, WORKSTATION_MAC, GOOGLE_IP, CLIENT_IP, 6, 58, id++, buildTcpSegment(443, 51420, 5001, 1110, F_PSH_ACK, 65535, buildTlsServerHello())), 31);
  push(buildEthIpv4(WORKSTATION_MAC, GATEWAY_MAC, CLIENT_IP, GOOGLE_IP, 6, 64, id++, buildTcpSegment(51420, 443, 1110, 5049, F_PSH_ACK, 64240, buildTlsAppData(312))), 16);
  push(buildEthIpv4(GATEWAY_MAC, WORKSTATION_MAC, GOOGLE_IP, CLIENT_IP, 6, 58, id++, buildTcpSegment(443, 51420, 5049, 1427, F_PSH_ACK, 65535, buildTlsAppData(840))), 42);
  push(buildEthIpv4(WORKSTATION_MAC, GATEWAY_MAC, CLIENT_IP, GOOGLE_IP, 6, 64, id++, buildTcpSegment(51420, 443, 1427, 5894, F_ACK, 64240)), 4);

  // HTTP session #1: GET /index.html -> 200 OK
  const httpReq1 = Buffer.from(
    'GET /index.html HTTP/1.1\r\nHost: api.internal.example\r\nUser-Agent: NetClassify-Probe/1.0\r\nAccept: text/html\r\nConnection: keep-alive\r\n\r\n',
    'utf8'
  );
  const httpRes1 = Buffer.from(
    'HTTP/1.1 200 OK\r\nServer: nginx/1.26\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: 124\r\n\r\n<!doctype html><html><head><title>Portal</title></head><body><h1>Internal Service Status</h1><p>All nodes operational.</p></body></html>',
    'utf8'
  );
  push(buildEthIpv4(WORKSTATION_MAC, SERVER_MAC, CLIENT_IP, WEB_SERVER, 6, 64, id++, buildTcpSegment(52010, 80, 2000, 0, F_SYN, 64240)), 90);
  push(buildEthIpv4(SERVER_MAC, WORKSTATION_MAC, WEB_SERVER, CLIENT_IP, 6, 64, id++, buildTcpSegment(80, 52010, 9000, 2001, F_SYN_ACK, 65160)), 5);
  push(buildEthIpv4(WORKSTATION_MAC, SERVER_MAC, CLIENT_IP, WEB_SERVER, 6, 64, id++, buildTcpSegment(52010, 80, 2001, 9001, F_ACK, 64240)), 2);
  push(buildEthIpv4(WORKSTATION_MAC, SERVER_MAC, CLIENT_IP, WEB_SERVER, 6, 64, id++, buildTcpSegment(52010, 80, 2001, 9001, F_PSH_ACK, 64240, httpReq1)), 12);
  push(buildEthIpv4(SERVER_MAC, WORKSTATION_MAC, WEB_SERVER, CLIENT_IP, 6, 64, id++, buildTcpSegment(80, 52010, 9001, 2001 + httpReq1.length, F_PSH_ACK, 65160, httpRes1)), 18);
  push(buildEthIpv4(WORKSTATION_MAC, SERVER_MAC, CLIENT_IP, WEB_SERVER, 6, 64, id++, buildTcpSegment(52010, 80, 2001 + httpReq1.length, 9001 + httpRes1.length, F_ACK, 64240)), 3);

  // HTTP session #2: POST /api/v1/telemetry -> 201 Created
  const postBody = JSON.stringify({ node: 'edge-04', rtt_ms: 12.4, drops: 0 });
  const httpReq2 = Buffer.from(
    `POST /api/v1/telemetry HTTP/1.1\r\nHost: api.internal.example\r\nContent-Type: application/json\r\nContent-Length: ${postBody.length}\r\n\r\n${postBody}`,
    'utf8'
  );
  const httpRes2 = Buffer.from(
    'HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: 27\r\n\r\n{"status":"ok","id":"t-88"}',
    'utf8'
  );
  push(buildEthIpv4(WORKSTATION_MAC, SERVER_MAC, CLIENT_IP, WEB_SERVER, 6, 64, id++, buildTcpSegment(52010, 80, 2001 + httpReq1.length, 9001 + httpRes1.length, F_PSH_ACK, 64240, httpReq2)), 210);
  // Intentional retransmission of POST to demonstrate retransmission detection
  push(buildEthIpv4(WORKSTATION_MAC, SERVER_MAC, CLIENT_IP, WEB_SERVER, 6, 64, id++, buildTcpSegment(52010, 80, 2001 + httpReq1.length, 9001 + httpRes1.length, F_PSH_ACK, 64240, httpReq2)), 145);
  push(buildEthIpv4(SERVER_MAC, WORKSTATION_MAC, WEB_SERVER, CLIENT_IP, 6, 64, id++, buildTcpSegment(80, 52010, 9001 + httpRes1.length, 2001 + httpReq1.length + httpReq2.length, F_PSH_ACK, 65160, httpRes2)), 24);

  // HTTP session #3: GET /missing-asset.js -> 404 Not Found
  const httpReq3 = Buffer.from(
    'GET /static/missing-asset.js HTTP/1.1\r\nHost: api.internal.example\r\nAccept: */*\r\n\r\n',
    'utf8'
  );
  const httpRes3 = Buffer.from(
    'HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 18\r\n\r\nResource not found',
    'utf8'
  );
  push(buildEthIpv4(WORKSTATION_MAC, SERVER_MAC, CLIENT2_IP, WEB_SERVER, 6, 64, id++, buildTcpSegment(55100, 8080, 3100, 0, F_SYN, 64240)), 180);
  push(buildEthIpv4(SERVER_MAC, WORKSTATION_MAC, WEB_SERVER, CLIENT2_IP, 6, 64, id++, buildTcpSegment(8080, 55100, 7100, 3101, F_SYN_ACK, 65160)), 6);
  push(buildEthIpv4(WORKSTATION_MAC, SERVER_MAC, CLIENT2_IP, WEB_SERVER, 6, 64, id++, buildTcpSegment(55100, 8080, 3101, 7101, F_PSH_ACK, 64240, httpReq3)), 10);
  push(buildEthIpv4(SERVER_MAC, WORKSTATION_MAC, WEB_SERVER, CLIENT2_IP, 6, 64, id++, buildTcpSegment(8080, 55100, 7101, 3101 + httpReq3.length, F_PSH_ACK, 65160, httpRes3)), 14);
  push(buildEthIpv4(SERVER_MAC, WORKSTATION_MAC, WEB_SERVER, CLIENT2_IP, 6, 64, id++, buildTcpSegment(8080, 55100, 7101 + httpRes3.length, 3101 + httpReq3.length, F_FIN_ACK, 65160)), 5);
  push(buildEthIpv4(WORKSTATION_MAC, SERVER_MAC, CLIENT2_IP, WEB_SERVER, 6, 64, id++, buildTcpSegment(55100, 8080, 3101 + httpReq3.length, 7102 + httpRes3.length, F_FIN_ACK, 64240)), 4);

  // TLS session #2 to static.cdn.example:443 (with SNI)
  push(buildEthIpv4(WORKSTATION_MAC, GATEWAY_MAC, CLIENT2_IP, CDN_IP, 6, 64, id++, buildTcpSegment(56220, 443, 8100, 0, F_SYN, 64240)), 140);
  push(buildEthIpv4(GATEWAY_MAC, WORKSTATION_MAC, CDN_IP, CLIENT2_IP, 6, 54, id++, buildTcpSegment(443, 56220, 9900, 8101, F_SYN_ACK, 65535)), 29);
  push(buildEthIpv4(WORKSTATION_MAC, GATEWAY_MAC, CLIENT2_IP, CDN_IP, 6, 64, id++, buildTcpSegment(56220, 443, 8101, 9901, F_PSH_ACK, 64240, buildTlsClientHello('static.cdn.example'))), 7);
  push(buildEthIpv4(GATEWAY_MAC, WORKSTATION_MAC, CDN_IP, CLIENT2_IP, 6, 54, id++, buildTcpSegment(443, 56220, 9901, 8210, F_PSH_ACK, 65535, buildTlsServerHello())), 31);
  push(buildEthIpv4(GATEWAY_MAC, WORKSTATION_MAC, CDN_IP, CLIENT2_IP, 6, 54, id++, buildTcpSegment(443, 56220, 9949, 8210, F_PSH_ACK, 65535, buildTlsAppData(1280))), 22);
  push(buildEthIpv4(GATEWAY_MAC, WORKSTATION_MAC, CDN_IP, CLIENT2_IP, 6, 54, id++, buildTcpSegment(443, 56220, 11234, 8210, F_PSH_ACK, 65535, buildTlsAppData(1190))), 19);

  // ICMP ping sequence
  for (let s = 1; s <= 3; s++) {
    push(buildEthIpv4(WORKSTATION_MAC, GATEWAY_MAC, CLIENT_IP, DNS_IP, 1, 64, id++, buildIcmpEcho(8, 0, 0x0412, s)), 260);
    push(buildEthIpv4(GATEWAY_MAC, WORKSTATION_MAC, DNS_IP, CLIENT_IP, 1, 56, id++, buildIcmpEcho(0, 0, 0x0412, s)), 14);
  }

  // UDP NTP time sync & local UDP telemetry
  const ntpPayload = Buffer.alloc(48);
  ntpPayload[0] = 0x1b;
  push(buildEthIpv4(WORKSTATION_MAC, GATEWAY_MAC, CLIENT_IP, NTP_IP, 17, 64, id++, buildUdpDatagram(49880, 123, ntpPayload)), 210);
  push(buildEthIpv4(GATEWAY_MAC, WORKSTATION_MAC, NTP_IP, CLIENT_IP, 17, 52, id++, buildUdpDatagram(123, 49880, ntpPayload)), 38);
  push(buildEthIpv4(WORKSTATION_MAC, SERVER_MAC, CLIENT_IP, CLIENT2_IP, 17, 64, id++, buildUdpDatagram(51234, 514, Buffer.from('<134>Dec 22 07:28:11 fw-edge allow tcp 192.168.1.5:52010 -> 192.168.1.20:80', 'ascii'))), 150);
  push(buildEthIpv4(WORKSTATION_MAC, SERVER_MAC, CLIENT_IP, CLIENT2_IP, 17, 64, id++, buildUdpDatagram(51235, 9001, Buffer.from('heartbeat node=ws-01 uptime=48219', 'ascii'))), 120);

  // Custom unclassified binary UDP (classified as Unknown)
  const unknownPayload1 = Buffer.concat([Buffer.from([0x55, 0xaa, 0x01, 0xfe]), Buffer.alloc(84, 0x33)]);
  const unknownPayload2 = Buffer.concat([Buffer.from([0x55, 0xaa, 0x02, 0x10]), Buffer.alloc(60, 0x9a)]);
  push(buildEthIpv4(WORKSTATION_MAC, SERVER_MAC, CLIENT2_IP, '192.168.1.99', 17, 64, id++, buildUdpDatagram(44421, 9999, unknownPayload1)), 190);
  push(buildEthIpv4(SERVER_MAC, WORKSTATION_MAC, '192.168.1.99', CLIENT2_IP, 17, 64, id++, buildUdpDatagram(9999, 44421, unknownPayload2)), 44);

  // TCP RST example (closed port 8443)
  push(buildEthIpv4(WORKSTATION_MAC, SERVER_MAC, CLIENT_IP, WEB_SERVER, 6, 64, id++, buildTcpSegment(57001, 8443, 4000, 0, F_SYN, 64240)), 220);
  push(buildEthIpv4(SERVER_MAC, WORKSTATION_MAC, WEB_SERVER, CLIENT_IP, 6, 64, id++, buildTcpSegment(8443, 57001, 0, 4001, F_RST_ACK, 0)), 3);

  // HTTP session #4: GET /api/v1/health with Authorization header (to demonstrate redaction!)
  const httpReq4 = Buffer.from(
    'GET /api/v1/health HTTP/1.1\r\nHost: api.internal.example\r\nAuthorization: Bearer sample-redacted-token-value\r\nAccept: application/json\r\n\r\n',
    'utf8'
  );
  const httpRes4 = Buffer.from(
    'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 42\r\n\r\n{"healthy":true,"services":["db","cache"]}',
    'utf8'
  );
  push(buildEthIpv4(WORKSTATION_MAC, SERVER_MAC, CLIENT_IP, WEB_SERVER, 6, 64, id++, buildTcpSegment(52010, 80, 2001 + httpReq1.length + httpReq2.length, 9001 + httpRes1.length + httpRes2.length, F_PSH_ACK, 64240, httpReq4)), 240);
  push(buildEthIpv4(SERVER_MAC, WORKSTATION_MAC, WEB_SERVER, CLIENT_IP, 6, 64, id++, buildTcpSegment(80, 52010, 9001 + httpRes1.length + httpRes2.length, 2001 + httpReq1.length + httpReq2.length + httpReq4.length, F_PSH_ACK, 65160, httpRes4)), 14);

  // Second wave of traffic across later seconds so time-series graphs show realistic curves
  for (let w = 0; w < 6; w++) {
    const req = Buffer.from(
      `GET /api/v1/metrics?window=${w + 1} HTTP/1.1\r\nHost: api.internal.example\r\nAccept: application/json\r\n\r\n`,
      'utf8'
    );
    const res = Buffer.from(
      `HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 31\r\n\r\n{"window":${w + 1},"packets":${120 + w * 18}}`,
      'utf8'
    );
    push(buildEthIpv4(WORKSTATION_MAC, SERVER_MAC, CLIENT_IP, WEB_SERVER, 6, 64, id++, buildTcpSegment(53000 + w, 80, 10000 + w * 500, 20000, F_PSH_ACK, 64240, req)), 380 + w * 40);
    push(buildEthIpv4(SERVER_MAC, WORKSTATION_MAC, WEB_SERVER, CLIENT_IP, 6, 64, id++, buildTcpSegment(80, 53000 + w, 20000, 10000 + w * 500 + req.length, F_PSH_ACK, 65160, res)), 15);
    push(buildEthIpv4(GATEWAY_MAC, WORKSTATION_MAC, GOOGLE_IP, CLIENT_IP, 6, 58, id++, buildTcpSegment(443, 51420, 6000 + w * 700, 1427, F_PSH_ACK, 65535, buildTlsAppData(420 + w * 95))), 160);
    push(buildEthIpv4(WORKSTATION_MAC, GATEWAY_MAC, CLIENT_IP, DNS_IP, 17, 64, id++, buildUdpDatagram(54200 + w, 53, buildDnsPacket(0x2b00 + w, `svc-${w}.internal.example`, 1, false))), 120);
    push(buildEthIpv4(GATEWAY_MAC, WORKSTATION_MAC, DNS_IP, CLIENT_IP, 17, 56, id++, buildUdpDatagram(53, 54200 + w, buildDnsPacket(0x2b00 + w, `svc-${w}.internal.example`, 1, true, `192.168.1.${30 + w}`))), 18);
    if (w % 2 === 0) {
      push(buildEthIpv4(WORKSTATION_MAC, SERVER_MAC, CLIENT2_IP, WEB_SERVER, 17, 64, id++, buildUdpDatagram(55200 + w, 514, Buffer.from(`<134>Dec 22 07:28:2${w} app-01 batch completed rows=${200 + w * 25}`, 'ascii'))), 110);
    }
    if (w === 3) {
      push(buildEthIpv4(WORKSTATION_MAC, SERVER_MAC, CLIENT_IP, '192.168.1.99', 17, 64, id++, buildUdpDatagram(44422, 31337, Buffer.concat([Buffer.from([0x55, 0xaa, 0x09, 0x01]), Buffer.alloc(140, 0x44)]))), 120);
    }
  }

  return pkts;
}

function createWebHttpTlsPackets(baseTime: number): RawCapturedPacket[] {
  const pkts: RawCapturedPacket[] = [];
  let t = baseTime;
  let id = 4000;
  const push = (raw: Buffer, deltaMs: number) => {
    t += deltaMs;
    pkts.push({ timestampMs: t, origLength: raw.length, capturedLength: raw.length, linkType: 1, raw });
  };

  const paths = ['/dashboard', '/api/orders', '/assets/app.css', '/api/login', '/health'];
  for (let i = 0; i < paths.length; i++) {
    const p = paths[i];
    const isPost = p === '/api/login';
    const method = isPost ? 'POST' : 'GET';
    const status = p === '/assets/app.css' ? '304 Not Modified' : isPost ? '200 OK' : '200 OK';
    const cType = p.endsWith('.css') ? 'text/css' : p.startsWith('/api') ? 'application/json' : 'text/html';
    const req = Buffer.from(`${method} ${p} HTTP/1.1\r\nHost: shop.internal.example\r\nAccept: ${cType}\r\n\r\n`, 'utf8');
    const body = cType === 'application/json' ? '{"ok":true}' : '<html><body>OK</body></html>';
    const res = Buffer.from(`HTTP/1.1 ${status}\r\nContent-Type: ${cType}\r\nContent-Length: ${body.length}\r\n\r\n${body}`, 'utf8');

    push(buildEthIpv4(WORKSTATION_MAC, SERVER_MAC, CLIENT_IP, WEB_SERVER, 6, 64, id++, buildTcpSegment(58000 + i, 80, 1000 + i * 100, 0, F_SYN, 64240)), 250);
    push(buildEthIpv4(SERVER_MAC, WORKSTATION_MAC, WEB_SERVER, CLIENT_IP, 6, 64, id++, buildTcpSegment(80, 58000 + i, 2000 + i * 100, 1001 + i * 100, F_SYN_ACK, 65160)), 6);
    push(buildEthIpv4(WORKSTATION_MAC, SERVER_MAC, CLIENT_IP, WEB_SERVER, 6, 64, id++, buildTcpSegment(58000 + i, 80, 1001 + i * 100, 2001 + i * 100, F_PSH_ACK, 64240, req)), 12);
    push(buildEthIpv4(SERVER_MAC, WORKSTATION_MAC, WEB_SERVER, CLIENT_IP, 6, 64, id++, buildTcpSegment(80, 58000 + i, 2001 + i * 100, 1001 + i * 100 + req.length, F_PSH_ACK, 65160, res)), 16);
  }

  push(buildEthIpv4(WORKSTATION_MAC, GATEWAY_MAC, CLIENT_IP, CDN_IP, 6, 64, id++, buildTcpSegment(59001, 443, 5000, 0, F_SYN, 64240)), 200);
  push(buildEthIpv4(GATEWAY_MAC, WORKSTATION_MAC, CDN_IP, CLIENT_IP, 6, 56, id++, buildTcpSegment(443, 59001, 8000, 5001, F_SYN_ACK, 65535)), 24);
  push(buildEthIpv4(WORKSTATION_MAC, GATEWAY_MAC, CLIENT_IP, CDN_IP, 6, 64, id++, buildTcpSegment(59001, 443, 5001, 8001, F_PSH_ACK, 64240, buildTlsClientHello('payments.example.org'))), 8);
  push(buildEthIpv4(GATEWAY_MAC, WORKSTATION_MAC, CDN_IP, CLIENT_IP, 6, 56, id++, buildTcpSegment(443, 59001, 8001, 5110, F_PSH_ACK, 65535, buildTlsServerHello())), 31);
  push(buildEthIpv4(GATEWAY_MAC, WORKSTATION_MAC, CDN_IP, CLIENT_IP, 6, 56, id++, buildTcpSegment(443, 59001, 8049, 5110, F_PSH_ACK, 65535, buildTlsAppData(680))), 20);

  return pkts;
}

function createDnsIcmpPackets(baseTime: number): RawCapturedPacket[] {
  const pkts: RawCapturedPacket[] = [];
  let t = baseTime;
  let id = 7000;
  const push = (raw: Buffer, deltaMs: number) => {
    t += deltaMs;
    pkts.push({ timestampMs: t, origLength: raw.length, capturedLength: raw.length, linkType: 1, raw });
  };

  const domains = [
    ['gateway.local', '192.168.1.1'],
    ['db.internal.example', '192.168.1.40'],
    ['cache.internal.example', '192.168.1.41'],
    ['mail.example.org', '93.184.216.34'],
  ];
  domains.forEach(([dom, ip], idx) => {
    push(buildEthIpv4(WORKSTATION_MAC, GATEWAY_MAC, CLIENT_IP, DNS_IP, 17, 64, id++, buildUdpDatagram(51000 + idx, 53, buildDnsPacket(0x5500 + idx, dom, 1, false))), 220);
    push(buildEthIpv4(GATEWAY_MAC, WORKSTATION_MAC, DNS_IP, CLIENT_IP, 17, 56, id++, buildUdpDatagram(53, 51000 + idx, buildDnsPacket(0x5500 + idx, dom, 1, true, ip))), 19);
  });

  for (let seq = 1; seq <= 6; seq++) {
    push(buildEthIpv4(WORKSTATION_MAC, GATEWAY_MAC, CLIENT_IP, '8.8.4.4', 1, 64, id++, buildIcmpEcho(8, 0, 0x0a01, seq)), 300);
    push(buildEthIpv4(GATEWAY_MAC, WORKSTATION_MAC, '8.8.4.4', CLIENT_IP, 1, 55, id++, buildIcmpEcho(0, 0, 0x0a01, seq)), 15 + seq * 2);
  }
  return pkts;
}

export interface SampleFileDescriptor {
  id: string;
  name: string;
  fileName: string;
  description: string;
}

export function ensureSamplePcaps(samplesDir: string): SampleFileDescriptor[] {
  fs.mkdirSync(samplesDir, { recursive: true });
  const baseTime = Date.now() - 45000;

  const defs: Array<SampleFileDescriptor & { build: () => RawCapturedPacket[] }> = [
    {
      id: 'sample-enterprise-mixed',
      name: 'Enterprise Mixed Traffic (Sample PCAP)',
      fileName: 'enterprise_mixed_traffic.pcap',
      description: 'Binary PCAP containing TCP handshakes, HTTP GET/POST/404, TLS 1.3 with SNI, DNS lookups, ICMP pings, NTP, syslog UDP, TCP retransmission, and unclassified UDP.',
      build: () => createEnterpriseMixedPackets(baseTime),
    },
    {
      id: 'sample-web-http-tls',
      name: 'Web HTTP & TLS Session (Sample PCAP)',
      fileName: 'web_http_tls_session.pcap',
      description: 'HTTP/1.1 requests and responses paired over TCP alongside a TLS handshake with SNI extension.',
      build: () => createWebHttpTlsPackets(baseTime + 10000),
    },
    {
      id: 'sample-dns-icmp',
      name: 'DNS & ICMP Diagnostics (Sample PCAP)',
      fileName: 'dns_icmp_diagnostics.pcap',
      description: 'Standard DNS A-record queries/responses and ICMP echo ping sequences.',
      build: () => createDnsIcmpPackets(baseTime + 20000),
    },
  ];

  for (const def of defs) {
    const filePath = path.join(samplesDir, def.fileName);
    if (!fs.existsSync(filePath)) {
      const pcapBuf = writePcapBuffer(def.build(), 1);
      fs.writeFileSync(filePath, pcapBuf);
    }
  }

  return defs.map(({ id, name, fileName, description }) => ({
    id,
    name,
    fileName,
    description,
  }));
}
