export type ProtocolName =
  | 'TCP'
  | 'UDP'
  | 'HTTP'
  | 'TLS'
  | 'DNS'
  | 'ICMP'
  | 'ARP'
  | 'Unknown';

export type ClassificationConfidence = 'High' | 'Medium' | 'Low';

export type CaptureMode = 'live' | 'sample_pcap' | 'stopped';

export interface NetworkInterfaceInfo {
  name: string;
  label: string;
  addresses: string[];
  ipv4: string | null;
  ipv6: string | null;
  mac: string | null;
  internal: boolean;
  netmask: string | null;
}

export interface TcpFlags {
  syn: boolean;
  ack: boolean;
  fin: boolean;
  rst: boolean;
  psh: boolean;
  urg: boolean;
  ece?: boolean;
  cwr?: boolean;
}

export interface PacketSummary {
  id: number;
  no: number;
  timestamp: number; // Unix epoch ms
  timeStr: string; // HH:mm:ss.SSS
  relativeTime: number; // seconds since first packet
  srcIp: string;
  dstIp: string;
  srcPort: number | null;
  dstPort: number | null;
  protocol: ProtocolName;
  transportProtocol: 'TCP' | 'UDP' | 'ICMP' | 'ARP' | 'Other';
  layers: string[];
  length: number;
  capturedLength: number;
  info: string;
  ttl: number | null;
  ipVersion: number | null;
  ipProto: number | null;
  srcMac: string | null;
  dstMac: string | null;
  tcpFlags: TcpFlags | null;
  tcpSeq: number | null;
  tcpAck: number | null;
  tcpWindow: number | null;
  isRetransmission: boolean;
  direction: 'inbound' | 'outbound' | 'internal' | 'unknown';
  classificationConfidence: ClassificationConfidence;
  detectionMethod: string;
  interfaceName: string;
  // Compact searchable application-layer metadata
  httpMethod: string | null;
  httpUri: string | null;
  httpHost: string | null;
  httpStatus: number | null;
  httpContentType: string | null;
  tlsHandshakeType: string | null;
  tlsSni: string | null;
  tlsVersion: string | null;
  dnsQueryName: string | null;
  dnsQueryType: string | null;
  dnsIsResponse: boolean | null;
  icmpType: number | null;
  icmpCode: number | null;
  streamId: string | null;
}

export interface PacketDetailField {
  label: string;
  value: string;
}

export interface PacketDetailSection {
  id: string;
  title: string;
  summary: string;
  fields: PacketDetailField[];
  byteRange?: [number, number];
}

export interface PacketDetail extends PacketSummary {
  sections: PacketDetailSection[];
  payloadOffset: number;
  payloadLength: number;
  hexBytes: string[]; // two-char lowercase hex strings
  asciiChars: string[]; // printable ASCII or '.'
  notes: string[];
}

export interface CaptureStatus {
  running: boolean;
  mode: CaptureMode;
  liveCaptureSupported: boolean;
  liveCaptureReason: string;
  interfaceName: string;
  captureFilter: string;
  displaySource: string; // e.g. sample file name or interface name
  startedAt: number | null;
  elapsedSeconds: number;
  totalPackets: number;
  totalBytes: number;
  packetRate: number; // packets/sec over last 5s
  byteRate: number; // bytes/sec over last 5s
  maxPacketsRetention: number;
  activeCaptureId: string | null;
  activeCaptureName: string;
  privacyNotice: string;
}

export interface FilterValidationResult {
  valid: boolean;
  error?: string;
  position?: number;
  fieldsUsed: string[];
  normalized: string;
}

export interface PacketListResponse {
  packets: PacketSummary[];
  total: number;
  filteredTotal: number;
  offset: number;
  limit: number;
  filter: string;
  validation: FilterValidationResult;
}

export interface ProtocolStat {
  protocol: string;
  count: number;
  percentage: number;
  bytes: number;
  bytePercentage: number;
}

export interface TimeBucketStat {
  time: string;
  epochSec: number;
  packets: number;
  bytes: number;
  tcp: number;
  udp: number;
  http: number;
  tls: number;
  dns: number;
  icmp: number;
  unknown: number;
}

export interface TopEntry {
  key: string;
  label?: string;
  packets: number;
  bytes: number;
  percentage: number;
}

export interface TcpAnalysisSummary {
  totalPackets: number;
  connectionCount: number;
  synCount: number;
  ackCount: number;
  finCount: number;
  rstCount: number;
  pshCount: number;
  retransmissionCount: number;
  totalBytes: number;
}

export interface UdpAnalysisSummary {
  totalPackets: number;
  flowCount: number;
  totalBytes: number;
  avgPacketLength: number;
  topEndpoints: TopEntry[];
  topPorts: TopEntry[];
}

export interface StatisticsResponse {
  totalPackets: number;
  totalBytes: number;
  durationSeconds: number;
  packetsPerSecond: number;
  bytesPerSecond: number;
  inboundPackets: number;
  inboundBytes: number;
  outboundPackets: number;
  outboundBytes: number;
  internalPackets: number;
  internalBytes: number;
  tcpCount: number;
  udpCount: number;
  httpRequestCount: number;
  httpResponseCount: number;
  tlsFlowCount: number;
  dnsCount: number;
  icmpCount: number;
  unknownCount: number;
  protocolDistribution: ProtocolStat[];
  timeSeries: TimeBucketStat[];
  topSourceIps: TopEntry[];
  topDestinationIps: TopEntry[];
  topSourcePorts: TopEntry[];
  topDestinationPorts: TopEntry[];
  tcpAnalysis: TcpAnalysisSummary;
  udpAnalysis: UdpAnalysisSummary;
}

export interface ConversationEntry {
  id: string;
  srcIp: string;
  dstIp: string;
  srcPort: number | null;
  dstPort: number | null;
  protocol: string;
  transportProtocol: string;
  packetsSent: number;
  packetsReceived: number;
  totalPackets: number;
  bytesSent: number;
  bytesReceived: number;
  totalBytes: number;
  durationSeconds: number;
  firstSeen: number;
  lastSeen: number;
  filterExpression: string;
}

export interface EndpointEntry {
  ip: string;
  hostname: string | null;
  mac: string | null;
  packets: number;
  packetsSent: number;
  packetsReceived: number;
  bytes: number;
  protocols: string[];
  firstSeen: number;
  lastSeen: number;
}

export interface HttpTransaction {
  id: string;
  packetNo: number;
  packetId: number;
  timestamp: number;
  timeStr: string;
  kind: 'request' | 'response';
  method: string | null;
  uri: string | null;
  host: string | null;
  version: string | null;
  statusCode: number | null;
  reasonPhrase: string | null;
  contentType: string | null;
  contentLength: number | null;
  srcIp: string;
  dstIp: string;
  srcPort: number | null;
  dstPort: number | null;
  length: number;
  headers: Array<{ name: string; value: string }>;
  reassembled: boolean;
  pairedPacketId: number | null;
  responseStatus: number | null;
}

export interface HttpAnalysisResponse {
  requestCount: number;
  responseCount: number;
  getCount: number;
  postCount: number;
  otherMethodCount: number;
  statusDistribution: Array<{ status: string; count: number }>;
  topHosts: TopEntry[];
  topPaths: TopEntry[];
  contentTypes: TopEntry[];
  transactions: HttpTransaction[];
  tlsConnections: Array<{
    id: string;
    srcIp: string;
    dstIp: string;
    dstPort: number;
    sni: string | null;
    version: string | null;
    handshakeSummary: string;
    packets: number;
    bytes: number;
  }>;
}

export interface ClassificationSummary {
  totalPackets: number;
  layerBreakdown: Array<{
    layer: 'L2 Link' | 'L3 Network' | 'L4 Transport' | 'L7 Application';
    protocols: Array<{ name: string; count: number; percentage: number }>;
  }>;
  confidenceBreakdown: Array<{ level: ClassificationConfidence; count: number; percentage: number }>;
  methodBreakdown: Array<{ method: string; count: number; percentage: number }>;
  multiLayerCombinations: Array<{ stack: string; count: number; bytes: number; percentage: number }>;
  unknownSamples: PacketSummary[];
}

export interface CaptureRecord {
  id: string;
  name: string;
  fileName: string;
  startTime: number;
  endTime: number;
  interfaceName: string;
  totalPackets: number;
  fileSizeBytes: number;
  status: 'saved' | 'uploaded' | 'sample';
  description: string;
}

export interface AppSettings {
  maxPacketsRetention: number;
  localSubnetPrefix: string;
  defaultInterface: string;
  resolveHostnamesFromDns: boolean;
  sanitizeSensitiveHeaders: boolean;
  packetBatchMs: number;
  defaultPageSize: number;
}
