/**
 * Real binary libpcap (.pcap) writer producing Wireshark-compatible files.
 */
import type { RawCapturedPacket } from './pcapParser.ts';

export function writePcapBuffer(
  packets: RawCapturedPacket[],
  linkType = 1
): Buffer {
  const globalHeader = Buffer.alloc(24);
  globalHeader.writeUInt32LE(0xa1b2c3d4, 0); // magic number (LE, microsecond)
  globalHeader.writeUInt16LE(2, 4); // version major
  globalHeader.writeUInt16LE(4, 6); // version minor
  globalHeader.writeInt32LE(0, 8); // thiszone
  globalHeader.writeUInt32LE(0, 12); // sigfigs
  globalHeader.writeUInt32LE(65535, 16); // snaplen
  globalHeader.writeUInt32LE(linkType, 20); // network (Ethernet=1)

  const chunks: Buffer[] = [globalHeader];

  for (const pkt of packets) {
    const pktHeader = Buffer.alloc(16);
    const tsSec = Math.floor(pkt.timestampMs / 1000);
    const tsUsec = Math.round((pkt.timestampMs % 1000) * 1000);
    const clampedUsec = Math.max(0, Math.min(999999, tsUsec));

    pktHeader.writeUInt32LE(tsSec >>> 0, 0);
    pktHeader.writeUInt32LE(clampedUsec >>> 0, 4);
    pktHeader.writeUInt32LE(pkt.raw.length >>> 0, 8);
    pktHeader.writeUInt32LE((pkt.origLength || pkt.raw.length) >>> 0, 12);

    chunks.push(pktHeader, pkt.raw);
  }

  return Buffer.concat(chunks);
}
