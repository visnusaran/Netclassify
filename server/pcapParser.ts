/**
 * Real binary PCAP (libpcap) and PCAPNG parser.
 * Supports:
 *  - libpcap little-endian & big-endian (microsecond & nanosecond resolution)
 *  - pcapng Section Header Block (SHB), Interface Description Block (IDB),
 *    Enhanced Packet Block (EPB), and Simple Packet Block (SPB)
 *  - Link types: Ethernet (1), Raw IP (101), Linux SLL (113), Null/Loopback (0)
 */

export interface RawCapturedPacket {
  timestampMs: number;
  origLength: number;
  capturedLength: number;
  linkType: number;
  raw: Buffer;
}

export interface ParsedPcapResult {
  format: 'pcap' | 'pcapng';
  packets: RawCapturedPacket[];
  linkTypes: number[];
  warnings: string[];
}

export const PCAP_MAGIC_LE_USEC = 0xa1b2c3d4;
export const PCAP_MAGIC_BE_USEC = 0xd4c3b2a1;
export const PCAP_MAGIC_LE_NSEC = 0xa1b23c4d;
export const PCAP_MAGIC_BE_NSEC = 0x4d3cb2a1;
export const PCAPNG_SHB_TYPE = 0x0a0d0d0a;

export function isValidPcapBuffer(buffer: Buffer): 'pcap' | 'pcapng' | null {
  if (buffer.length < 24) return null;
  const magicLE = buffer.readUInt32LE(0);
  if (magicLE === PCAPNG_SHB_TYPE) return 'pcapng';
  if (
    magicLE === PCAP_MAGIC_LE_USEC ||
    magicLE === PCAP_MAGIC_BE_USEC ||
    magicLE === PCAP_MAGIC_LE_NSEC ||
    magicLE === PCAP_MAGIC_BE_NSEC
  ) {
    return 'pcap';
  }
  return null;
}

export function parsePcapBuffer(buffer: Buffer, maxPackets = 50000): ParsedPcapResult {
  const kind = isValidPcapBuffer(buffer);
  if (!kind) {
    throw new Error('Invalid capture file: unrecognized PCAP or PCAPNG magic header.');
  }
  return kind === 'pcapng'
    ? parsePcapNg(buffer, maxPackets)
    : parseLibPcap(buffer, maxPackets);
}

function parseLibPcap(buffer: Buffer, maxPackets: number): ParsedPcapResult {
  const magicLE = buffer.readUInt32LE(0);
  let littleEndian = true;
  let nanoSec = false;

  if (magicLE === PCAP_MAGIC_LE_USEC) {
    littleEndian = true;
    nanoSec = false;
  } else if (magicLE === PCAP_MAGIC_BE_USEC) {
    littleEndian = false;
    nanoSec = false;
  } else if (magicLE === PCAP_MAGIC_LE_NSEC) {
    littleEndian = true;
    nanoSec = true;
  } else if (magicLE === PCAP_MAGIC_BE_NSEC) {
    littleEndian = false;
    nanoSec = true;
  }

  const readU32 = (off: number) =>
    littleEndian ? buffer.readUInt32LE(off) : buffer.readUInt32BE(off);

  const linkType = readU32(20);
  const packets: RawCapturedPacket[] = [];
  const warnings: string[] = [];

  let offset = 24;
  while (offset + 16 <= buffer.length && packets.length < maxPackets) {
    const tsSec = readU32(offset);
    const tsSub = readU32(offset + 4);
    const inclLen = readU32(offset + 8);
    const origLen = readU32(offset + 12);
    offset += 16;

    if (inclLen > 262144 || offset + inclLen > buffer.length) {
      warnings.push(`Truncated or oversized packet record at byte offset ${offset - 16}.`);
      break;
    }

    const raw = Buffer.from(buffer.subarray(offset, offset + inclLen));
    const tsMs = nanoSec ? tsSec * 1000 + tsSub / 1e6 : tsSec * 1000 + tsSub / 1e3;

    packets.push({
      timestampMs: tsMs,
      origLength: origLen || inclLen,
      capturedLength: inclLen,
      linkType,
      raw,
    });
    offset += inclLen;
  }

  return {
    format: 'pcap',
    packets,
    linkTypes: [linkType],
    warnings,
  };
}

function parsePcapNg(buffer: Buffer, maxPackets: number): ParsedPcapResult {
  const packets: RawCapturedPacket[] = [];
  const warnings: string[] = [];
  const interfaces: Array<{ linkType: number; tsResol: number }> = [];

  let offset = 0;
  let littleEndian = true;

  const readU16 = (off: number) =>
    littleEndian ? buffer.readUInt16LE(off) : buffer.readUInt16BE(off);
  const readU32 = (off: number) =>
    littleEndian ? buffer.readUInt32LE(off) : buffer.readUInt32BE(off);

  while (offset + 12 <= buffer.length && packets.length < maxPackets) {
    const blockType = buffer.readUInt32LE(offset);

    if (blockType === PCAPNG_SHB_TYPE) {
      // Determine section byte order from Byte-Order Magic at offset + 8
      const bomLE = buffer.readUInt32LE(offset + 8);
      if (bomLE === 0x1a2b3c4d) {
        littleEndian = true;
      } else if (bomLE === 0x4d3c2b1a) {
        littleEndian = false;
      } else {
        warnings.push(`Invalid PCAPNG byte-order magic at offset ${offset}.`);
        break;
      }
      const blockLen = readU32(offset + 4);
      if (blockLen < 28 || offset + blockLen > buffer.length) break;
      interfaces.length = 0;
      offset += blockLen;
      continue;
    }

    const blockTypeOrdered = readU32(offset);
    const blockLen = readU32(offset + 4);
    if (blockLen < 12 || offset + blockLen > buffer.length) {
      warnings.push(`Truncated PCAPNG block at offset ${offset}.`);
      break;
    }

    if (blockTypeOrdered === 0x00000001 && blockLen >= 20) {
      // Interface Description Block (IDB)
      const linkType = readU16(offset + 8);
      let tsResol = 1e-6; // default microseconds
      // Parse IDB options for if_tsresol (option code 9)
      let optOff = offset + 16;
      const optEnd = offset + blockLen - 4;
      while (optOff + 4 <= optEnd) {
        const optCode = readU16(optOff);
        const optLen = readU16(optOff + 2);
        optOff += 4;
        if (optCode === 0) break;
        if (optCode === 9 && optLen === 1 && optOff < optEnd) {
          const val = buffer[optOff];
          if (val & 0x80) {
            tsResol = Math.pow(2, -(val & 0x7f));
          } else {
            tsResol = Math.pow(10, -val);
          }
        }
        const padded = (optLen + 3) & ~3;
        optOff += padded;
      }
      interfaces.push({ linkType, tsResol });
    } else if (blockTypeOrdered === 0x00000006 && blockLen >= 32) {
      // Enhanced Packet Block (EPB)
      const ifIndex = readU32(offset + 8);
      const tsHigh = readU32(offset + 12);
      const tsLow = readU32(offset + 16);
      const capLen = readU32(offset + 20);
      const origLen = readU32(offset + 24);
      const dataStart = offset + 28;

      if (capLen <= 262144 && dataStart + capLen <= offset + blockLen - 4) {
        const iface = interfaces[ifIndex] ?? { linkType: 1, tsResol: 1e-6 };
        const tsCombined = tsHigh * 0x100000000 + tsLow;
        const tsMs = tsCombined * iface.tsResol * 1000;
        const raw = Buffer.from(buffer.subarray(dataStart, dataStart + capLen));
        packets.push({
          timestampMs: tsMs,
          origLength: origLen || capLen,
          capturedLength: capLen,
          linkType: iface.linkType,
          raw,
        });
      }
    } else if (blockTypeOrdered === 0x00000003 && blockLen >= 16) {
      // Simple Packet Block (SPB)
      const origLen = readU32(offset + 8);
      const dataStart = offset + 12;
      const capLen = Math.min(origLen, blockLen - 16);
      if (capLen > 0 && dataStart + capLen <= offset + blockLen - 4) {
        const iface = interfaces[0] ?? { linkType: 1, tsResol: 1e-6 };
        const raw = Buffer.from(buffer.subarray(dataStart, dataStart + capLen));
        packets.push({
          timestampMs: Date.now(),
          origLength: origLen,
          capturedLength: capLen,
          linkType: iface.linkType,
          raw,
        });
      }
    }

    offset += blockLen;
  }

  return {
    format: 'pcapng',
    packets,
    linkTypes: Array.from(new Set(interfaces.map((i) => i.linkType))),
    warnings,
  };
}
