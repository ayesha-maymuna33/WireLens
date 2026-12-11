import {
  CaptureData,
  CaptureScenario,
  ExpertFinding,
  ParsedPacket,
  ProtocolField,
  ProtocolLayer,
  StreamSegment,
  StreamSummary,
  TcpFlags,
} from '../types/packet';

interface RawFrame {
  timestampSec: number;
  origLen: number;
  data: Uint8Array;
}

function readUint16(buf: Uint8Array, offset: number, le = false): number {
  if (offset + 2 > buf.length) return 0;
  return le ? buf[offset] | (buf[offset + 1] << 8) : (buf[offset] << 8) | buf[offset + 1];
}

function readUint32(buf: Uint8Array, offset: number, le = false): number {
  if (offset + 4 > buf.length) return 0;
  if (le) {
    return (
      (buf[offset] |
        (buf[offset + 1] << 8) |
        (buf[offset + 2] << 16) |
        (buf[offset + 3] << 24)) >>>
      0
    );
  }
  return (
    ((buf[offset] << 24) |
      (buf[offset + 1] << 16) |
      (buf[offset + 2] << 8) |
      buf[offset + 3]) >>>
    0
  );
}

function formatMac(buf: Uint8Array, offset: number): string {
  if (offset + 6 > buf.length) return '00:00:00:00:00:00';
  return Array.from(buf.slice(offset, offset + 6))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join(':');
}

function formatIpv4(buf: Uint8Array, offset: number): string {
  if (offset + 4 > buf.length) return '0.0.0.0';
  return `${buf[offset]}.${buf[offset + 1]}.${buf[offset + 2]}.${buf[offset + 3]}`;
}

function formatIpv6(buf: Uint8Array, offset: number): string {
  if (offset + 16 > buf.length) return '::';
  const groups: string[] = [];
  for (let i = 0; i < 16; i += 2) {
    groups.push(readUint16(buf, offset + i, false).toString(16));
  }
  return groups.join(':').replace(/(^|:)0(:0)+(:|$)/, '::');
}

function toHex(val: number, pad = 4): string {
  return `0x${val.toString(16).padStart(pad, '0')}`;
}

function addFieldVal(
  map: Record<string, (string | number | boolean)[]>,
  key: string,
  val: string | number | boolean
) {
  if (!map[key]) map[key] = [];
  map[key].push(val);
}

function decodeAscii(buf: Uint8Array, start: number, end: number): string {
  let out = '';
  for (let i = start; i < end && i < buf.length; i++) {
    const c = buf[i];
    if (c === 10 || c === 13 || c === 9 || (c >= 32 && c <= 126)) {
      out += String.fromCharCode(c);
    } else {
      out += '.';
    }
  }
  return out;
}

function parseDnsName(buf: Uint8Array, dnsStart: number, offset: number): { name: string; nextOffset: number } {
  const labels: string[] = [];
  let ptr = offset;
  let jumped = false;
  let nextOffset = offset;
  let safety = 0;

  while (ptr < buf.length && safety < 64) {
    safety++;
    const len = buf[ptr];
    if (len === 0) {
      if (!jumped) nextOffset = ptr + 1;
      break;
    }
    if ((len & 0xc0) === 0xc0) {
      if (ptr + 1 >= buf.length) break;
      const pointerOffset = ((len & 0x3f) << 8) | buf[ptr + 1];
      if (!jumped) nextOffset = ptr + 2;
      ptr = dnsStart + pointerOffset;
      jumped = true;
      continue;
    }
    ptr++;
    if (ptr + len > buf.length) break;
    labels.push(decodeAscii(buf, ptr, ptr + len));
    ptr += len;
    if (!jumped) nextOffset = ptr;
  }

  return { name: labels.join('.') || '<root>', nextOffset };
}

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
};

function dissectDns(
  buf: Uint8Array,
  start: number,
  end: number,
  fieldsMap: Record<string, (string | number | boolean)[]>
): { layer: ProtocolLayer; info: string } {
  const fields: ProtocolField[] = [];
  const txId = readUint16(buf, start, false);
  const flags = readUint16(buf, start + 2, false);
  const isResponse = (flags & 0x8000) !== 0;
  const rcode = flags & 0x000f;
  const qdCount = readUint16(buf, start + 4, false);
  const anCount = readUint16(buf, start + 6, false);
  const nsCount = readUint16(buf, start + 8, false);
  const arCount = readUint16(buf, start + 10, false);

  addFieldVal(fieldsMap, 'dns.id', txId);
  addFieldVal(fieldsMap, 'dns.flags.response', isResponse ? 1 : 0);
  addFieldVal(fieldsMap, 'dns.flags.rcode', rcode);
  addFieldVal(fieldsMap, 'dns.count.queries', qdCount);
  addFieldVal(fieldsMap, 'dns.count.answers', anCount);

  fields.push({
    label: `Transaction ID: ${toHex(txId)}`,
    filterKey: 'dns.id',
    filterValue: txId,
    byteStart: start,
    byteEnd: Math.min(start + 2, end),
  });
  fields.push({
    label: `Flags: ${toHex(flags)} (${isResponse ? 'Standard query response' : 'Standard query'}${rcode === 3 ? ', No such name' : ''})`,
    filterKey: 'dns.flags.response',
    filterValue: isResponse ? 1 : 0,
    byteStart: start + 2,
    byteEnd: Math.min(start + 4, end),
  });
  fields.push({
    label: `Questions: ${qdCount}, Answer RRs: ${anCount}, Authority RRs: ${nsCount}, Additional RRs: ${arCount}`,
    byteStart: start + 4,
    byteEnd: Math.min(start + 12, end),
  });

  let cursor = start + 12;
  const queries: string[] = [];
  const answers: string[] = [];

  for (let i = 0; i < qdCount && cursor < end; i++) {
    const qStart = cursor;
    const { name, nextOffset } = parseDnsName(buf, start, cursor);
    const qType = readUint16(buf, nextOffset, false);
    const qClass = readUint16(buf, nextOffset + 2, false);
    const qTypeName = DNS_TYPES[qType] || `TYPE${qType}`;
    cursor = Math.min(nextOffset + 4, end);

    addFieldVal(fieldsMap, 'dns.qry.name', name);
    addFieldVal(fieldsMap, 'dns.qry.type', qType);
    queries.push(`${qTypeName} ${name}`);

    fields.push({
      label: `Query: ${name} (Type ${qTypeName}, Class ${qClass === 1 ? 'IN' : qClass})`,
      filterKey: 'dns.qry.name',
      filterValue: name,
      byteStart: qStart,
      byteEnd: cursor,
    });
  }

  for (let i = 0; i < anCount && cursor < end; i++) {
    const aStart = cursor;
    const { name, nextOffset } = parseDnsName(buf, start, cursor);
    if (nextOffset + 10 > end) break;
    const aType = readUint16(buf, nextOffset, false);
    const ttl = readUint32(buf, nextOffset + 4, false);
    const rdLength = readUint16(buf, nextOffset + 8, false);
    const rdataStart = nextOffset + 10;
    const rdataEnd = Math.min(rdataStart + rdLength, end);
    const aTypeName = DNS_TYPES[aType] || `TYPE${aType}`;

    let rdataStr = '';
    if (aType === 1 && rdLength === 4) {
      rdataStr = formatIpv4(buf, rdataStart);
      addFieldVal(fieldsMap, 'dns.a', rdataStr);
    } else if (aType === 28 && rdLength === 16) {
      rdataStr = formatIpv6(buf, rdataStart);
    } else if (aType === 5 || aType === 12) {
      rdataStr = parseDnsName(buf, start, rdataStart).name;
    } else if (aType === 16) {
      rdataStr = decodeAscii(buf, rdataStart + 1, rdataEnd);
    } else {
      rdataStr = `${rdLength} bytes`;
    }

    answers.push(`${aTypeName} ${rdataStr}`);
    cursor = rdataEnd;
    fields.push({
      label: `Answer: ${name} -> ${aTypeName} ${rdataStr} (TTL ${ttl}s)`,
      filterKey: aType === 1 ? 'dns.a' : 'dns.resp.name',
      filterValue: aType === 1 ? rdataStr : name,
      byteStart: aStart,
      byteEnd: cursor,
    });
  }

  const summaryType = isResponse ? 'Standard query response' : 'Standard query';
  const summaryDetail = isResponse
    ? `${toHex(txId)} ${queries[0] || ''} ${answers.join(', ')}`.trim()
    : `${toHex(txId)} ${queries[0] || ''}`.trim();

  return {
    layer: {
      id: 'dns',
      name: `Domain Name System (${isResponse ? 'response' : 'query'})`,
      byteStart: start,
      byteEnd: end,
      fields,
    },
    info: `${summaryType} ${summaryDetail}`,
  };
}

function dissectHttp(
  buf: Uint8Array,
  start: number,
  end: number,
  fieldsMap: Record<string, (string | number | boolean)[]>
): { layer: ProtocolLayer; info: string; hasCleartextAuth: boolean } | null {
  const text = decodeAscii(buf, start, end);
  const firstLineEnd = text.indexOf('\r\n');
  const firstLine = firstLineEnd !== -1 ? text.slice(0, firstLineEnd) : text.split('\n')[0];

  const reqMatch = /^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH)\s+(\S+)\s+(HTTP\/\d\.\d)$/.exec(firstLine);
  const resMatch = /^(HTTP\/\d\.\d)\s+(\d{3})\s*(.*)$/.exec(firstLine);

  if (!reqMatch && !resMatch) return null;

  const fields: ProtocolField[] = [];
  const headerEndIdx = text.indexOf('\r\n\r\n');
  const headerSection = headerEndIdx !== -1 ? text.slice(0, headerEndIdx) : text;
  const bodySection = headerEndIdx !== -1 ? text.slice(headerEndIdx + 4) : '';
  const lines = headerSection.split('\r\n');

  let offset = start;
  let hasCleartextAuth = false;

  if (reqMatch) {
    const [, method, uri, version] = reqMatch;
    addFieldVal(fieldsMap, 'http.request', true);
    addFieldVal(fieldsMap, 'http.request.method', method);
    addFieldVal(fieldsMap, 'http.request.uri', uri);
    fields.push({
      label: `Request Line: ${method} ${uri} ${version}`,
      filterKey: 'http.request.method',
      filterValue: method,
      byteStart: offset,
      byteEnd: Math.min(offset + lines[0].length + 2, end),
    });
  } else if (resMatch) {
    const [, version, codeStr, phrase] = resMatch;
    const code = parseInt(codeStr, 10);
    addFieldVal(fieldsMap, 'http.response', true);
    addFieldVal(fieldsMap, 'http.response.code', code);
    fields.push({
      label: `Status Line: ${version} ${code} ${phrase}`,
      filterKey: 'http.response.code',
      filterValue: code,
      byteStart: offset,
      byteEnd: Math.min(offset + lines[0].length + 2, end),
    });
  }

  offset += lines[0].length + 2;

  for (let i = 1; i < lines.length; i++) {
    const line = lines[i];
    const lineLen = line.length + 2;
    const colon = line.indexOf(':');
    if (colon !== -1) {
      const hName = line.slice(0, colon).trim();
      const hVal = line.slice(colon + 1).trim();
      const lowerName = hName.toLowerCase();
      if (lowerName === 'host') addFieldVal(fieldsMap, 'http.host', hVal);
      if (lowerName === 'user-agent') addFieldVal(fieldsMap, 'http.user_agent', hVal);
      if (lowerName === 'authorization' || lowerName === 'cookie' || lowerName === 'set-cookie') {
        hasCleartextAuth = true;
      }
      fields.push({
        label: `${hName}: ${hVal}`,
        filterKey: lowerName === 'host' ? 'http.host' : undefined,
        filterValue: lowerName === 'host' ? hVal : undefined,
        byteStart: offset,
        byteEnd: Math.min(offset + lineLen, end),
        severity: lowerName === 'authorization' ? 'warn' : 'normal',
      });
    }
    offset += lineLen;
  }

  if (bodySection.length > 0 && headerEndIdx !== -1) {
    const bodyStart = start + headerEndIdx + 4;
    if (/(password|passwd|secret|token|user)=/i.test(bodySection)) {
      hasCleartextAuth = true;
    }
    addFieldVal(fieldsMap, 'http.file_data', bodySection);
    fields.push({
      label: `Line-based text data (${end - bodyStart} bytes): ${bodySection.slice(0, 120)}`,
      filterKey: 'http.file_data',
      filterValue: bodySection,
      byteStart: bodyStart,
      byteEnd: end,
      severity: hasCleartextAuth ? 'warn' : 'normal',
    });
  }

  return {
    layer: {
      id: 'http',
      name: `Hypertext Transfer Protocol`,
      byteStart: start,
      byteEnd: end,
      fields,
    },
    info: firstLine,
    hasCleartextAuth,
  };
}

function dissectTls(
  buf: Uint8Array,
  start: number,
  end: number,
  fieldsMap: Record<string, (string | number | boolean)[]>
): { layer: ProtocolLayer; info: string } | null {
  if (end - start < 5) return null;
  const contentType = buf[start];
  const verMajor = buf[start + 1];
  const verMinor = buf[start + 2];
  if (![20, 21, 22, 23].includes(contentType) || verMajor !== 3 || verMinor > 4) {
    return null;
  }

  const recordLen = readUint16(buf, start + 3, false);
  const verName =
    verMinor === 1 ? 'TLS 1.0' : verMinor === 2 ? 'TLS 1.1' : verMinor === 3 ? 'TLS 1.2' : 'TLS 1.3';

  const ctMap: Record<number, string> = {
    20: 'Change Cipher Spec',
    21: 'Alert',
    22: 'Handshake',
    23: 'Application Data',
  };

  const fields: ProtocolField[] = [
    {
      label: `Content Type: ${ctMap[contentType] || contentType} (${contentType})`,
      filterKey: 'tls.record.content_type',
      filterValue: contentType,
      byteStart: start,
      byteEnd: start + 1,
    },
    {
      label: `Version: ${verName} (${toHex((verMajor << 8) | verMinor)})`,
      byteStart: start + 1,
      byteEnd: start + 3,
    },
    {
      label: `Length: ${recordLen}`,
      byteStart: start + 3,
      byteEnd: start + 5,
    },
  ];

  let info = `${verName} ${ctMap[contentType]}`;

  if (contentType === 22 && start + 9 <= end) {
    const hsType = buf[start + 5];
    const hsNames: Record<number, string> = {
      1: 'Client Hello',
      2: 'Server Hello',
      11: 'Certificate',
      16: 'Client Key Exchange',
      20: 'Finished',
    };
    const hsName = hsNames[hsType] || `Handshake (${hsType})`;
    addFieldVal(fieldsMap, 'tls.handshake', true);
    addFieldVal(fieldsMap, 'tls.handshake.type', hsType);

    fields.push({
      label: `Handshake Protocol: ${hsName}`,
      filterKey: 'tls.handshake.type',
      filterValue: hsType,
      byteStart: start + 5,
      byteEnd: Math.min(start + 9, end),
    });

    // Scan ClientHello for SNI extension (0x00 0x00)
    let sniFound = '';
    if (hsType === 1) {
      for (let i = start + 43; i + 9 < end; i++) {
        if (buf[i] === 0x00 && buf[i + 1] === 0x00) {
          const extLen = readUint16(buf, i + 2, false);
          const listLen = readUint16(buf, i + 4, false);
          const nameType = buf[i + 6];
          const nameLen = readUint16(buf, i + 7, false);
          if (
            nameType === 0 &&
            nameLen > 2 &&
            nameLen < 128 &&
            extLen === listLen + 2 &&
            i + 9 + nameLen <= end
          ) {
            const candidate = decodeAscii(buf, i + 9, i + 9 + nameLen);
            if (/^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/.test(candidate)) {
              sniFound = candidate;
              addFieldVal(fieldsMap, 'tls.handshake.extensions_server_name', sniFound);
              fields.push({
                label: `Extension: server_name (SNI: ${sniFound})`,
                filterKey: 'tls.handshake.extensions_server_name',
                filterValue: sniFound,
                byteStart: i,
                byteEnd: i + 9 + nameLen,
              });
              break;
            }
          }
        }
      }
    }

    info = `${verName} ${hsName}${sniFound ? ` (SNI=${sniFound})` : ''}`;
  } else if (contentType === 23) {
    info = `${verName} Application Data (${recordLen} bytes encrypted)`;
  }

  return {
    layer: {
      id: 'tls',
      name: `Transport Layer Security (${verName})`,
      byteStart: start,
      byteEnd: end,
      fields,
    },
    info,
  };
}

function parsePcapFrames(buffer: ArrayBuffer): { linkType: number; frames: RawFrame[] } {
  const buf = new Uint8Array(buffer);
  if (buf.length < 24) {
    throw new Error('File is too small to be a valid PCAP or PCAPNG capture.');
  }

  const magicLE = readUint32(buf, 0, true);
  const magicBE = readUint32(buf, 0, false);

  // PCAPNG Section Header Block (0x0A0D0D0A)
  if (magicLE === 0x0a0d0d0a || magicBE === 0x0a0d0d0a) {
    return parsePcapNgFrames(buf);
  }

  let littleEndian = true;
  let nanoSec = false;

  if (magicLE === 0xa1b2c3d4) {
    littleEndian = true;
  } else if (magicBE === 0xa1b2c3d4) {
    littleEndian = false;
  } else if (magicLE === 0xa1b23c4d) {
    littleEndian = true;
    nanoSec = true;
  } else if (magicBE === 0xa1b23c4d) {
    littleEndian = false;
    nanoSec = true;
  } else {
    throw new Error(
      `Unsupported capture magic header (${toHex(magicLE, 8)}). Please upload a standard .pcap or .pcapng file.`
    );
  }

  const linkType = readUint32(buf, 20, littleEndian);
  const frames: RawFrame[] = [];
  let offset = 24;

  while (offset + 16 <= buf.length) {
    const tsSec = readUint32(buf, offset, littleEndian);
    const tsSub = readUint32(buf, offset + 4, littleEndian);
    const inclLen = readUint32(buf, offset + 8, littleEndian);
    const origLen = readUint32(buf, offset + 12, littleEndian);
    offset += 16;

    if (inclLen === 0 || offset + inclLen > buf.length) {
      break;
    }

    const timestampSec = tsSec + tsSub / (nanoSec ? 1e9 : 1e6);
    frames.push({
      timestampSec,
      origLen: origLen || inclLen,
      data: buf.slice(offset, offset + inclLen),
    });
    offset += inclLen;
  }

  return { linkType, frames };
}

function parsePcapNgFrames(buf: Uint8Array): { linkType: number; frames: RawFrame[] } {
  const frames: RawFrame[] = [];
  let linkType = 1;
  let offset = 0;
  let littleEndian = true;

  while (offset + 12 <= buf.length) {
    const blockType = readUint32(buf, offset, littleEndian);
    if (blockType === 0x0a0d0d0a && offset + 12 <= buf.length) {
      const bomLE = readUint32(buf, offset + 8, true);
      littleEndian = bomLE === 0x1a2b3c4d;
    }
    const blockLen = readUint32(buf, offset + 4, littleEndian);
    if (blockLen < 12 || offset + blockLen > buf.length) break;

    if (blockType === 0x00000001 && offset + 16 <= buf.length) {
      // Interface Description Block
      linkType = readUint16(buf, offset + 8, littleEndian);
    } else if (blockType === 0x00000006 && offset + 28 <= buf.length) {
      // Enhanced Packet Block
      const tsHigh = readUint32(buf, offset + 12, littleEndian);
      const tsLow = readUint32(buf, offset + 16, littleEndian);
      const capLen = readUint32(buf, offset + 20, littleEndian);
      const origLen = readUint32(buf, offset + 24, littleEndian);
      const tsMicros = tsHigh * 4294967296 + tsLow;
      const pktStart = offset + 28;
      if (pktStart + capLen <= offset + blockLen) {
        frames.push({
          timestampSec: tsMicros / 1e6,
          origLen,
          data: buf.slice(pktStart, pktStart + capLen),
        });
      }
    } else if (blockType === 0x00000003 && offset + 16 <= buf.length) {
      // Simple Packet Block
      const origLen = readUint32(buf, offset + 8, littleEndian);
      const pktStart = offset + 12;
      const capLen = Math.min(origLen, blockLen - 16);
      frames.push({
        timestampSec: frames.length * 0.005,
        origLen,
        data: buf.slice(pktStart, pktStart + capLen),
      });
    }

    offset += blockLen;
  }

  return { linkType, frames };
}

export function dissectCapture(
  id: string,
  title: string,
  fileName: string,
  buffer: ArrayBuffer | Uint8Array,
  scenario?: CaptureScenario,
  isUploaded = false
): CaptureData {
  const arrBuf: ArrayBuffer =
    buffer instanceof Uint8Array
      ? (buffer.buffer.slice(buffer.byteOffset, buffer.byteOffset + buffer.byteLength) as ArrayBuffer)
      : buffer;

  const { linkType, frames } = parsePcapFrames(arrBuf);
  if (frames.length === 0) {
    throw new Error('No packets were found inside this capture file.');
  }

  const baseTs = frames[0].timestampSec;
  const packets: ParsedPacket[] = [];
  const findings: ExpertFinding[] = [];

  // Tracking maps for TCP streams, relative seq, retransmissions, ARP IP->MAC
  const tcpStreamKeys = new Map<string, { id: number; clientKey: string }>();
  const udpStreamKeys = new Map<string, { id: number; clientKey: string }>();
  const tcpBaseSeq = new Map<string, number>();
  const tcpSeenSeqs = new Map<string, Set<number>>();
  const tcpLastAck = new Map<string, { ack: number; count: number }>();
  const arpIpToMac = new Map<string, string>();
  const synScanTracker = new Map<string, Set<number>>();

  let nextTcpStream = 0;
  let nextUdpStream = 0;
  let totalBytes = 0;

  frames.forEach((frame, idx) => {
    const frameNumber = idx + 1;
    const raw = frame.data;
    const relTime = Math.max(0, frame.timestampSec - baseTs);
    totalBytes += frame.origLen;

    const layers: ProtocolLayer[] = [];
    const protocols: string[] = [];
    const fieldsMap: Record<string, (string | number | boolean)[]> = {};
    const expertNotes: string[] = [];
    const expertState: { severity: 'none' | 'note' | 'warn' | 'error' } = { severity: 'none' };

    const pushExpert = (
      sev: 'note' | 'warn' | 'error',
      group: ExpertFinding['group'],
      summary: string,
      detail: string
    ) => {
      expertNotes.push(summary);
      if (
        sev === 'error' ||
        (sev === 'warn' && expertState.severity !== 'error') ||
        (sev === 'note' && expertState.severity === 'none')
      ) {
        expertState.severity = sev;
      }
      findings.push({ frameNumber, severity: sev, group, summary, detail });
    };

    addFieldVal(fieldsMap, 'frame.number', frameNumber);
    addFieldVal(fieldsMap, 'frame.len', frame.origLen);
    addFieldVal(fieldsMap, 'frame.time_relative', Number(relTime.toFixed(6)));

    layers.push({
      id: 'frame',
      name: `Frame ${frameNumber}: ${frame.origLen} bytes on wire, ${raw.length} bytes captured`,
      byteStart: 0,
      byteEnd: raw.length,
      fields: [
        {
          label: `Frame Number: ${frameNumber}`,
          filterKey: 'frame.number',
          filterValue: frameNumber,
          byteStart: 0,
          byteEnd: raw.length,
        },
        {
          label: `Frame Length: ${frame.origLen} bytes`,
          filterKey: 'frame.len',
          filterValue: frame.origLen,
          byteStart: 0,
          byteEnd: raw.length,
        },
        {
          label: `Time since first frame: ${relTime.toFixed(6)} seconds`,
          byteStart: 0,
          byteEnd: raw.length,
        },
      ],
    });

    let source = 'Unknown';
    let destination = 'Unknown';
    let srcPort: number | undefined;
    let dstPort: number | undefined;
    let protocol = 'RAW';
    let info = `Raw frame (${raw.length} bytes)`;
    let tcpStream: number | undefined;
    let udpStream: number | undefined;
    let tcpFlags: TcpFlags | undefined;
    let tcpSeq: number | undefined;
    let tcpAck: number | undefined;
    let tcpPayloadOffset: number | undefined;
    let tcpPayloadLength: number | undefined;
    let udpPayloadOffset: number | undefined;
    let udpPayloadLength: number | undefined;

    let offset = 0;
    let etherType = 0;

    // Link layer: Ethernet II (1) or Raw IP (101)
    if (linkType === 1 && raw.length >= 14) {
      const dstMac = formatMac(raw, 0);
      const srcMac = formatMac(raw, 6);
      etherType = readUint16(raw, 12, false);
      offset = 14;

      if (etherType === 0x8100 && raw.length >= 18) {
        etherType = readUint16(raw, 16, false);
        offset = 18;
      }

      protocols.push('eth');
      addFieldVal(fieldsMap, 'eth.src', srcMac);
      addFieldVal(fieldsMap, 'eth.dst', dstMac);
      addFieldVal(fieldsMap, 'eth.addr', srcMac);
      addFieldVal(fieldsMap, 'eth.addr', dstMac);
      addFieldVal(fieldsMap, 'eth.type', etherType);

      source = srcMac;
      destination = dstMac;
      protocol = 'ETH';

      layers.push({
        id: 'eth',
        name: `Ethernet II, Src: ${srcMac}, Dst: ${dstMac}`,
        byteStart: 0,
        byteEnd: offset,
        fields: [
          { label: `Destination: ${dstMac}`, filterKey: 'eth.dst', filterValue: dstMac, byteStart: 0, byteEnd: 6 },
          { label: `Source: ${srcMac}`, filterKey: 'eth.src', filterValue: srcMac, byteStart: 6, byteEnd: 12 },
          {
            label: `Type: ${etherType === 0x0800 ? 'IPv4 (0x0800)' : etherType === 0x0806 ? 'ARP (0x0806)' : etherType === 0x86dd ? 'IPv6 (0x86dd)' : toHex(etherType)}`,
            filterKey: 'eth.type',
            filterValue: etherType,
            byteStart: 12,
            byteEnd: 14,
          },
        ],
      });
    } else if (linkType === 101 && raw.length >= 20) {
      const version = raw[0] >> 4;
      etherType = version === 6 ? 0x86dd : 0x0800;
    }

    // ARP (0x0806)
    if (etherType === 0x0806 && offset + 28 <= raw.length) {
      protocols.push('arp');
      protocol = 'ARP';
      const opcode = readUint16(raw, offset + 6, false);
      const senderMac = formatMac(raw, offset + 8);
      const senderIp = formatIpv4(raw, offset + 14);
      const targetMac = formatMac(raw, offset + 18);
      const targetIp = formatIpv4(raw, offset + 24);

      addFieldVal(fieldsMap, 'arp.opcode', opcode);
      addFieldVal(fieldsMap, 'arp.src.hw_mac', senderMac);
      addFieldVal(fieldsMap, 'arp.src.proto_ipv4', senderIp);
      addFieldVal(fieldsMap, 'arp.dst.hw_mac', targetMac);
      addFieldVal(fieldsMap, 'arp.dst.proto_ipv4', targetIp);

      source = senderMac;
      destination = opcode === 1 ? 'Broadcast (ff:ff:ff:ff:ff:ff)' : targetMac;
      info =
        opcode === 1
          ? `Who has ${targetIp}? Tell ${senderIp}`
          : opcode === 2
          ? `${senderIp} is at ${senderMac}`
          : `ARP Opcode ${opcode}`;

      // Detect ARP spoofing / duplicate IP-MAC mapping
      const prevMac = arpIpToMac.get(senderIp);
      if (prevMac && prevMac !== senderMac) {
        pushExpert(
          'error',
          'Security',
          `Duplicate IP address configured (${senderIp})`,
          `ARP mapping for ${senderIp} changed from ${prevMac} to ${senderMac} — strong indicator of ARP cache poisoning / MITM.`
        );
      } else {
        arpIpToMac.set(senderIp, senderMac);
      }

      layers.push({
        id: 'arp',
        name: `Address Resolution Protocol (${opcode === 1 ? 'request' : opcode === 2 ? 'reply' : opcode})`,
        byteStart: offset,
        byteEnd: offset + 28,
        fields: [
          {
            label: `Opcode: ${opcode === 1 ? 'request (1)' : opcode === 2 ? 'reply (2)' : opcode}`,
            filterKey: 'arp.opcode',
            filterValue: opcode,
            byteStart: offset + 6,
            byteEnd: offset + 8,
          },
          { label: `Sender MAC address: ${senderMac}`, filterKey: 'arp.src.hw_mac', filterValue: senderMac, byteStart: offset + 8, byteEnd: offset + 14 },
          { label: `Sender IP address: ${senderIp}`, filterKey: 'arp.src.proto_ipv4', filterValue: senderIp, byteStart: offset + 14, byteEnd: offset + 18 },
          { label: `Target MAC address: ${targetMac}`, filterKey: 'arp.dst.hw_mac', filterValue: targetMac, byteStart: offset + 18, byteEnd: offset + 24 },
          { label: `Target IP address: ${targetIp}`, filterKey: 'arp.dst.proto_ipv4', filterValue: targetIp, byteStart: offset + 24, byteEnd: offset + 28 },
        ],
      });
    }

    // IPv4 (0x0800) or IPv6 (0x86dd)
    let nextProto = -1;
    let transportOffset = offset;
    let ipPayloadEnd = raw.length;

    if (etherType === 0x0800 && offset + 20 <= raw.length) {
      const ihl = (raw[offset] & 0x0f) * 4;
      const totalLen = readUint16(raw, offset + 2, false);
      const ident = readUint16(raw, offset + 4, false);
      const flagsFrag = readUint16(raw, offset + 6, false);
      const ttl = raw[offset + 8];
      nextProto = raw[offset + 9];
      const checksum = readUint16(raw, offset + 10, false);
      const srcIp = formatIpv4(raw, offset + 12);
      const dstIp = formatIpv4(raw, offset + 16);

      protocols.push('ip', 'ipv4');
      source = srcIp;
      destination = dstIp;
      protocol = `IPv4`;
      transportOffset = offset + ihl;
      ipPayloadEnd = Math.min(raw.length, offset + totalLen);

      addFieldVal(fieldsMap, 'ip.src', srcIp);
      addFieldVal(fieldsMap, 'ip.dst', dstIp);
      addFieldVal(fieldsMap, 'ip.addr', srcIp);
      addFieldVal(fieldsMap, 'ip.addr', dstIp);
      addFieldVal(fieldsMap, 'ip.ttl', ttl);
      addFieldVal(fieldsMap, 'ip.proto', nextProto);
      addFieldVal(fieldsMap, 'ip.len', totalLen);

      layers.push({
        id: 'ipv4',
        name: `Internet Protocol Version 4, Src: ${srcIp}, Dst: ${dstIp}`,
        byteStart: offset,
        byteEnd: transportOffset,
        fields: [
          { label: `Version: 4, Header Length: ${ihl} bytes`, byteStart: offset, byteEnd: offset + 1 },
          { label: `Total Length: ${totalLen}`, filterKey: 'ip.len', filterValue: totalLen, byteStart: offset + 2, byteEnd: offset + 4 },
          { label: `Identification: ${toHex(ident)} (${ident})`, byteStart: offset + 4, byteEnd: offset + 6 },
          { label: `Flags: ${toHex(flagsFrag >> 13, 1)} (${(flagsFrag & 0x4000) ? "Don't fragment" : 'May fragment'})`, byteStart: offset + 6, byteEnd: offset + 8 },
          { label: `Time to Live: ${ttl}`, filterKey: 'ip.ttl', filterValue: ttl, byteStart: offset + 8, byteEnd: offset + 9 },
          {
            label: `Protocol: ${nextProto === 6 ? 'TCP (6)' : nextProto === 17 ? 'UDP (17)' : nextProto === 1 ? 'ICMP (1)' : nextProto}`,
            filterKey: 'ip.proto',
            filterValue: nextProto,
            byteStart: offset + 9,
            byteEnd: offset + 10,
          },
          { label: `Header Checksum: ${toHex(checksum)}`, byteStart: offset + 10, byteEnd: offset + 12 },
          { label: `Source Address: ${srcIp}`, filterKey: 'ip.src', filterValue: srcIp, byteStart: offset + 12, byteEnd: offset + 16 },
          { label: `Destination Address: ${dstIp}`, filterKey: 'ip.dst', filterValue: dstIp, byteStart: offset + 16, byteEnd: offset + 20 },
        ],
      });
    } else if (etherType === 0x86dd && offset + 40 <= raw.length) {
      const payloadLen = readUint16(raw, offset + 4, false);
      nextProto = raw[offset + 6];
      const hopLimit = raw[offset + 7];
      const srcIp6 = formatIpv6(raw, offset + 8);
      const dstIp6 = formatIpv6(raw, offset + 24);

      protocols.push('ipv6');
      source = srcIp6;
      destination = dstIp6;
      protocol = 'IPv6';
      transportOffset = offset + 40;
      ipPayloadEnd = Math.min(raw.length, transportOffset + payloadLen);

      addFieldVal(fieldsMap, 'ipv6.src', srcIp6);
      addFieldVal(fieldsMap, 'ipv6.dst', dstIp6);
      addFieldVal(fieldsMap, 'ipv6.addr', srcIp6);
      addFieldVal(fieldsMap, 'ipv6.addr', dstIp6);

      layers.push({
        id: 'ipv6',
        name: `Internet Protocol Version 6, Src: ${srcIp6}, Dst: ${dstIp6}`,
        byteStart: offset,
        byteEnd: transportOffset,
        fields: [
          { label: `Payload Length: ${payloadLen}`, byteStart: offset + 4, byteEnd: offset + 6 },
          { label: `Next Header: ${nextProto}`, byteStart: offset + 6, byteEnd: offset + 7 },
          { label: `Hop Limit: ${hopLimit}`, byteStart: offset + 7, byteEnd: offset + 8 },
          { label: `Source Address: ${srcIp6}`, filterKey: 'ipv6.src', filterValue: srcIp6, byteStart: offset + 8, byteEnd: offset + 24 },
          { label: `Destination Address: ${dstIp6}`, filterKey: 'ipv6.dst', filterValue: dstIp6, byteStart: offset + 24, byteEnd: offset + 40 },
        ],
      });
    }

    // ICMP (1)
    if (nextProto === 1 && transportOffset + 8 <= ipPayloadEnd) {
      protocols.push('icmp');
      protocol = 'ICMP';
      const icmpType = raw[transportOffset];
      const icmpCode = raw[transportOffset + 1];
      const icmpCsum = readUint16(raw, transportOffset + 2, false);
      const ident = readUint16(raw, transportOffset + 4, false);
      const seqNum = readUint16(raw, transportOffset + 6, false);

      addFieldVal(fieldsMap, 'icmp.type', icmpType);
      addFieldVal(fieldsMap, 'icmp.code', icmpCode);

      const typeLabel =
        icmpType === 8
          ? 'Echo (ping) request'
          : icmpType === 0
          ? 'Echo (ping) reply'
          : icmpType === 3
          ? 'Destination unreachable'
          : icmpType === 11
          ? 'Time-to-live exceeded'
          : `Type ${icmpType}`;
      info = `${typeLabel} id=${toHex(ident)}, seq=${seqNum}, ttl=${fieldsMap['ip.ttl']?.[0] ?? '?'}`;

      layers.push({
        id: 'icmp',
        name: `Internet Control Message Protocol (${typeLabel})`,
        byteStart: transportOffset,
        byteEnd: ipPayloadEnd,
        fields: [
          { label: `Type: ${icmpType} (${typeLabel})`, filterKey: 'icmp.type', filterValue: icmpType, byteStart: transportOffset, byteEnd: transportOffset + 1 },
          { label: `Code: ${icmpCode}`, filterKey: 'icmp.code', filterValue: icmpCode, byteStart: transportOffset + 1, byteEnd: transportOffset + 2 },
          { label: `Checksum: ${toHex(icmpCsum)}`, byteStart: transportOffset + 2, byteEnd: transportOffset + 4 },
          { label: `Identifier: ${ident} (${toHex(ident)})`, byteStart: transportOffset + 4, byteEnd: transportOffset + 6 },
          { label: `Sequence Number: ${seqNum}`, byteStart: transportOffset + 6, byteEnd: transportOffset + 8 },
        ],
      });
    }

    // TCP (6)
    if (nextProto === 6 && transportOffset + 20 <= ipPayloadEnd) {
      protocols.push('tcp');
      protocol = 'TCP';
      srcPort = readUint16(raw, transportOffset, false);
      dstPort = readUint16(raw, transportOffset + 2, false);
      const rawSeq = readUint32(raw, transportOffset + 4, false);
      const rawAck = readUint32(raw, transportOffset + 8, false);
      const dataOffset = (raw[transportOffset + 12] >> 4) * 4;
      const flagsByte = raw[transportOffset + 13];
      const winSize = readUint16(raw, transportOffset + 14, false);
      const tcpCsum = readUint16(raw, transportOffset + 16, false);

      const flags: TcpFlags = {
        fin: (flagsByte & 0x01) !== 0,
        syn: (flagsByte & 0x02) !== 0,
        rst: (flagsByte & 0x04) !== 0,
        psh: (flagsByte & 0x08) !== 0,
        ack: (flagsByte & 0x10) !== 0,
        urg: (flagsByte & 0x20) !== 0,
      };
      tcpFlags = flags;

      const hdrEnd = Math.min(transportOffset + Math.max(20, dataOffset), ipPayloadEnd);
      const appStart = hdrEnd;
      const appLen = Math.max(0, ipPayloadEnd - appStart);
      tcpPayloadOffset = appStart;
      tcpPayloadLength = appLen;

      // Stream tracking
      const epA = `${source}:${srcPort}`;
      const epB = `${destination}:${dstPort}`;
      const canonicalKey = epA < epB ? `${epA}<->${epB}` : `${epB}<->${epA}`;
      let streamEntry = tcpStreamKeys.get(canonicalKey);
      if (!streamEntry) {
        streamEntry = { id: nextTcpStream++, clientKey: epA };
        tcpStreamKeys.set(canonicalKey, streamEntry);
      }
      tcpStream = streamEntry.id;

      // Relative sequence numbers
      if (!tcpBaseSeq.has(epA + '->' + epB)) {
        tcpBaseSeq.set(epA + '->' + epB, flags.syn ? rawSeq : rawSeq - 1);
      }
      const relSeq = (rawSeq - (tcpBaseSeq.get(epA + '->' + epB) ?? rawSeq)) >>> 0;
      let relAck = 0;
      if (flags.ack) {
        const revBase = tcpBaseSeq.get(epB + '->' + epA);
        relAck = revBase !== undefined ? (rawAck - revBase) >>> 0 : rawAck;
      }
      tcpSeq = relSeq;
      tcpAck = relAck;

      const flagNames: string[] = [];
      if (flags.syn) flagNames.push('SYN');
      if (flags.ack) flagNames.push('ACK');
      if (flags.psh) flagNames.push('PSH');
      if (flags.fin) flagNames.push('FIN');
      if (flags.rst) flagNames.push('RST');
      if (flags.urg) flagNames.push('URG');
      const flagsStr = `[${flagNames.join(', ')}]`;

      // Expert TCP checks
      const dirKey = `${epA}->${epB}`;
      if (!tcpSeenSeqs.has(dirKey)) tcpSeenSeqs.set(dirKey, new Set());
      const seen = tcpSeenSeqs.get(dirKey)!;
      if (appLen > 0 && seen.has(rawSeq)) {
        addFieldVal(fieldsMap, 'tcp.analysis.retransmission', true);
        addFieldVal(fieldsMap, 'tcp.analysis.flags', true);
        pushExpert(
          'warn',
          'Sequence',
          `TCP Retransmission (Stream ${tcpStream}, Seq=${relSeq})`,
          `Segment ${relSeq} (${appLen} bytes) from ${epA} to ${epB} was retransmitted.`
        );
      } else if (appLen > 0) {
        seen.add(rawSeq);
      }

      if (flags.ack && appLen === 0 && !flags.syn && !flags.fin && !flags.rst) {
        const last = tcpLastAck.get(dirKey);
        if (last && last.ack === rawAck) {
          last.count++;
          if (last.count >= 2) {
            addFieldVal(fieldsMap, 'tcp.analysis.duplicate_ack', true);
            addFieldVal(fieldsMap, 'tcp.analysis.flags', true);
            pushExpert(
              'note',
              'Sequence',
              `TCP Dup ACK ${relAck}#${last.count - 1}`,
              `Duplicate ACK #${last.count - 1} for Ack=${relAck} on Stream ${tcpStream} indicates missing upstream segment.`
            );
          }
        } else {
          tcpLastAck.set(dirKey, { ack: rawAck, count: 1 });
        }
      }

      if (flags.rst) {
        addFieldVal(fieldsMap, 'tcp.analysis.flags', true);
        pushExpert(
          'warn',
          'Sequence',
          `TCP Reset (RST) on port ${srcPort === 80 || srcPort === 443 ? srcPort : dstPort}`,
          `Connection reset sent from ${epA} to ${epB}.`
        );
      }

      if (winSize === 0 && !flags.rst) {
        addFieldVal(fieldsMap, 'tcp.analysis.zero_window', true);
        addFieldVal(fieldsMap, 'tcp.analysis.flags', true);
        pushExpert(
          'warn',
          'Sequence',
          `TCP ZeroWindow from ${source}`,
          `Receiver ${source} advertised Window=0, halting sender transmission.`
        );
      }

      // Port scan detection (many distinct dst ports from same source with SYN only)
      if (flags.syn && !flags.ack) {
        if (!synScanTracker.has(source)) synScanTracker.set(source, new Set());
        const ports = synScanTracker.get(source)!;
        ports.add(dstPort);
        if (ports.size === 5) {
          pushExpert(
            'error',
            'Security',
            `TCP SYN port scan detected from ${source}`,
            `Host ${source} sent SYN probes to ${ports.size}+ distinct destination ports in rapid succession.`
          );
        }
      }

      addFieldVal(fieldsMap, 'tcp.srcport', srcPort);
      addFieldVal(fieldsMap, 'tcp.dstport', dstPort);
      addFieldVal(fieldsMap, 'tcp.port', srcPort);
      addFieldVal(fieldsMap, 'tcp.port', dstPort);
      addFieldVal(fieldsMap, 'tcp.stream', tcpStream);
      addFieldVal(fieldsMap, 'tcp.seq', relSeq);
      addFieldVal(fieldsMap, 'tcp.ack', relAck);
      addFieldVal(fieldsMap, 'tcp.len', appLen);
      addFieldVal(fieldsMap, 'tcp.window_size', winSize);
      addFieldVal(fieldsMap, 'tcp.flags.syn', flags.syn ? 1 : 0);
      addFieldVal(fieldsMap, 'tcp.flags.ack', flags.ack ? 1 : 0);
      addFieldVal(fieldsMap, 'tcp.flags.fin', flags.fin ? 1 : 0);
      addFieldVal(fieldsMap, 'tcp.flags.rst', flags.rst ? 1 : 0);
      addFieldVal(fieldsMap, 'tcp.flags.push', flags.psh ? 1 : 0);

      info = `${srcPort} → ${dstPort} ${flagsStr} Seq=${relSeq}${flags.ack ? ` Ack=${relAck}` : ''} Win=${winSize} Len=${appLen}`;

      layers.push({
        id: 'tcp',
        name: `Transmission Control Protocol, Src Port: ${srcPort}, Dst Port: ${dstPort}, Seq: ${relSeq}, Ack: ${relAck}, Len: ${appLen}`,
        byteStart: transportOffset,
        byteEnd: hdrEnd,
        fields: [
          { label: `Source Port: ${srcPort}`, filterKey: 'tcp.srcport', filterValue: srcPort, byteStart: transportOffset, byteEnd: transportOffset + 2 },
          { label: `Destination Port: ${dstPort}`, filterKey: 'tcp.dstport', filterValue: dstPort, byteStart: transportOffset + 2, byteEnd: transportOffset + 4 },
          { label: `Stream index: ${tcpStream}`, filterKey: 'tcp.stream', filterValue: tcpStream, byteStart: transportOffset, byteEnd: hdrEnd },
          { label: `Sequence Number (relative): ${relSeq} (raw: ${rawSeq})`, filterKey: 'tcp.seq', filterValue: relSeq, byteStart: transportOffset + 4, byteEnd: transportOffset + 8 },
          { label: `Acknowledgment Number (relative): ${relAck}`, filterKey: 'tcp.ack', filterValue: relAck, byteStart: transportOffset + 8, byteEnd: transportOffset + 12 },
          { label: `Header Length: ${dataOffset} bytes`, byteStart: transportOffset + 12, byteEnd: transportOffset + 13 },
          {
            label: `Flags: ${toHex(flagsByte, 2)} ${flagsStr}`,
            byteStart: transportOffset + 13,
            byteEnd: transportOffset + 14,
            children: [
              { label: `Acknowledgment (ACK): ${flags.ack ? 'Set' : 'Not set'}`, filterKey: 'tcp.flags.ack', filterValue: flags.ack ? 1 : 0, byteStart: transportOffset + 13, byteEnd: transportOffset + 14 },
              { label: `Push (PSH): ${flags.psh ? 'Set' : 'Not set'}`, filterKey: 'tcp.flags.push', filterValue: flags.psh ? 1 : 0, byteStart: transportOffset + 13, byteEnd: transportOffset + 14 },
              { label: `Reset (RST): ${flags.rst ? 'Set' : 'Not set'}`, filterKey: 'tcp.flags.rst', filterValue: flags.rst ? 1 : 0, byteStart: transportOffset + 13, byteEnd: transportOffset + 14, severity: flags.rst ? 'warn' : 'normal' },
              { label: `Syn (SYN): ${flags.syn ? 'Set' : 'Not set'}`, filterKey: 'tcp.flags.syn', filterValue: flags.syn ? 1 : 0, byteStart: transportOffset + 13, byteEnd: transportOffset + 14 },
              { label: `Fin (FIN): ${flags.fin ? 'Set' : 'Not set'}`, filterKey: 'tcp.flags.fin', filterValue: flags.fin ? 1 : 0, byteStart: transportOffset + 13, byteEnd: transportOffset + 14 },
            ],
          },
          { label: `Window: ${winSize}`, filterKey: 'tcp.window_size', filterValue: winSize, byteStart: transportOffset + 14, byteEnd: transportOffset + 16, severity: winSize === 0 ? 'warn' : 'normal' },
          { label: `Checksum: ${toHex(tcpCsum)}`, byteStart: transportOffset + 16, byteEnd: transportOffset + 18 },
        ],
      });

      // Application layer over TCP
      if (appLen > 0) {
        const httpRes = dissectHttp(raw, appStart, ipPayloadEnd, fieldsMap);
        if (httpRes) {
          protocols.push('http');
          protocol = 'HTTP';
          info = httpRes.info;
          layers.push(httpRes.layer);
          if (httpRes.hasCleartextAuth) {
            pushExpert(
              'error',
              'Security',
              'Cleartext authentication / credentials observed over HTTP',
              `Frame ${frameNumber} transmits sensitive authentication parameters in unencrypted HTTP payload.`
            );
          }
        } else {
          const tlsRes = dissectTls(raw, appStart, ipPayloadEnd, fieldsMap);
          if (tlsRes) {
            protocols.push('tls');
            protocol = 'TLS';
            info = tlsRes.info;
            layers.push(tlsRes.layer);
          } else if (srcPort === 22 || dstPort === 22) {
            protocols.push('ssh');
            protocol = 'SSH';
            const sshStr = decodeAscii(raw, appStart, Math.min(appStart + 40, ipPayloadEnd));
            info = sshStr.startsWith('SSH-') ? `Protocol: ${sshStr.trim()}` : `Encrypted SSH packet (len=${appLen})`;
            layers.push({
              id: 'raw',
              name: `SSH Protocol (${appLen} bytes)`,
              byteStart: appStart,
              byteEnd: ipPayloadEnd,
              fields: [{ label: `Payload: ${sshStr}`, byteStart: appStart, byteEnd: ipPayloadEnd }],
            });
          }
        }
      }
    }

    // UDP (17)
    if (nextProto === 17 && transportOffset + 8 <= ipPayloadEnd) {
      protocols.push('udp');
      protocol = 'UDP';
      srcPort = readUint16(raw, transportOffset, false);
      dstPort = readUint16(raw, transportOffset + 2, false);
      const udpLen = readUint16(raw, transportOffset + 4, false);
      const udpCsum = readUint16(raw, transportOffset + 6, false);

      const appStart = transportOffset + 8;
      const appLen = Math.max(0, ipPayloadEnd - appStart);
      udpPayloadOffset = appStart;
      udpPayloadLength = appLen;

      const epA = `${source}:${srcPort}`;
      const epB = `${destination}:${dstPort}`;
      const canonicalKey = epA < epB ? `${epA}<->${epB}` : `${epB}<->${epA}`;
      let streamEntry = udpStreamKeys.get(canonicalKey);
      if (!streamEntry) {
        streamEntry = { id: nextUdpStream++, clientKey: epA };
        udpStreamKeys.set(canonicalKey, streamEntry);
      }
      udpStream = streamEntry.id;

      addFieldVal(fieldsMap, 'udp.srcport', srcPort);
      addFieldVal(fieldsMap, 'udp.dstport', dstPort);
      addFieldVal(fieldsMap, 'udp.port', srcPort);
      addFieldVal(fieldsMap, 'udp.port', dstPort);
      addFieldVal(fieldsMap, 'udp.stream', udpStream);
      addFieldVal(fieldsMap, 'udp.length', udpLen);

      info = `${srcPort} → ${dstPort} Len=${appLen}`;

      layers.push({
        id: 'udp',
        name: `User Datagram Protocol, Src Port: ${srcPort}, Dst Port: ${dstPort}`,
        byteStart: transportOffset,
        byteEnd: appStart,
        fields: [
          { label: `Source Port: ${srcPort}`, filterKey: 'udp.srcport', filterValue: srcPort, byteStart: transportOffset, byteEnd: transportOffset + 2 },
          { label: `Destination Port: ${dstPort}`, filterKey: 'udp.dstport', filterValue: dstPort, byteStart: transportOffset + 2, byteEnd: transportOffset + 4 },
          { label: `Length: ${udpLen}`, filterKey: 'udp.length', filterValue: udpLen, byteStart: transportOffset + 4, byteEnd: transportOffset + 6 },
          { label: `Checksum: ${toHex(udpCsum)}`, byteStart: transportOffset + 6, byteEnd: transportOffset + 8 },
          { label: `Stream index: ${udpStream}`, filterKey: 'udp.stream', filterValue: udpStream, byteStart: transportOffset, byteEnd: appStart },
        ],
      });

      if ((srcPort === 53 || dstPort === 53) && appLen >= 12) {
        protocols.push('dns');
        protocol = 'DNS';
        const dnsRes = dissectDns(raw, appStart, ipPayloadEnd, fieldsMap);
        info = dnsRes.info;
        layers.push(dnsRes.layer);

        // Flag unusually long DNS subdomain queries (possible DNS tunneling)
        const qName = fieldsMap['dns.qry.name']?.[0];
        if (typeof qName === 'string' && qName.length > 42) {
          pushExpert(
            'warn',
            'Security',
            `Suspiciously long DNS query (${qName.length} chars)`,
            `Query "${qName}" exhibits high-entropy / oversized subdomain characteristics typical of DNS exfiltration.`
          );
        }
      }
    }

    if (expertNotes.length > 0 && !info.startsWith('[')) {
      const prefix = expertState.severity === 'error' ? '[Expert: Alert]' : expertState.severity === 'warn' ? '[Expert: Warning]' : '[Note]';
      if (expertNotes[0].includes('Retransmission')) info = `[TCP Retransmission] ${info}`;
      else if (expertNotes[0].includes('Dup ACK')) info = `[TCP Dup ACK] ${info}`;
      else if (expertNotes[0].includes('ZeroWindow')) info = `[TCP ZeroWindow] ${info}`;
      else if (expertState.severity === 'error') info = `${prefix} ${info}`;
    }

    packets.push({
      number: frameNumber,
      timestampSec: frame.timestampSec,
      relativeTime: relTime,
      length: frame.origLen,
      capturedLength: raw.length,
      raw,
      source,
      destination,
      srcPort,
      dstPort,
      protocol,
      protocols,
      info,
      layers,
      tcpStream,
      udpStream,
      tcpFlags,
      tcpSeq,
      tcpAck,
      tcpPayloadOffset,
      tcpPayloadLength,
      udpPayloadOffset,
      udpPayloadLength,
      expertSeverity: expertState.severity,
      expertNotes,
      fieldsMap,
    });
  });

  // Build reassembled TCP/UDP Streams
  const streams: StreamSummary[] = [];
  const tcpById = new Map<number, ParsedPacket[]>();
  packets.forEach((p) => {
    if (p.tcpStream !== undefined) {
      if (!tcpById.has(p.tcpStream)) tcpById.set(p.tcpStream, []);
      tcpById.get(p.tcpStream)!.push(p);
    }
  });

  tcpById.forEach((pkts, streamId) => {
    const first = pkts[0];
    const clientAddr = `${first.source}:${first.srcPort}`;
    const serverAddr = `${first.destination}:${first.dstPort}`;
    let clientBytes = 0;
    let serverBytes = 0;
    let topProto = 'TCP';
    const segments: StreamSegment[] = [];

    pkts.forEach((p) => {
      if (p.protocol !== 'TCP') topProto = p.protocol;
      if (p.tcpPayloadOffset !== undefined && p.tcpPayloadLength && p.tcpPayloadLength > 0) {
        const ep = `${p.source}:${p.srcPort}`;
        const direction = ep === clientAddr ? 'client' : 'server';
        if (direction === 'client') clientBytes += p.tcpPayloadLength;
        else serverBytes += p.tcpPayloadLength;
        segments.push({
          frameNumber: p.number,
          relativeTime: p.relativeTime,
          direction,
          source: ep,
          destination: `${p.destination}:${p.dstPort}`,
          data: p.raw.slice(p.tcpPayloadOffset, p.tcpPayloadOffset + p.tcpPayloadLength),
        });
      }
    });

    streams.push({
      id: streamId,
      transport: 'TCP',
      clientAddr,
      serverAddr,
      clientBytes,
      serverBytes,
      packetCount: pkts.length,
      protocol: topProto,
      segments,
    });
  });

  streams.sort((a, b) => a.id - b.id);
  const durationSec = packets.length > 1 ? packets[packets.length - 1].relativeTime : 0;

  return {
    id,
    title,
    fileName,
    linkType,
    packets,
    streams,
    findings,
    durationSec,
    totalBytes,
    isUploaded,
    scenario,
  };
}
