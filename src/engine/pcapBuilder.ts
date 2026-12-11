// Utility to construct genuine binary PCAP packets (Ethernet II + IPv4/ARP + TCP/UDP/ICMP + DNS/HTTP/TLS)

function macToBytes(mac: string): number[] {
  return mac.split(':').map((h) => parseInt(h, 16));
}

function ipToBytes(ip: string): number[] {
  return ip.split('.').map((d) => parseInt(d, 10));
}

function u16(v: number): number[] {
  return [(v >> 8) & 0xff, v & 0xff];
}

function u32(v: number): number[] {
  return [(v >>> 24) & 0xff, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff];
}

function u32LE(v: number): number[] {
  return [v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff];
}

function u16LE(v: number): number[] {
  return [v & 0xff, (v >> 8) & 0xff];
}

function strBytes(s: string): number[] {
  const arr: number[] = [];
  for (let i = 0; i < s.length; i++) arr.push(s.charCodeAt(i) & 0xff);
  return arr;
}

function ipv4Checksum(hdr: number[]): number {
  let sum = 0;
  for (let i = 0; i < hdr.length; i += 2) {
    sum += (hdr[i] << 8) | (hdr[i + 1] ?? 0);
  }
  while (sum > 0xffff) sum = (sum & 0xffff) + (sum >>> 16);
  return ~sum & 0xffff;
}

export interface PcapPacketSpec {
  offsetSec: number;
  bytes: number[];
}

export function wrapEth(srcMac: string, dstMac: string, etherType: number, payload: number[]): number[] {
  return [...macToBytes(dstMac), ...macToBytes(srcMac), ...u16(etherType), ...payload];
}

export function buildArpFrame(params: {
  srcMac: string;
  dstMac: string;
  opcode: 1 | 2;
  senderMac: string;
  senderIp: string;
  targetMac: string;
  targetIp: string;
}): number[] {
  const arp = [
    ...u16(1), // Ethernet
    ...u16(0x0800), // IPv4
    6,
    4,
    ...u16(params.opcode),
    ...macToBytes(params.senderMac),
    ...ipToBytes(params.senderIp),
    ...macToBytes(params.targetMac),
    ...ipToBytes(params.targetIp),
  ];
  return wrapEth(params.srcMac, params.dstMac, 0x0806, arp);
}

export function buildIpv4Frame(params: {
  srcMac: string;
  dstMac: string;
  srcIp: string;
  dstIp: string;
  proto: number;
  ttl?: number;
  id?: number;
  payload: number[];
}): number[] {
  const totalLen = 20 + params.payload.length;
  const hdr = [
    0x45,
    0x00,
    ...u16(totalLen),
    ...u16(params.id ?? 0x1a2b),
    ...u16(0x4000),
    params.ttl ?? 64,
    params.proto,
    0x00,
    0x00,
    ...ipToBytes(params.srcIp),
    ...ipToBytes(params.dstIp),
  ];
  const csum = ipv4Checksum(hdr);
  hdr[10] = (csum >> 8) & 0xff;
  hdr[11] = csum & 0xff;
  return wrapEth(params.srcMac, params.dstMac, 0x0800, [...hdr, ...params.payload]);
}

export function buildIcmpEcho(params: {
  srcMac: string;
  dstMac: string;
  srcIp: string;
  dstIp: string;
  type: 8 | 0;
  id: number;
  seq: number;
  ttl?: number;
}): number[] {
  const payload = strBytes('abcdefghijklmnopqrstuvwabcdefghi');
  const icmp = [params.type, 0, 0, 0, ...u16(params.id), ...u16(params.seq), ...payload];
  const csum = ipv4Checksum(icmp);
  icmp[2] = (csum >> 8) & 0xff;
  icmp[3] = csum & 0xff;
  return buildIpv4Frame({
    srcMac: params.srcMac,
    dstMac: params.dstMac,
    srcIp: params.srcIp,
    dstIp: params.dstIp,
    proto: 1,
    ttl: params.ttl ?? 64,
    payload: icmp,
  });
}

export function buildTcpFrame(params: {
  srcMac: string;
  dstMac: string;
  srcIp: string;
  dstIp: string;
  srcPort: number;
  dstPort: number;
  seq: number;
  ack: number;
  flags: number; // FIN=1, SYN=2, RST=4, PSH=8, ACK=16
  window?: number;
  payload?: number[];
  ttl?: number;
}): number[] {
  const app = params.payload ?? [];
  const tcp = [
    ...u16(params.srcPort),
    ...u16(params.dstPort),
    ...u32(params.seq),
    ...u32(params.ack),
    0x50, // 20-byte header
    params.flags,
    ...u16(params.window ?? 64240),
    0x00,
    0x00, // checksum placeholder
    0x00,
    0x00,
    ...app,
  ];
  return buildIpv4Frame({
    srcMac: params.srcMac,
    dstMac: params.dstMac,
    srcIp: params.srcIp,
    dstIp: params.dstIp,
    proto: 6,
    ttl: params.ttl ?? 64,
    payload: tcp,
  });
}

export function buildUdpFrame(params: {
  srcMac: string;
  dstMac: string;
  srcIp: string;
  dstIp: string;
  srcPort: number;
  dstPort: number;
  payload: number[];
}): number[] {
  const udpLen = 8 + params.payload.length;
  const udp = [
    ...u16(params.srcPort),
    ...u16(params.dstPort),
    ...u16(udpLen),
    0x00,
    0x00,
    ...params.payload,
  ];
  return buildIpv4Frame({
    srcMac: params.srcMac,
    dstMac: params.dstMac,
    srcIp: params.srcIp,
    dstIp: params.dstIp,
    proto: 17,
    payload: udp,
  });
}

function encodeDnsName(name: string): number[] {
  const out: number[] = [];
  for (const label of name.split('.')) {
    out.push(label.length);
    out.push(...strBytes(label));
  }
  out.push(0);
  return out;
}

export function buildDnsQueryPayload(txId: number, qname: string, qtype = 1): number[] {
  return [
    ...u16(txId),
    ...u16(0x0100), // standard query, RD=1
    ...u16(1),
    ...u16(0),
    ...u16(0),
    ...u16(0),
    ...encodeDnsName(qname),
    ...u16(qtype),
    ...u16(1),
  ];
}

export function buildDnsResponsePayload(txId: number, qname: string, answerIp: string): number[] {
  const qbytes = encodeDnsName(qname);
  return [
    ...u16(txId),
    ...u16(0x8180), // response, RD=1, RA=1
    ...u16(1),
    ...u16(1),
    ...u16(0),
    ...u16(0),
    ...qbytes,
    ...u16(1),
    ...u16(1),
    0xc0,
    0x0c, // pointer to QNAME at offset 12
    ...u16(1), // A
    ...u16(1), // IN
    ...u32(120), // TTL
    ...u16(4),
    ...ipToBytes(answerIp),
  ];
}

export function buildTlsClientHello(sni: string): number[] {
  const sniBytes = strBytes(sni);
  const sniExt = [
    0x00, 0x00, // server_name extension
    ...u16(sniBytes.length + 5),
    ...u16(sniBytes.length + 3),
    0x00, // host_name
    ...u16(sniBytes.length),
    ...sniBytes,
  ];
  const random32 = new Array(32).fill(0x4a);
  const body = [
    0x03, 0x03, // TLS 1.2 legacy version
    ...random32,
    0x00, // session id len
    0x00, 0x04, // cipher suites len
    0x13, 0x01, // TLS_AES_128_GCM_SHA256
    0x13, 0x02, // TLS_AES_256_GCM_SHA384
    0x01, 0x00, // compression null
    ...u16(sniExt.length),
    ...sniExt,
  ];
  const handshake = [0x01, 0x00, ...u16(body.length), ...body];
  return [0x16, 0x03, 0x01, ...u16(handshake.length), ...handshake];
}

export function buildTlsServerHello(): number[] {
  const random32 = new Array(32).fill(0x7b);
  const body = [
    0x03, 0x03,
    ...random32,
    0x00,
    0x13, 0x01, // selected cipher
    0x00,
    0x00, 0x00,
  ];
  const handshake = [0x02, 0x00, ...u16(body.length), ...body];
  return [0x16, 0x03, 0x03, ...u16(handshake.length), ...handshake];
}

export function buildTlsAppData(len: number): number[] {
  const payload = new Array(len).fill(0xae);
  return [0x17, 0x03, 0x03, ...u16(len), ...payload];
}

export function buildHttpBytes(text: string): number[] {
  return strBytes(text);
}

export function serializePcap(baseEpochSec: number, packets: PcapPacketSpec[]): Uint8Array {
  // Standard libpcap little-endian global header (24 bytes)
  const globalHeader = [
    ...u32LE(0xa1b2c3d4),
    ...u16LE(2),
    ...u16LE(4),
    ...u32LE(0),
    ...u32LE(0),
    ...u32LE(65535),
    ...u32LE(1), // LINKTYPE_ETHERNET
  ];

  const chunks: number[] = [...globalHeader];
  for (const pkt of packets) {
    const abs = baseEpochSec + pkt.offsetSec;
    const sec = Math.floor(abs);
    const usec = Math.floor((abs - sec) * 1e6);
    const len = pkt.bytes.length;
    chunks.push(
      ...u32LE(sec),
      ...u32LE(usec),
      ...u32LE(len),
      ...u32LE(len),
      ...pkt.bytes
    );
  }

  return new Uint8Array(chunks);
}
