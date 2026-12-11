export type ExpertSeverity = 'chat' | 'note' | 'warn' | 'error';

export interface ProtocolField {
  label: string;
  filterKey?: string;
  filterValue?: string | number | boolean;
  byteStart: number;
  byteEnd: number;
  children?: ProtocolField[];
  severity?: 'normal' | 'note' | 'warn' | 'error';
}

export interface ProtocolLayer {
  id: string;
  name: string;
  byteStart: number;
  byteEnd: number;
  fields: ProtocolField[];
}

export interface ExpertFinding {
  frameNumber: number;
  severity: ExpertSeverity;
  group: 'Sequence' | 'Security' | 'Protocol' | 'Malformed';
  summary: string;
  detail: string;
}

export interface TcpFlags {
  syn: boolean;
  ack: boolean;
  fin: boolean;
  rst: boolean;
  psh: boolean;
  urg: boolean;
}

export interface ParsedPacket {
  number: number;
  timestampSec: number;
  relativeTime: number;
  length: number;
  capturedLength: number;
  raw: Uint8Array;
  source: string;
  destination: string;
  srcPort?: number;
  dstPort?: number;
  protocol: string;
  protocols: string[];
  info: string;
  layers: ProtocolLayer[];
  tcpStream?: number;
  udpStream?: number;
  tcpFlags?: TcpFlags;
  tcpSeq?: number;
  tcpAck?: number;
  tcpPayloadOffset?: number;
  tcpPayloadLength?: number;
  udpPayloadOffset?: number;
  udpPayloadLength?: number;
  expertSeverity: 'none' | 'note' | 'warn' | 'error';
  expertNotes: string[];
  fieldsMap: Record<string, (string | number | boolean)[]>;
}

export interface StreamSegment {
  frameNumber: number;
  relativeTime: number;
  direction: 'client' | 'server';
  source: string;
  destination: string;
  data: Uint8Array;
}

export interface StreamSummary {
  id: number;
  transport: 'TCP' | 'UDP';
  clientAddr: string;
  serverAddr: string;
  clientBytes: number;
  serverBytes: number;
  packetCount: number;
  protocol: string;
  segments: StreamSegment[];
}

export interface InvestigationTask {
  id: string;
  question: string;
  hintFilter: string;
  hintText: string;
  expectedAnswers: string[];
  placeholder: string;
}

export interface CaptureScenario {
  id: string;
  title: string;
  subtitle: string;
  category: 'Security Forensics' | 'Protocol Analysis' | 'Performance Diagnostics';
  difficulty: 'Foundational' | 'Intermediate' | 'Advanced';
  description: string;
  fileName: string;
  pcapBytes: Uint8Array;
  tasks: InvestigationTask[];
}

export interface CaptureData {
  id: string;
  title: string;
  fileName: string;
  linkType: number;
  packets: ParsedPacket[];
  streams: StreamSummary[];
  findings: ExpertFinding[];
  durationSec: number;
  totalBytes: number;
  isUploaded?: boolean;
  scenario?: CaptureScenario;
}
