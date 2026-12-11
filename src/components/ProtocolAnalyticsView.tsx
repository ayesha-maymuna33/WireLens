import React, { useMemo } from 'react';
import { AlertCircle, AlertTriangle, Info } from 'lucide-react';
import { CaptureData } from '../types/packet';

interface ProtocolAnalyticsViewProps {
  capture: CaptureData;
  onJumpToFrame: (frameNumber: number) => void;
  onApplyFilter: (expr: string) => void;
}

export const ProtocolAnalyticsView: React.FC<ProtocolAnalyticsViewProps> = ({
  capture,
  onJumpToFrame,
  onApplyFilter,
}) => {
  const protocolBreakdown = useMemo(() => {
    const counts = new Map<string, { packets: number; bytes: number }>();
    for (const pkt of capture.packets) {
      const entry = counts.get(pkt.protocol) ?? { packets: 0, bytes: 0 };
      entry.packets += 1;
      entry.bytes += pkt.length;
      counts.set(pkt.protocol, entry);
    }
    return Array.from(counts.entries())
      .map(([protocol, stats]) => ({
        protocol,
        packets: stats.packets,
        bytes: stats.bytes,
        pctPackets: (stats.packets / Math.max(1, capture.packets.length)) * 100,
        pctBytes: (stats.bytes / Math.max(1, capture.totalBytes)) * 100,
      }))
      .sort((a, b) => b.packets - a.packets);
  }, [capture]);

  const conversations = useMemo(() => {
    const map = new Map<
      string,
      { epA: string; epB: string; packetsAtoB: number; packetsBtoA: number; bytes: number; protocols: Set<string> }
    >();
    for (const pkt of capture.packets) {
      const a = pkt.source;
      const b = pkt.destination;
      const key = a < b ? `${a}<->${b}` : `${b}<->${a}`;
      let conv = map.get(key);
      if (!conv) {
        conv = {
          epA: a < b ? a : b,
          epB: a < b ? b : a,
          packetsAtoB: 0,
          packetsBtoA: 0,
          bytes: 0,
          protocols: new Set(),
        };
        map.set(key, conv);
      }
      if (a === conv.epA) conv.packetsAtoB += 1;
      else conv.packetsBtoA += 1;
      conv.bytes += pkt.length;
      conv.protocols.add(pkt.protocol);
    }
    return Array.from(map.values()).sort(
      (x, y) => y.packetsAtoB + y.packetsBtoA - (x.packetsAtoB + x.packetsBtoA)
    );
  }, [capture]);

  const avgSize = capture.packets.length > 0 ? Math.round(capture.totalBytes / capture.packets.length) : 0;

  return (
    <div className="h-full overflow-y-auto p-6 bg-slate-50 dark:bg-slate-950">
      <div className="max-w-6xl mx-auto space-y-6">
        {/* KPI Summary Strip */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4">
            <div className="text-xs font-medium text-slate-500 dark:text-slate-400">Total Packets</div>
            <div className="mt-1 text-2xl font-bold font-display text-slate-900 dark:text-slate-100 tabular-nums">
              {capture.packets.length}
            </div>
            <div className="mt-1 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
              Avg {avgSize} bytes/frame
            </div>
          </div>

          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4">
            <div className="text-xs font-medium text-slate-500 dark:text-slate-400">Capture Volume</div>
            <div className="mt-1 text-2xl font-bold font-display text-slate-900 dark:text-slate-100 tabular-nums">
              {(capture.totalBytes / 1024).toFixed(2)} KB
            </div>
            <div className="mt-1 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
              {capture.totalBytes.toLocaleString()} bytes on wire
            </div>
          </div>

          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4">
            <div className="text-xs font-medium text-slate-500 dark:text-slate-400">Capture Duration</div>
            <div className="mt-1 text-2xl font-bold font-display text-slate-900 dark:text-slate-100 tabular-nums">
              {capture.durationSec.toFixed(3)}s
            </div>
            <div className="mt-1 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
              {capture.streams.length} TCP {capture.streams.length === 1 ? 'stream' : 'streams'}
            </div>
          </div>

          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4">
            <div className="text-xs font-medium text-slate-500 dark:text-slate-400">Expert Findings</div>
            <div className="mt-1 text-2xl font-bold font-display text-slate-900 dark:text-slate-100 tabular-nums">
              {capture.findings.length}
            </div>
            <div className="mt-1 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
              {capture.findings.filter((f) => f.severity === 'error').length} alerts ·{' '}
              {capture.findings.filter((f) => f.severity === 'warn').length} warnings
            </div>
          </div>
        </div>

        {/* Expert Information & Security Findings */}
        <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
            <div>
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Wireshark Expert Information & Anomalies
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Automated sequence, protocol, and security diagnostics. Click any finding to jump to the frame.
              </p>
            </div>
          </div>

          {capture.findings.length === 0 ? (
            <div className="p-6 text-xs text-slate-500 dark:text-slate-400">
              No sequence anomalies, retransmissions, or cleartext credential alerts were detected in this capture.
            </div>
          ) : (
            <div className="divide-y divide-slate-100 dark:divide-slate-800">
              {capture.findings.map((f, idx) => (
                <button
                  key={`${f.frameNumber}-${idx}`}
                  type="button"
                  onClick={() => onJumpToFrame(f.frameNumber)}
                  className="w-full text-left px-5 py-3 hover:bg-slate-50 dark:hover:bg-slate-800/60 transition-colors flex items-start justify-between gap-4 cursor-pointer"
                >
                  <div className="flex items-start gap-3">
                    {f.severity === 'error' ? (
                      <AlertCircle className="w-4 h-4 text-rose-600 dark:text-rose-400 shrink-0 mt-0.5" aria-hidden="true" />
                    ) : f.severity === 'warn' ? (
                      <AlertTriangle className="w-4 h-4 text-amber-600 dark:text-amber-400 shrink-0 mt-0.5" aria-hidden="true" />
                    ) : (
                      <Info className="w-4 h-4 text-blue-600 dark:text-blue-400 shrink-0 mt-0.5" aria-hidden="true" />
                    )}
                    <div>
                      <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                        <span
                          className={
                            f.severity === 'error'
                              ? 'text-rose-600 dark:text-rose-400'
                              : f.severity === 'warn'
                              ? 'text-amber-600 dark:text-amber-400'
                              : 'text-blue-600 dark:text-blue-400'
                          }
                        >
                          {f.severity === 'error' ? 'Alert' : f.severity === 'warn' ? 'Warning' : 'Note'}
                        </span>
                        <span className="mx-1.5 text-slate-400" aria-hidden="true">·</span>
                        <span>{f.group}</span>
                        <span className="mx-1.5 text-slate-400" aria-hidden="true">·</span>
                        <span>{f.summary}</span>
                      </div>
                      <p className="text-xs text-slate-600 dark:text-slate-400 mt-0.5">{f.detail}</p>
                    </div>
                  </div>
                  <span className="text-xs font-mono font-medium text-blue-600 dark:text-blue-400 shrink-0 tabular-nums">
                    Frame #{f.frameNumber}
                  </span>
                </button>
              ))}
            </div>
          )}
        </section>

        {/* Two-column Analytics: Protocol Hierarchy + Conversations */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          {/* Protocol Hierarchy */}
          <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
            <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Protocol Hierarchy Breakdown
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Click a protocol row to filter the Packet Inspector.
              </p>
            </div>
            <div className="p-5 space-y-3.5">
              {protocolBreakdown.map((item) => (
                <button
                  key={item.protocol}
                  type="button"
                  onClick={() => onApplyFilter(item.protocol.toLowerCase())}
                  className="w-full text-left group cursor-pointer"
                >
                  <div className="flex items-center justify-between text-xs mb-1">
                    <span className="font-mono font-semibold text-slate-800 dark:text-slate-200 group-hover:text-blue-600 dark:group-hover:text-blue-400">
                      {item.protocol}
                    </span>
                    <span className="text-slate-500 dark:text-slate-400 tabular-nums">
                      {item.packets} pkts ({item.pctPackets.toFixed(1)}%) · {item.bytes} B
                    </span>
                  </div>
                  <div className="h-2 w-full rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden">
                    <div
                      className="h-full bg-blue-600 dark:bg-blue-500 rounded-full transition-all"
                      style={{ width: `${Math.max(4, item.pctPackets)}%` }}
                    />
                  </div>
                </button>
              ))}
            </div>
          </section>

          {/* Conversations Matrix */}
          <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
            <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Endpoint Conversations
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Click any conversation pair to filter traffic between those hosts.
              </p>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead className="bg-slate-50 dark:bg-slate-800/70 border-b border-slate-200 dark:border-slate-800 text-[11px] font-semibold text-slate-600 dark:text-slate-300">
                  <tr>
                    <th className="py-2.5 px-4">Address A</th>
                    <th className="py-2.5 px-4">Address B</th>
                    <th className="py-2.5 px-3 text-right">Packets</th>
                    <th className="py-2.5 px-4 text-right">Bytes</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800 font-mono text-xs tabular-nums">
                  {conversations.map((conv) => {
                    const totalPkts = conv.packetsAtoB + conv.packetsBtoA;
                    const isIpPair =
                      /^\d+\.\d+\.\d+\.\d+$/.test(conv.epA) &&
                      /^\d+\.\d+\.\d+\.\d+$/.test(conv.epB);
                    return (
                      <tr
                        key={`${conv.epA}-${conv.epB}`}
                        onClick={() => {
                          if (isIpPair) {
                            onApplyFilter(`ip.addr == ${conv.epA} && ip.addr == ${conv.epB}`);
                          }
                        }}
                        className="h-9 hover:bg-slate-50 dark:hover:bg-slate-800/60 cursor-pointer text-slate-800 dark:text-slate-200"
                      >
                        <td className="px-4 truncate max-w-[140px]">{conv.epA}</td>
                        <td className="px-4 truncate max-w-[140px]">{conv.epB}</td>
                        <td className="px-3 text-right">{totalPkts}</td>
                        <td className="px-4 text-right">{conv.bytes}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      </div>
    </div>
  );
};
