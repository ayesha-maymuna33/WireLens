import React, { useMemo, useState } from 'react';
import { ArrowRight, Copy, Filter, Waypoints } from 'lucide-react';
import { CaptureData } from '../types/packet';

interface FollowStreamViewProps {
  capture: CaptureData;
  selectedStreamId: number | null;
  onSelectStreamId: (id: number) => void;
  onInspectStreamPackets: (streamId: number) => void;
}

function formatPayload(bytes: Uint8Array, mode: 'ascii' | 'hex'): string {
  if (mode === 'hex') {
    const lines: string[] = [];
    for (let i = 0; i < bytes.length; i += 16) {
      const slice = bytes.slice(i, i + 16);
      const offset = i.toString(16).padStart(4, '0');
      const hex = Array.from(slice)
        .map((b) => b.toString(16).padStart(2, '0'))
        .join(' ')
        .padEnd(47, ' ');
      const ascii = Array.from(slice)
        .map((b) => (b >= 32 && b <= 126 ? String.fromCharCode(b) : '.'))
        .join('');
      lines.push(`${offset}   ${hex}   ${ascii}`);
    }
    return lines.join('\n');
  }

  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    if (b === 10 || b === 13 || b === 9 || (b >= 32 && b <= 126)) {
      out += String.fromCharCode(b);
    } else {
      out += '.';
    }
  }
  return out;
}

export const FollowStreamView: React.FC<FollowStreamViewProps> = ({
  capture,
  selectedStreamId,
  onSelectStreamId,
  onInspectStreamPackets,
}) => {
  const [viewMode, setViewMode] = useState<'ascii' | 'hex'>('ascii');
  const [directionFilter, setDirectionFilter] = useState<'both' | 'client' | 'server'>('both');
  const [copied, setCopied] = useState(false);

  const activeStream = useMemo(() => {
    if (capture.streams.length === 0) return null;
    if (selectedStreamId !== null) {
      const found = capture.streams.find((s) => s.id === selectedStreamId);
      if (found) return found;
    }
    return capture.streams[0];
  }, [capture.streams, selectedStreamId]);

  const visibleSegments = useMemo(() => {
    if (!activeStream) return [];
    return activeStream.segments.filter(
      (seg) => directionFilter === 'both' || seg.direction === directionFilter
    );
  }, [activeStream, directionFilter]);

  const handleCopyAll = () => {
    if (!visibleSegments.length) return;
    const text = visibleSegments
      .map((s) => formatPayload(s.data, viewMode))
      .join('\n');
    navigator.clipboard.writeText(text);
    setCopied(true);
    setTimeout(() => setCopied(false), 1600);
  };

  if (capture.streams.length === 0) {
    return (
      <div className="h-full flex flex-col items-center justify-center p-10 text-center">
        <Waypoints className="w-8 h-8 text-slate-400 mb-3" />
        <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
          No TCP streams found in this capture
        </h2>
        <p className="text-xs text-slate-500 dark:text-slate-400 mt-1 max-w-md">
          This capture contains link-layer or connectionless traffic (such as ARP or ICMP). Select a TCP/HTTP/TLS capture to reassemble streams.
        </p>
      </div>
    );
  }

  return (
    <div className="h-full flex flex-col min-h-0">
      {/* Header Toolbar */}
      <div className="shrink-0 px-6 py-4 border-b border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-4">
          <div>
            <label htmlFor="stream-select" className="block text-[11px] font-medium text-slate-500 dark:text-slate-400 mb-1">
              TCP Stream
            </label>
            <select
              id="stream-select"
              value={activeStream?.id ?? 0}
              onChange={(e) => onSelectStreamId(Number(e.target.value))}
              className="px-3 py-1.5 text-xs font-mono rounded-md border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-600"
            >
              {capture.streams.map((s) => (
                <option key={s.id} value={s.id}>
                  Stream #{s.id} ({s.protocol}) · {s.clientAddr} ↔ {s.serverAddr}
                </option>
              ))}
            </select>
          </div>

          {activeStream && (
            <div className="text-xs text-slate-500 dark:text-slate-400 tabular-nums pt-4">
              <span>{activeStream.packetCount} packets</span>
              <span className="mx-1.5" aria-hidden="true">·</span>
              <span>Client sent {activeStream.clientBytes} B</span>
              <span className="mx-1.5" aria-hidden="true">·</span>
              <span>Server sent {activeStream.serverBytes} B</span>
            </div>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          {/* Direction Filter */}
          <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-md">
            {(['both', 'client', 'server'] as const).map((dir) => (
              <button
                key={dir}
                type="button"
                onClick={() => setDirectionFilter(dir)}
                className={`px-2.5 py-1 text-xs font-medium rounded transition-colors cursor-pointer whitespace-nowrap ${
                  directionFilter === dir
                    ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                {dir === 'both' ? 'Entire Conversation' : dir === 'client' ? 'Client → Server' : 'Server → Client'}
              </button>
            ))}
          </div>

          {/* Format Toggle */}
          <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-md">
            {(['ascii', 'hex'] as const).map((mode) => (
              <button
                key={mode}
                type="button"
                onClick={() => setViewMode(mode)}
                className={`px-2.5 py-1 text-xs font-medium rounded transition-colors cursor-pointer uppercase whitespace-nowrap ${
                  viewMode === mode
                    ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                {mode}
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={handleCopyAll}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium border border-slate-200 dark:border-slate-700 rounded-md text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer whitespace-nowrap"
          >
            <Copy className="w-3.5 h-3.5" aria-hidden="true" />
            <span>{copied ? 'Copied' : 'Copy Stream'}</span>
          </button>

          {activeStream && (
            <button
              type="button"
              onClick={() => onInspectStreamPackets(activeStream.id)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 rounded-md hover:bg-slate-800 dark:hover:bg-white cursor-pointer whitespace-nowrap"
            >
              <Filter className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Filter tcp.stream == {activeStream.id}</span>
            </button>
          )}
        </div>
      </div>

      {/* Reassembled Transcript */}
      <div className="flex-1 overflow-y-auto p-6 bg-slate-50 dark:bg-slate-950">
        {visibleSegments.length === 0 ? (
          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-8 text-center">
            <p className="text-sm font-medium text-slate-700 dark:text-slate-200">
              No application-layer payload bytes in this stream direction
            </p>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
              This TCP stream only exchanged control flags (SYN, ACK, RST) without carrying application payload.
            </p>
          </div>
        ) : (
          <div className="max-w-5xl mx-auto space-y-4">
            {visibleSegments.map((seg, idx) => {
              const isClient = seg.direction === 'client';
              return (
                <div
                  key={`${seg.frameNumber}-${idx}`}
                  className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden"
                >
                  <div className="px-4 py-2 border-b border-slate-100 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-900 flex items-center justify-between gap-4 text-xs">
                    <div className="flex items-center gap-2 font-medium">
                      <span
                        className={
                          isClient
                            ? 'text-rose-700 dark:text-rose-400'
                            : 'text-blue-700 dark:text-blue-400'
                        }
                      >
                        {isClient ? 'Client → Server' : 'Server → Client'}
                      </span>
                      <span className="text-slate-400" aria-hidden="true">·</span>
                      <span className="font-mono text-slate-600 dark:text-slate-300 inline-flex items-center gap-1.5">
                        <span>{seg.source}</span>
                        <ArrowRight className="w-3 h-3 text-slate-400" aria-hidden="true" />
                        <span>{seg.destination}</span>
                      </span>
                    </div>
                    <div className="text-slate-500 dark:text-slate-400 font-mono tabular-nums">
                      Frame #{seg.frameNumber} · {seg.data.length} B · {seg.relativeTime.toFixed(4)}s
                    </div>
                  </div>
                  <pre
                    className={`p-4 text-xs font-mono whitespace-pre-wrap break-all overflow-x-auto leading-relaxed ${
                      isClient
                        ? 'text-rose-900 dark:text-rose-200'
                        : 'text-blue-900 dark:text-blue-200'
                    }`}
                  >
                    {formatPayload(seg.data, viewMode)}
                  </pre>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
};
