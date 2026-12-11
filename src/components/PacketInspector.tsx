import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Bookmark,
  ChevronDown,
  ChevronRight,
  Copy,
  Filter,
  Search,
  SlidersHorizontal,
  Waypoints,
  X,
} from 'lucide-react';
import { compileDisplayFilter, KNOWN_DISPLAY_FILTERS } from '../engine/displayFilter';
import { CaptureData, ParsedPacket, ProtocolField } from '../types/packet';

interface PacketInspectorProps {
  capture: CaptureData;
  filterText: string;
  onFilterTextChange: (val: string) => void;
  selectedFrameNumber: number | null;
  onSelectFrame: (frameNumber: number) => void;
  flaggedFrames: Set<number>;
  onToggleFlag: (frameNumber: number) => void;
  onFollowStream: (streamId: number) => void;
}

function getProtocolRowStyle(pkt: ParsedPacket, isSelected: boolean): string {
  if (isSelected) {
    return 'bg-blue-600 text-white dark:bg-blue-600 dark:text-white';
  }
  if (pkt.expertSeverity === 'error' || pkt.tcpFlags?.rst) {
    return 'bg-rose-50/75 dark:bg-rose-950/35 hover:bg-rose-100/75 dark:hover:bg-rose-950/55 text-slate-900 dark:text-slate-100';
  }
  if (pkt.expertSeverity === 'warn') {
    return 'bg-amber-50/75 dark:bg-amber-950/30 hover:bg-amber-100/75 dark:hover:bg-amber-950/50 text-slate-900 dark:text-slate-100';
  }
  switch (pkt.protocol) {
    case 'HTTP':
      return 'bg-emerald-50/60 dark:bg-emerald-950/25 hover:bg-emerald-100/60 dark:hover:bg-emerald-950/45 text-slate-900 dark:text-slate-100';
    case 'DNS':
      return 'bg-teal-50/60 dark:bg-teal-950/25 hover:bg-teal-100/60 dark:hover:bg-teal-950/45 text-slate-900 dark:text-slate-100';
    case 'TLS':
      return 'bg-indigo-50/60 dark:bg-indigo-950/25 hover:bg-indigo-100/60 dark:hover:bg-indigo-950/45 text-slate-900 dark:text-slate-100';
    case 'ARP':
    case 'ICMP':
      return 'bg-amber-50/50 dark:bg-amber-950/20 hover:bg-amber-100/60 dark:hover:bg-amber-950/40 text-slate-900 dark:text-slate-100';
    default:
      return 'bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800/60 text-slate-900 dark:text-slate-100';
  }
}

export const PacketInspector: React.FC<PacketInspectorProps> = ({
  capture,
  filterText,
  onFilterTextChange,
  selectedFrameNumber,
  onSelectFrame,
  flaggedFrames,
  onToggleFlag,
  onFollowStream,
}) => {
  const [draftFilter, setDraftFilter] = useState(filterText);
  const [onlyFlagged, setOnlyFlagged] = useState(false);
  const [showSuggestions, setShowSuggestions] = useState(false);
  const [expandedLayers, setExpandedLayers] = useState<Set<string>>(
    new Set(['frame', 'ipv4', 'tcp', 'udp', 'http', 'dns', 'tls', 'arp', 'icmp'])
  );
  const [expandedFields, setExpandedFields] = useState<Set<string>>(new Set());
  const [highlightRange, setHighlightRange] = useState<[number, number] | null>(null);
  const [copiedNotice, setCopiedNotice] = useState<string | null>(null);

  useEffect(() => {
    setDraftFilter(filterText);
  }, [filterText]);

  const draftCheck = useMemo(() => compileDisplayFilter(draftFilter), [draftFilter]);
  const activeCompiled = useMemo(() => compileDisplayFilter(filterText), [filterText]);

  const filteredPackets = useMemo(() => {
    return capture.packets.filter((pkt) => {
      if (onlyFlagged && !flaggedFrames.has(pkt.number)) return false;
      if (!activeCompiled.valid) return true;
      return activeCompiled.predicate(pkt);
    });
  }, [capture.packets, activeCompiled, onlyFlagged, flaggedFrames]);

  const selectedPacket = useMemo(() => {
    if (selectedFrameNumber !== null) {
      const found = filteredPackets.find((p) => p.number === selectedFrameNumber);
      if (found) return found;
    }
    return filteredPackets[0] ?? null;
  }, [filteredPackets, selectedFrameNumber]);

  // Reset byte highlight when switching frames
  useEffect(() => {
    setHighlightRange(null);
  }, [selectedPacket?.number]);

  const matchingSuggestions = useMemo(() => {
    const q = draftFilter.trim().toLowerCase();
    if (!q) return KNOWN_DISPLAY_FILTERS.slice(0, 6);
    return KNOWN_DISPLAY_FILTERS.filter(
      (f) => f.expr.toLowerCase().includes(q) || f.desc.toLowerCase().includes(q)
    ).slice(0, 6);
  }, [draftFilter]);

  const applyFilter = (expr?: string) => {
    const target = expr !== undefined ? expr : draftFilter;
    setDraftFilter(target);
    onFilterTextChange(target);
    setShowSuggestions(false);
  };

  const toggleLayer = (layerId: string) => {
    setExpandedLayers((prev) => {
      const next = new Set(prev);
      if (next.has(layerId)) next.delete(layerId);
      else next.add(layerId);
      return next;
    });
  };

  const toggleFieldNode = (key: string) => {
    setExpandedFields((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  };

  const handleTableKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    if (filteredPackets.length === 0) return;
    const currentIdx = selectedPacket
      ? filteredPackets.findIndex((p) => p.number === selectedPacket.number)
      : 0;
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      const next = filteredPackets[Math.min(filteredPackets.length - 1, currentIdx + 1)];
      if (next) onSelectFrame(next.number);
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      const prev = filteredPackets[Math.max(0, currentIdx - 1)];
      if (prev) onSelectFrame(prev.number);
    }
  };

  const copyPacketBytes = (mode: 'hex' | 'ascii') => {
    if (!selectedPacket) return;
    const raw = selectedPacket.raw;
    const text =
      mode === 'hex'
        ? Array.from(raw)
            .map((b) => b.toString(16).padStart(2, '0'))
            .join(' ')
        : Array.from(raw)
            .map((b) => (b >= 32 && b <= 126 ? String.fromCharCode(b) : '.'))
            .join('');
    navigator.clipboard.writeText(text);
    setCopiedNotice(mode === 'hex' ? 'Hex copied' : 'ASCII copied');
    setTimeout(() => setCopiedNotice(null), 1600);
  };

  const hexRows = useMemo(() => {
    if (!selectedPacket) return [];
    const rows: { offset: number; bytes: number[] }[] = [];
    const raw = selectedPacket.raw;
    for (let i = 0; i < raw.length; i += 16) {
      rows.push({
        offset: i,
        bytes: Array.from(raw.slice(i, i + 16)),
      });
    }
    return rows;
  }, [selectedPacket]);

  const renderField = (field: ProtocolField, keyPath: string, depth = 0) => {
    const hasChildren = field.children && field.children.length > 0;
    const isExpanded = expandedFields.has(keyPath);
    const isSelected =
      highlightRange !== null &&
      highlightRange[0] === field.byteStart &&
      highlightRange[1] === field.byteEnd;

    return (
      <div key={keyPath}>
        <div
          className={`group flex items-center justify-between gap-2 py-1 pr-2 rounded text-xs font-mono cursor-pointer transition-colors ${
            isSelected
              ? 'bg-blue-600/15 text-blue-700 dark:bg-blue-500/25 dark:text-blue-200'
              : 'hover:bg-slate-100 dark:hover:bg-slate-800/70 text-slate-700 dark:text-slate-300'
          }`}
          style={{ paddingLeft: `${depth * 16 + 12}px` }}
          onClick={() => {
            setHighlightRange([field.byteStart, field.byteEnd]);
            if (hasChildren) toggleFieldNode(keyPath);
          }}
        >
          <div className="flex items-center gap-1.5 min-w-0">
            {hasChildren ? (
              isExpanded ? (
                <ChevronDown className="w-3.5 h-3.5 shrink-0 text-slate-400" />
              ) : (
                <ChevronRight className="w-3.5 h-3.5 shrink-0 text-slate-400" />
              )
            ) : (
              <span className="w-3.5 shrink-0" />
            )}
            <span
              className={`truncate ${
                field.severity === 'warn'
                  ? 'text-amber-700 dark:text-amber-300 font-medium'
                  : field.severity === 'error'
                  ? 'text-rose-700 dark:text-rose-300 font-medium'
                  : ''
              }`}
            >
              {field.label}
            </span>
          </div>

          {field.filterKey && field.filterValue !== undefined && (
            <button
              type="button"
              onClick={(e) => {
                e.stopPropagation();
                const val =
                  typeof field.filterValue === 'string' && !/^\d+$/.test(field.filterValue)
                    ? `"${field.filterValue}"`
                    : String(field.filterValue);
                applyFilter(`${field.filterKey} == ${val}`);
              }}
              title={`Apply filter: ${field.filterKey} == ${field.filterValue}`}
              className="opacity-0 group-hover:opacity-100 text-[11px] font-sans font-medium text-blue-600 dark:text-blue-400 hover:underline shrink-0 cursor-pointer"
            >
              Filter
            </button>
          )}
        </div>
        {hasChildren &&
          isExpanded &&
          field.children!.map((child, idx) => renderField(child, `${keyPath}.${idx}`, depth + 1))}
      </div>
    );
  };

  return (
    <div className="flex flex-col h-full min-h-0">
      {/* Wireshark Display Filter Bar */}
      <div className="shrink-0 px-5 py-3 border-b border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
        <div className="flex flex-wrap items-center gap-3">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              applyFilter();
            }}
            className="relative flex-1 min-w-[280px]"
          >
            <div
              className={`flex items-center gap-2 px-3 py-1.5 rounded-md border transition-colors ${
                draftFilter.trim() === ''
                  ? 'border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950'
                  : draftCheck.valid
                  ? 'border-emerald-500/70 dark:border-emerald-500/60 bg-emerald-50/40 dark:bg-emerald-950/20'
                  : 'border-rose-500 bg-rose-50/50 dark:bg-rose-950/25'
              }`}
            >
              <Filter className="w-3.5 h-3.5 text-slate-400 shrink-0" aria-hidden="true" />
              <input
                type="text"
                value={draftFilter}
                onChange={(e) => {
                  setDraftFilter(e.target.value);
                  setShowSuggestions(true);
                }}
                onFocus={() => setShowSuggestions(true)}
                onBlur={() => setTimeout(() => setShowSuggestions(false), 160)}
                placeholder='Apply a Wireshark display filter (e.g. http.request || dns.qry.name contains "auth")'
                className="w-full bg-transparent text-xs font-mono text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none"
                aria-label="Wireshark display filter"
              />
              {draftFilter && (
                <button
                  type="button"
                  onClick={() => applyFilter('')}
                  className="text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 cursor-pointer"
                  aria-label="Clear filter"
                >
                  <X className="w-3.5 h-3.5" />
                </button>
              )}
            </div>

            {showSuggestions && matchingSuggestions.length > 0 && (
              <div className="absolute left-0 right-0 top-full mt-1 z-30 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 shadow-lg py-1">
                {matchingSuggestions.map((item) => (
                  <button
                    key={item.expr}
                    type="button"
                    onMouseDown={() => applyFilter(item.expr)}
                    className="w-full px-3 py-1.5 text-left flex items-center justify-between gap-4 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                  >
                    <span className="text-xs font-mono text-blue-600 dark:text-blue-400 truncate">
                      {item.expr}
                    </span>
                    <span className="text-xs text-slate-500 dark:text-slate-400 shrink-0">
                      {item.desc}
                    </span>
                  </button>
                ))}
              </div>
            )}
          </form>

          <button
            type="button"
            onClick={() => applyFilter()}
            disabled={!draftCheck.valid}
            className="px-3.5 py-1.5 text-xs font-medium rounded-md bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 hover:bg-slate-800 dark:hover:bg-white disabled:opacity-40 transition-colors cursor-pointer whitespace-nowrap shrink-0"
          >
            Apply
          </button>

          <button
            type="button"
            onClick={() => setOnlyFlagged((v) => !v)}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
              onlyFlagged
                ? 'border-amber-400 bg-amber-50 text-amber-800 dark:border-amber-600 dark:bg-amber-950/40 dark:text-amber-300'
                : 'border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
            }`}
          >
            <Bookmark className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Flagged ({flaggedFrames.size})</span>
          </button>

          <div className="text-xs text-slate-500 dark:text-slate-400 tabular-nums whitespace-nowrap shrink-0">
            Showing {filteredPackets.length} of {capture.packets.length} packets
          </div>
        </div>

        {!draftCheck.valid && draftFilter.trim() !== '' && (
          <div className="mt-1.5 text-xs text-rose-600 dark:text-rose-400 font-medium">
            Filter syntax error: {draftCheck.error}
          </div>
        )}
      </div>

      {/* 3-Pane Split Layout */}
      <div className="flex-1 min-h-0 flex flex-col">
        {/* Pane 1: Packet List Table */}
        <div
          tabIndex={0}
          onKeyDown={handleTableKeyDown}
          className="h-[46%] min-h-[200px] border-b border-slate-200 dark:border-slate-800 overflow-auto focus:outline-none"
        >
          {filteredPackets.length === 0 ? (
            <div className="h-full flex flex-col items-center justify-center p-8 text-center">
              <Search className="w-6 h-6 text-slate-400 mb-2" />
              <p className="text-sm font-medium text-slate-700 dark:text-slate-200">
                No packets match the active display filter
              </p>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                Try clearing the filter or checking a different protocol preset.
              </p>
              <button
                type="button"
                onClick={() => {
                  setOnlyFlagged(false);
                  applyFilter('');
                }}
                className="mt-3 px-3 py-1.5 text-xs font-medium text-blue-600 dark:text-blue-400 border border-blue-200 dark:border-blue-800 rounded-md hover:bg-blue-50 dark:hover:bg-blue-950/40 cursor-pointer"
              >
                Reset Display Filter
              </button>
            </div>
          ) : (
            <table className="w-full border-collapse text-left">
              <thead className="sticky top-0 z-10 bg-slate-100 dark:bg-slate-800/95 border-b border-slate-200 dark:border-slate-700 text-[11px] font-semibold text-slate-600 dark:text-slate-300">
                <tr>
                  <th className="py-2 pl-3 pr-2 w-10">Flag</th>
                  <th className="py-2 px-2.5 w-14 text-right">No.</th>
                  <th className="py-2 px-2.5 w-24 text-right">Time</th>
                  <th className="py-2 px-3 w-40">Source</th>
                  <th className="py-2 px-3 w-40">Destination</th>
                  <th className="py-2 px-2.5 w-20">Protocol</th>
                  <th className="py-2 px-2.5 w-16 text-right">Length</th>
                  <th className="py-2 px-3">Info</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70 font-mono text-xs tabular-nums">
                {filteredPackets.map((pkt) => {
                  const isSelected = selectedPacket?.number === pkt.number;
                  const isFlagged = flaggedFrames.has(pkt.number);
                  return (
                    <tr
                      key={pkt.number}
                      onClick={() => onSelectFrame(pkt.number)}
                      className={`h-9 cursor-pointer transition-colors ${getProtocolRowStyle(pkt, isSelected)}`}
                    >
                      <td className="pl-3 pr-2">
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            onToggleFlag(pkt.number);
                          }}
                          aria-label={isFlagged ? `Unflag frame ${pkt.number}` : `Flag frame ${pkt.number}`}
                          className={`p-1 rounded cursor-pointer ${
                            isFlagged
                              ? isSelected
                                ? 'text-amber-200'
                                : 'text-amber-500'
                              : isSelected
                              ? 'text-blue-200 hover:text-white'
                              : 'text-slate-300 dark:text-slate-600 hover:text-slate-500 dark:hover:text-slate-400'
                          }`}
                        >
                          <Bookmark className="w-3.5 h-3.5" fill={isFlagged ? 'currentColor' : 'none'} />
                        </button>
                      </td>
                      <td className="px-2.5 text-right">{pkt.number}</td>
                      <td className="px-2.5 text-right">{pkt.relativeTime.toFixed(6)}</td>
                      <td className="px-3 truncate max-w-[160px]">{pkt.source}</td>
                      <td className="px-3 truncate max-w-[160px]">{pkt.destination}</td>
                      <td className="px-2.5 font-semibold">{pkt.protocol}</td>
                      <td className="px-2.5 text-right">{pkt.length}</td>
                      <td className="px-3 truncate max-w-[460px]">{pkt.info}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>

        {/* Lower Split: Pane 2 (Protocol Details Tree) & Pane 3 (Hex/ASCII Dump) */}
        <div className="flex-1 min-h-0 grid grid-cols-1 lg:grid-cols-2 divide-y lg:divide-y-0 lg:divide-x divide-slate-200 dark:divide-slate-800 bg-white dark:bg-slate-900">
          {/* Pane 2: Packet Details */}
          <div className="flex flex-col min-h-0">
            <div className="shrink-0 px-4 py-2 border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/70 flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 min-w-0">
                <SlidersHorizontal className="w-3.5 h-3.5 text-slate-400 shrink-0" aria-hidden="true" />
                <span className="text-xs font-semibold text-slate-700 dark:text-slate-200 truncate">
                  {selectedPacket ? `Frame ${selectedPacket.number} Dissection` : 'Packet Details'}
                </span>
              </div>

              {selectedPacket && (
                <div className="flex items-center gap-2 shrink-0">
                  {selectedPacket.tcpStream !== undefined && (
                    <button
                      type="button"
                      onClick={() => onFollowStream(selectedPacket.tcpStream!)}
                      className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium text-blue-600 dark:text-blue-400 border border-blue-200 dark:border-blue-800 rounded hover:bg-blue-50 dark:hover:bg-blue-950/50 cursor-pointer whitespace-nowrap"
                    >
                      <Waypoints className="w-3 h-3" aria-hidden="true" />
                      <span>Follow TCP Stream ({selectedPacket.tcpStream})</span>
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => applyFilter(`ip.addr == ${selectedPacket.source}`)}
                    className="px-2 py-1 text-[11px] font-medium text-slate-600 dark:text-slate-300 border border-slate-200 dark:border-slate-700 rounded hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer whitespace-nowrap"
                  >
                    Filter Src
                  </button>
                </div>
              )}
            </div>

            <div className="flex-1 overflow-y-auto p-3 space-y-1">
              {selectedPacket ? (
                <>
                  {selectedPacket.expertNotes.length > 0 && (
                    <div
                      className={`mb-3 px-3 py-2 rounded-md border text-xs flex items-start gap-2 ${
                        selectedPacket.expertSeverity === 'error'
                          ? 'border-rose-200 dark:border-rose-900 bg-rose-50/70 dark:bg-rose-950/30 text-rose-800 dark:text-rose-200'
                          : 'border-amber-200 dark:border-amber-900 bg-amber-50/70 dark:bg-amber-950/30 text-amber-800 dark:text-amber-200'
                      }`}
                    >
                      <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
                      <div>
                        <div className="font-semibold">Wireshark Expert Info</div>
                        <div className="mt-0.5">{selectedPacket.expertNotes.join(' · ')}</div>
                      </div>
                    </div>
                  )}

                  {selectedPacket.layers.map((layer) => {
                    const isOpen = expandedLayers.has(layer.id);
                    const isLayerSelected =
                      highlightRange !== null &&
                      highlightRange[0] === layer.byteStart &&
                      highlightRange[1] === layer.byteEnd;

                    return (
                      <div key={layer.id} className="select-none">
                        <button
                          type="button"
                          onClick={() => {
                            toggleLayer(layer.id);
                            setHighlightRange([layer.byteStart, layer.byteEnd]);
                          }}
                          className={`w-full text-left flex items-center gap-1.5 px-2 py-1.5 rounded text-xs font-medium cursor-pointer transition-colors ${
                            isLayerSelected
                              ? 'bg-blue-600/15 text-blue-700 dark:bg-blue-500/25 dark:text-blue-200'
                              : 'hover:bg-slate-100 dark:hover:bg-slate-800/70 text-slate-900 dark:text-slate-100'
                          }`}
                        >
                          {isOpen ? (
                            <ChevronDown className="w-3.5 h-3.5 shrink-0 text-slate-500" />
                          ) : (
                            <ChevronRight className="w-3.5 h-3.5 shrink-0 text-slate-500" />
                          )}
                          <span className="truncate">{layer.name}</span>
                        </button>
                        {isOpen && (
                          <div className="mt-0.5 mb-1.5">
                            {layer.fields.map((field, idx) =>
                              renderField(field, `${layer.id}.${idx}`, 1)
                            )}
                          </div>
                        )}
                      </div>
                    );
                  })}
                </>
              ) : (
                <div className="text-xs text-slate-500 p-4">Select a packet row to inspect protocol layers.</div>
              )}
            </div>
          </div>

          {/* Pane 3: Hex & ASCII Dump */}
          <div className="flex flex-col min-h-0">
            <div className="shrink-0 px-4 py-2 border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/70 flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-xs text-slate-600 dark:text-slate-300">
                <span className="font-semibold">Packet Bytes (Hex / ASCII)</span>
                {highlightRange && (
                  <span className="text-slate-500 dark:text-slate-400 tabular-nums">
                    · Offset {highlightRange[0]}–{highlightRange[1]} ({highlightRange[1] - highlightRange[0]} B)
                  </span>
                )}
              </div>
              {selectedPacket && (
                <div className="flex items-center gap-2 shrink-0">
                  {copiedNotice && (
                    <span className="text-[11px] font-medium text-emerald-600 dark:text-emerald-400">
                      {copiedNotice}
                    </span>
                  )}
                  <button
                    type="button"
                    onClick={() => copyPacketBytes('hex')}
                    className="inline-flex items-center gap-1 px-2 py-1 text-[11px] font-medium text-slate-600 dark:text-slate-300 border border-slate-200 dark:border-slate-700 rounded hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                  >
                    <Copy className="w-3 h-3" aria-hidden="true" />
                    <span>Hex</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => copyPacketBytes('ascii')}
                    className="inline-flex items-center gap-1 px-2 py-1 text-[11px] font-medium text-slate-600 dark:text-slate-300 border border-slate-200 dark:border-slate-700 rounded hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                  >
                    <Copy className="w-3 h-3" aria-hidden="true" />
                    <span>ASCII</span>
                  </button>
                </div>
              )}
            </div>

            <div className="flex-1 overflow-y-auto p-3 font-mono text-xs tabular-nums">
              {selectedPacket ? (
                <div className="space-y-0.5 min-w-[560px]">
                  {hexRows.map((row) => (
                    <div key={row.offset} className="flex items-center gap-4 leading-5">
                      <span className="text-slate-400 dark:text-slate-500 select-none w-10">
                        {row.offset.toString(16).padStart(4, '0')}
                      </span>
                      <div className="flex items-center gap-1">
                        {Array.from({ length: 16 }).map((_, colIdx) => {
                          const absIdx = row.offset + colIdx;
                          const byte = row.bytes[colIdx];
                          const isInRange =
                            highlightRange !== null &&
                            absIdx >= highlightRange[0] &&
                            absIdx < highlightRange[1];
                          return (
                            <span
                              key={colIdx}
                              className={`w-5 text-center rounded-xs ${
                                colIdx === 8 ? 'ml-1.5' : ''
                              } ${
                                byte === undefined
                                  ? 'text-transparent select-none'
                                  : isInRange
                                  ? 'bg-blue-600 text-white dark:bg-blue-500 dark:text-white font-semibold'
                                  : 'text-slate-800 dark:text-slate-200'
                              }`}
                            >
                              {byte !== undefined ? byte.toString(16).padStart(2, '0') : '00'}
                            </span>
                          );
                        })}
                      </div>
                      <div className="pl-2 border-l border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-400 whitespace-pre">
                        {row.bytes.map((byte, colIdx) => {
                          const absIdx = row.offset + colIdx;
                          const isInRange =
                            highlightRange !== null &&
                            absIdx >= highlightRange[0] &&
                            absIdx < highlightRange[1];
                          const ch = byte >= 32 && byte <= 126 ? String.fromCharCode(byte) : '.';
                          return (
                            <span
                              key={colIdx}
                              className={
                                isInRange
                                  ? 'bg-blue-600 text-white dark:bg-blue-500 dark:text-white'
                                  : ''
                              }
                            >
                              {ch}
                            </span>
                          );
                        })}
                      </div>
                    </div>
                  ))}
                </div>
              ) : (
                <div className="text-slate-500 p-2">No packet selected.</div>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
