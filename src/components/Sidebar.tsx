import React from 'react';
import { Download, Moon, Sun } from 'lucide-react';
import { CaptureData } from '../types/packet';

interface SidebarProps {
  captures: CaptureData[];
  activeCaptureId: string;
  onSelectCapture: (id: string) => void;
  onApplyPresetFilter: (expr: string) => void;
  onDownloadActivePcap: () => void;
  theme: 'light' | 'dark';
  onToggleTheme: (theme: 'light' | 'dark') => void;
}

const QUICK_FILTERS = [
  { label: 'HTTP Requests', expr: 'http.request' },
  { label: 'DNS Queries & Replies', expr: 'dns' },
  { label: 'TCP SYN Probes', expr: 'tcp.flags.syn == 1 && tcp.flags.ack == 0' },
  { label: 'TCP Analysis Warnings', expr: 'tcp.analysis.flags' },
  { label: 'TLS ClientHello (SNI)', expr: 'tls.handshake.type == 1' },
  { label: 'ARP Traffic', expr: 'arp' },
];

export const Sidebar: React.FC<SidebarProps> = ({
  captures,
  activeCaptureId,
  onSelectCapture,
  onApplyPresetFilter,
  onDownloadActivePcap,
  theme,
  onToggleTheme,
}) => {
  return (
    <aside className="w-64 shrink-0 border-r border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 flex flex-col justify-between overflow-y-auto">
      <div className="p-4 space-y-6">
        {/* Capture Scenarios */}
        <div>
          <div className="flex items-center justify-between mb-2.5 px-2">
            <h2 className="text-xs font-semibold text-slate-500 dark:text-slate-400">
              Capture Files
            </h2>
            <button
              type="button"
              onClick={onDownloadActivePcap}
              title="Download active capture as .pcap"
              className="inline-flex items-center gap-1 text-xs font-medium text-blue-600 dark:text-blue-400 hover:underline cursor-pointer whitespace-nowrap shrink-0"
            >
              <Download className="w-3 h-3" aria-hidden="true" />
              <span>Export</span>
            </button>
          </div>

          <div className="space-y-1">
            {captures.map((cap) => {
              const isSelected = cap.id === activeCaptureId;
              const alertCount = cap.findings.filter((f) => f.severity === 'error').length;
              return (
                <button
                  key={cap.id}
                  type="button"
                  onClick={() => onSelectCapture(cap.id)}
                  className={`w-full text-left px-2.5 py-2 rounded-md transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600 ${
                    isSelected
                      ? 'bg-blue-50 dark:bg-blue-950/50 text-slate-900 dark:text-slate-100 border border-blue-200 dark:border-blue-800'
                      : 'text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800/60 border border-transparent'
                  }`}
                >
                  <div className="text-xs font-semibold truncate">{cap.title}</div>
                  <div className="mt-0.5 flex items-center gap-1.5 text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
                    <span>{cap.packets.length} pkts</span>
                    <span aria-hidden="true">·</span>
                    <span>{cap.durationSec.toFixed(2)}s</span>
                    {alertCount > 0 && (
                      <>
                        <span aria-hidden="true">·</span>
                        <span className="text-rose-600 dark:text-rose-400 font-medium">
                          {alertCount} {alertCount === 1 ? 'alert' : 'alerts'}
                        </span>
                      </>
                    )}
                  </div>
                </button>
              );
            })}
          </div>
        </div>

        {/* Quick Wireshark Display Filters */}
        <div className="pt-4 border-t border-slate-200 dark:border-slate-800">
          <h2 className="text-xs font-semibold text-slate-500 dark:text-slate-400 mb-2.5 px-2">
            Wireshark Filter Presets
          </h2>
          <div className="space-y-1">
            {QUICK_FILTERS.map((preset) => (
              <button
                key={preset.expr}
                type="button"
                onClick={() => onApplyPresetFilter(preset.expr)}
                className="w-full text-left px-2.5 py-1.5 rounded-md hover:bg-slate-100 dark:hover:bg-slate-800/60 transition-colors cursor-pointer group focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
              >
                <div className="text-xs font-medium text-slate-700 dark:text-slate-200 group-hover:text-blue-600 dark:group-hover:text-blue-400 truncate">
                  {preset.label}
                </div>
                <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400 truncate">
                  {preset.expr}
                </div>
              </button>
            ))}
          </div>
        </div>
      </div>

      {/* Appearance Switch */}
      <div className="p-4 border-t border-slate-200 dark:border-slate-800">
        <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-md">
          <button
            type="button"
            onClick={() => onToggleTheme('light')}
            className={`flex-1 inline-flex items-center justify-center gap-1.5 px-2.5 py-1.5 text-xs font-medium rounded transition-colors cursor-pointer whitespace-nowrap ${
              theme === 'light'
                ? 'bg-white text-slate-900 shadow-xs'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
            }`}
          >
            <Sun className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Light</span>
          </button>
          <button
            type="button"
            onClick={() => onToggleTheme('dark')}
            className={`flex-1 inline-flex items-center justify-center gap-1.5 px-2.5 py-1.5 text-xs font-medium rounded transition-colors cursor-pointer whitespace-nowrap ${
              theme === 'dark'
                ? 'bg-slate-900 text-slate-100 shadow-xs'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
            }`}
          >
            <Moon className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Dark</span>
          </button>
        </div>
      </div>
    </aside>
  );
};
