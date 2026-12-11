import React, { useEffect, useMemo, useState } from 'react';
import { FollowStreamView } from './components/FollowStreamView';
import { GuidedLabView } from './components/GuidedLabView';
import { PacketInspector } from './components/PacketInspector';
import { ProtocolAnalyticsView } from './components/ProtocolAnalyticsView';
import { Sidebar } from './components/Sidebar';
import { TopBar, WorkspaceTab } from './components/TopBar';
import { SAMPLE_SCENARIOS } from './data/sampleCaptures';
import { dissectCapture } from './engine/pcapParser';
import { CaptureData } from './types/packet';

export default function App() {
  const initialCaptures = useMemo<CaptureData[]>(() => {
    return SAMPLE_SCENARIOS.map((sc) =>
      dissectCapture(sc.id, sc.title, sc.fileName, sc.pcapBytes, sc, false)
    );
  }, []);

  const [captures, setCaptures] = useState<CaptureData[]>(initialCaptures);
  const [activeCaptureId, setActiveCaptureId] = useState<string>(initialCaptures[0].id);
  const [activeTab, setActiveTab] = useState<WorkspaceTab>('inspector');
  const [filterText, setFilterText] = useState<string>('');
  const [selectedFrameNumber, setSelectedFrameNumber] = useState<number | null>(1);
  const [selectedStreamId, setSelectedStreamId] = useState<number | null>(0);
  const [flaggedByCapture, setFlaggedByCapture] = useState<Record<string, Set<number>>>({});
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [theme, setTheme] = useState<'light' | 'dark'>(() => {
    if (typeof window !== 'undefined') {
      return localStorage.getItem('wirelens-theme') === 'dark' ? 'dark' : 'light';
    }
    return 'light';
  });

  useEffect(() => {
    const root = document.documentElement;
    if (theme === 'dark') {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }
    localStorage.setItem('wirelens-theme', theme);
  }, [theme]);

  const activeCapture = useMemo(
    () => captures.find((c) => c.id === activeCaptureId) ?? captures[0],
    [captures, activeCaptureId]
  );

  const activeFlagged = useMemo(
    () => flaggedByCapture[activeCapture.id] ?? new Set<number>(),
    [flaggedByCapture, activeCapture.id]
  );

  const handleSelectCapture = (id: string) => {
    setActiveCaptureId(id);
    setFilterText('');
    setSelectedFrameNumber(1);
    setSelectedStreamId(0);
    setUploadError(null);
  };

  const handleToggleFlag = (frameNumber: number) => {
    setFlaggedByCapture((prev) => {
      const current = new Set(prev[activeCapture.id] ?? []);
      if (current.has(frameNumber)) current.delete(frameNumber);
      else current.add(frameNumber);
      return { ...prev, [activeCapture.id]: current };
    });
  };

  const handleUploadFile = async (file: File) => {
    setUploadError(null);
    try {
      const buffer = await file.arrayBuffer();
      const id = `upload-${Date.now()}`;
      const parsed = dissectCapture(
        id,
        file.name.replace(/\.(pcapng|pcap|cap)$/i, ''),
        file.name,
        buffer,
        undefined,
        true
      );
      setCaptures((prev) => [parsed, ...prev]);
      setActiveCaptureId(id);
      setFilterText('');
      setSelectedFrameNumber(1);
      setSelectedStreamId(0);
      setActiveTab('inspector');
    } catch (err) {
      setUploadError(
        err instanceof Error ? err.message : 'Unable to parse the selected PCAP file.'
      );
    }
  };

  const handleDownloadActivePcap = () => {
    const bytes = activeCapture.scenario?.pcapBytes;
    if (!bytes) return;
    const blob = new Blob([bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer], {
      type: 'application/vnd.tcpdump.pcap',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = activeCapture.fileName;
    a.click();
    URL.revokeObjectURL(url);
  };

  const applyFilterAndInspect = (expr: string) => {
    setFilterText(expr);
    setActiveTab('inspector');
  };

  const handleFollowStream = (streamId: number) => {
    setSelectedStreamId(streamId);
    setActiveTab('stream');
  };

  const handleJumpToFrame = (frameNumber: number) => {
    setFilterText('');
    setSelectedFrameNumber(frameNumber);
    setActiveTab('inspector');
  };

  return (
    <div className="h-screen w-screen overflow-hidden flex flex-col bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100">
      <TopBar
        activeTab={activeTab}
        onSelectTab={setActiveTab}
        onUploadFile={handleUploadFile}
      />

      {/* Mobile Tab Bar */}
      <div className="md:hidden shrink-0 border-b border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-3 py-1.5 flex items-center gap-1 overflow-x-auto">
        {(
          [
            { id: 'inspector', label: 'Inspector' },
            { id: 'stream', label: 'Stream' },
            { id: 'analytics', label: 'Analytics' },
            { id: 'lab', label: 'Lab' },
          ] as const
        ).map((tab) => (
          <button
            key={tab.id}
            type="button"
            onClick={() => setActiveTab(tab.id)}
            className={`px-3 py-1.5 text-xs font-medium rounded-md whitespace-nowrap cursor-pointer ${
              activeTab === tab.id
                ? 'bg-blue-50 text-blue-700 dark:bg-blue-950/60 dark:text-blue-300'
                : 'text-slate-600 dark:text-slate-400'
            }`}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {uploadError && (
        <div className="shrink-0 px-6 py-2.5 bg-rose-50 dark:bg-rose-950/50 border-b border-rose-200 dark:border-rose-900 flex items-center justify-between text-xs text-rose-800 dark:text-rose-200">
          <span>PCAP import failed: {uploadError}</span>
          <button
            type="button"
            onClick={() => setUploadError(null)}
            className="font-medium underline cursor-pointer"
          >
            Dismiss
          </button>
        </div>
      )}

      <div className="flex-1 min-h-0 flex">
        <div className="hidden lg:flex">
          <Sidebar
            captures={captures}
            activeCaptureId={activeCapture.id}
            onSelectCapture={handleSelectCapture}
            onApplyPresetFilter={applyFilterAndInspect}
            onDownloadActivePcap={handleDownloadActivePcap}
            theme={theme}
            onToggleTheme={setTheme}
          />
        </div>

        <main className="flex-1 min-w-0 min-h-0 flex flex-col">
          {/* Sub-header context strip on small screens for capture switching */}
          <div className="lg:hidden shrink-0 px-4 py-2 border-b border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 flex items-center justify-between gap-3">
            <select
              value={activeCapture.id}
              onChange={(e) => handleSelectCapture(e.target.value)}
              aria-label="Select active capture"
              className="flex-1 px-2.5 py-1.5 text-xs font-medium rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
            >
              {captures.map((cap) => (
                <option key={cap.id} value={cap.id}>
                  {cap.title} ({cap.packets.length} pkts)
                </option>
              ))}
            </select>
            <button
              type="button"
              onClick={() => setTheme(theme === 'light' ? 'dark' : 'light')}
              className="px-2.5 py-1.5 text-xs font-medium border border-slate-200 dark:border-slate-700 rounded text-slate-700 dark:text-slate-200"
            >
              {theme === 'light' ? 'Dark' : 'Light'}
            </button>
          </div>

          <div className="flex-1 min-h-0">
            {activeTab === 'inspector' && (
              <PacketInspector
                capture={activeCapture}
                filterText={filterText}
                onFilterTextChange={setFilterText}
                selectedFrameNumber={selectedFrameNumber}
                onSelectFrame={setSelectedFrameNumber}
                flaggedFrames={activeFlagged}
                onToggleFlag={handleToggleFlag}
                onFollowStream={handleFollowStream}
              />
            )}

            {activeTab === 'stream' && (
              <FollowStreamView
                capture={activeCapture}
                selectedStreamId={selectedStreamId}
                onSelectStreamId={setSelectedStreamId}
                onInspectStreamPackets={(sid) => applyFilterAndInspect(`tcp.stream == ${sid}`)}
              />
            )}

            {activeTab === 'analytics' && (
              <ProtocolAnalyticsView
                capture={activeCapture}
                onJumpToFrame={handleJumpToFrame}
                onApplyFilter={applyFilterAndInspect}
              />
            )}

            {activeTab === 'lab' && (
              <GuidedLabView
                capture={activeCapture}
                onApplyFilter={applyFilterAndInspect}
              />
            )}
          </div>
        </main>
      </div>
    </div>
  );
}
