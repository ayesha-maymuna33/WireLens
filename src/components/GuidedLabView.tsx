import React, { useState } from 'react';
import { CheckCircle2, Filter, HelpCircle } from 'lucide-react';
import { KNOWN_DISPLAY_FILTERS } from '../engine/displayFilter';
import { CaptureData } from '../types/packet';

interface GuidedLabViewProps {
  capture: CaptureData;
  onApplyFilter: (expr: string) => void;
}

export const GuidedLabView: React.FC<GuidedLabViewProps> = ({
  capture,
  onApplyFilter,
}) => {
  const [answers, setAnswers] = useState<Record<string, string>>({});
  const [checked, setChecked] = useState<Record<string, 'correct' | 'incorrect'>>({});
  const [revealedHints, setRevealedHints] = useState<Set<string>>(new Set());

  const tasks = capture.scenario?.tasks ?? [];

  const verifyAnswer = (taskId: string, expected: string[]) => {
    const val = (answers[taskId] || '').trim().toLowerCase();
    const isCorrect = expected.some((exp) => exp.toLowerCase() === val);
    setChecked((prev) => ({
      ...prev,
      [taskId]: isCorrect ? 'correct' : 'incorrect',
    }));
  };

  return (
    <div className="h-full overflow-y-auto p-6 bg-slate-50 dark:bg-slate-950">
      <div className="max-w-5xl mx-auto space-y-6">
        {/* Scenario Brief */}
        <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6">
          <div className="text-xs text-slate-500 dark:text-slate-400">
            <span>{capture.scenario?.category ?? 'Custom PCAP Upload'}</span>
            <span className="mx-1.5" aria-hidden="true">·</span>
            <span>{capture.fileName}</span>
            {capture.scenario && (
              <>
                <span className="mx-1.5" aria-hidden="true">·</span>
                <span>{capture.scenario.difficulty}</span>
              </>
            )}
          </div>
          <h1 className="mt-1.5 text-xl font-bold font-display text-slate-900 dark:text-slate-100">
            {capture.title}
          </h1>
          <p className="mt-2 text-sm text-slate-600 dark:text-slate-300 leading-relaxed max-w-3xl">
            {capture.scenario?.description ??
              'You are analyzing an uploaded binary capture file. Use the Wireshark Display Filter Cheat Sheet below to isolate specific protocols, endpoints, or TCP anomalies.'}
          </p>
        </section>

        {/* Investigation Tasks */}
        {tasks.length > 0 && (
          <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Forensic Investigation Tasks
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Use the Packet Inspector and Follow Stream tools to answer each investigation prompt.
              </p>
            </div>

            <div className="divide-y divide-slate-100 dark:divide-slate-800">
              {tasks.map((task, idx) => {
                const status = checked[task.id];
                const showHint = revealedHints.has(task.id);
                return (
                  <div key={task.id} className="p-6 space-y-3">
                    <div className="flex flex-wrap items-start justify-between gap-4">
                      <div className="text-sm font-medium text-slate-900 dark:text-slate-100">
                        0{idx + 1}. {task.question}
                      </div>
                      <button
                        type="button"
                        onClick={() => onApplyFilter(task.hintFilter)}
                        className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-mono text-blue-600 dark:text-blue-400 border border-blue-200 dark:border-blue-800 rounded hover:bg-blue-50 dark:hover:bg-blue-950/40 cursor-pointer shrink-0"
                      >
                        <Filter className="w-3 h-3" aria-hidden="true" />
                        <span>Run: {task.hintFilter}</span>
                      </button>
                    </div>

                    <form
                      onSubmit={(e) => {
                        e.preventDefault();
                        verifyAnswer(task.id, task.expectedAnswers);
                      }}
                      className="flex flex-wrap items-center gap-2.5"
                    >
                      <input
                        type="text"
                        value={answers[task.id] ?? ''}
                        onChange={(e) =>
                          setAnswers((prev) => ({ ...prev, [task.id]: e.target.value }))
                        }
                        placeholder={task.placeholder}
                        className="flex-1 min-w-[220px] max-w-md px-3 py-1.5 text-xs font-mono rounded-md border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-600"
                      />
                      <button
                        type="submit"
                        className="px-3.5 py-1.5 text-xs font-medium bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 rounded-md hover:bg-slate-800 dark:hover:bg-white cursor-pointer whitespace-nowrap"
                      >
                        Check Answer
                      </button>
                      <button
                        type="button"
                        onClick={() =>
                          setRevealedHints((prev) => {
                            const next = new Set(prev);
                            if (next.has(task.id)) next.delete(task.id);
                            else next.add(task.id);
                            return next;
                          })
                        }
                        className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200 cursor-pointer"
                      >
                        <HelpCircle className="w-3.5 h-3.5" aria-hidden="true" />
                        <span>{showHint ? 'Hide Hint' : 'Show Hint'}</span>
                      </button>
                    </form>

                    {status === 'correct' && (
                      <div className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-700 dark:text-emerald-400">
                        <CheckCircle2 className="w-4 h-4" aria-hidden="true" />
                        <span>Verified — finding confirmed in packet evidence.</span>
                      </div>
                    )}
                    {status === 'incorrect' && (
                      <div className="text-xs font-medium text-rose-600 dark:text-rose-400">
                        Not quite — inspect the matching frames using the suggested display filter.
                      </div>
                    )}
                    {showHint && (
                      <div className="text-xs text-slate-600 dark:text-slate-400 bg-slate-50 dark:bg-slate-800/50 border border-slate-200 dark:border-slate-800 rounded-md px-3 py-2">
                        {task.hintText}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </section>
        )}

        {/* Display Filter Reference Sheet */}
        <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Wireshark Display Filter Quick Reference
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Click any expression to apply it immediately inside the Packet Inspector.
            </p>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 divide-y md:divide-y-0 md:gap-px bg-slate-100 dark:bg-slate-800">
            {KNOWN_DISPLAY_FILTERS.map((item) => (
              <button
                key={item.expr}
                type="button"
                onClick={() => onApplyFilter(item.expr)}
                className="bg-white dark:bg-slate-900 px-5 py-3 text-left hover:bg-slate-50 dark:hover:bg-slate-800/70 transition-colors cursor-pointer flex items-center justify-between gap-4"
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
        </section>
      </div>
    </div>
  );
};
