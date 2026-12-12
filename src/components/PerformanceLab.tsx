import React, { useState } from 'react';
import { Gauge, Play } from 'lucide-react';
import {
  ALGO_ORDER,
  ALGO_SPECS,
  ShaAlgorithmId,
  digestNativeAsync,
  digestPureSync,
} from '../crypto/shaAlgorithms';

export interface BenchmarkRow {
  algo: ShaAlgorithmId;
  engine: 'Native WebCrypto' | 'Pure TS';
  payloadBytes: number;
  iterations: number;
  totalMs: number;
  latencyMs: number;
  throughputMBps: number;
}

export interface BenchmarkReport {
  timestamp: string;
  payloadBytes: number;
  rows: BenchmarkRow[];
  scalingRows: {
    sizeLabel: string;
    bytes: number;
    results: Record<string, number>; // throughput MB/s
  }[];
}

interface PerformanceLabProps {
  report: BenchmarkReport | null;
  onBenchmarkComplete: (report: BenchmarkReport) => void;
}

const PAYLOAD_OPTIONS = [
  { label: '4 КБ (Шағын пакет)', bytes: 4 * 1024, iterations: 40 },
  { label: '32 КБ (Орташа құжат)', bytes: 32 * 1024, iterations: 20 },
  { label: '128 КБ (Деректер блогы)', bytes: 128 * 1024, iterations: 10 },
  { label: '512 КБ (Ірі массив)', bytes: 512 * 1024, iterations: 5 },
];

const NATIVE_ALGOS: ('SHA-1' | 'SHA-256' | 'SHA-384' | 'SHA-512')[] = [
  'SHA-1',
  'SHA-256',
  'SHA-384',
  'SHA-512',
];

function createDeterministicBuffer(size: number): Uint8Array {
  const buf = new Uint8Array(size);
  for (let i = 0; i < size; i++) {
    buf[i] = (i * 31 + 17) & 0xff;
  }
  return buf;
}

export const PerformanceLab: React.FC<PerformanceLabProps> = ({
  report,
  onBenchmarkComplete,
}) => {
  const [selectedPayloadIdx, setSelectedPayloadIdx] = useState<number>(1); // 32 KB default
  const [engineTab, setEngineTab] = useState<'Pure TS' | 'Native WebCrypto'>('Pure TS');
  const [isRunning, setIsRunning] = useState<boolean>(false);
  const [progressText, setProgressText] = useState<string>('');

  const selectedOption = PAYLOAD_OPTIONS[selectedPayloadIdx];

  const handleRunBenchmark = async () => {
    setIsRunning(true);
    setProgressText('Буфер дайындалуда...');

    await new Promise((r) => setTimeout(r, 20));
    const payload = createDeterministicBuffer(selectedOption.bytes);
    const rows: BenchmarkRow[] = [];

    // 1. Pure TS Benchmark across all 6 algorithms
    for (const algo of ALGO_ORDER) {
      setProgressText(`Pure TS сынау: ${algo}...`);
      await new Promise((r) => setTimeout(r, 10));

      // Warmup
      digestPureSync(algo, payload.subarray(0, Math.min(1024, payload.length)));

      const iters =
        algo === 'SHA-512' || algo === 'SHA-384' || algo === 'SHA3-512'
          ? Math.max(2, Math.floor(selectedOption.iterations / 2))
          : selectedOption.iterations;

      const t0 = performance.now();
      for (let i = 0; i < iters; i++) {
        digestPureSync(algo, payload);
      }
      const t1 = performance.now();
      const totalMs = Math.max(0.01, t1 - t0);
      const latencyMs = totalMs / iters;
      const totalMB = (selectedOption.bytes * iters) / (1024 * 1024);
      const throughputMBps = totalMB / (totalMs / 1000);

      rows.push({
        algo,
        engine: 'Pure TS',
        payloadBytes: selectedOption.bytes,
        iterations: iters,
        totalMs,
        latencyMs,
        throughputMBps,
      });
    }

    // 2. Native WebCrypto Benchmark for SHA-1, SHA-256, SHA-384, SHA-512
    const nativeIters = Math.max(20, selectedOption.iterations * 4);
    for (const algo of NATIVE_ALGOS) {
      setProgressText(`WebCrypto сынау: ${algo}...`);
      await digestNativeAsync(algo, payload.subarray(0, 512));

      const t0 = performance.now();
      for (let i = 0; i < nativeIters; i++) {
        await digestNativeAsync(algo, payload);
      }
      const t1 = performance.now();
      const totalMs = Math.max(0.01, t1 - t0);
      const latencyMs = totalMs / nativeIters;
      const totalMB = (selectedOption.bytes * nativeIters) / (1024 * 1024);
      const throughputMBps = totalMB / (totalMs / 1000);

      rows.push({
        algo,
        engine: 'Native WebCrypto',
        payloadBytes: selectedOption.bytes,
        iterations: nativeIters,
        totalMs,
        latencyMs,
        throughputMBps,
      });
    }

    // 3. Multi-size scaling sweep (Pure TS: 4KB, 16KB, 64KB)
    setProgressText('Масштабтау қисығы есептелуде...');
    await new Promise((r) => setTimeout(r, 10));
    const sweepSizes = [
      { sizeLabel: '4 КБ', bytes: 4 * 1024, iters: 16 },
      { sizeLabel: '16 КБ', bytes: 16 * 1024, iters: 8 },
      { sizeLabel: '64 КБ', bytes: 64 * 1024, iters: 4 },
    ];
    const sweepAlgos: ShaAlgorithmId[] = ['SHA-1', 'SHA-256', 'SHA-512', 'SHA3-256'];
    const scalingRows: BenchmarkReport['scalingRows'] = [];

    for (const sz of sweepSizes) {
      const buf = createDeterministicBuffer(sz.bytes);
      const results: Record<string, number> = {};
      for (const algo of sweepAlgos) {
        const t0 = performance.now();
        for (let i = 0; i < sz.iters; i++) {
          digestPureSync(algo, buf);
        }
        const t1 = performance.now();
        const totalSec = Math.max(0.0001, (t1 - t0) / 1000);
        results[algo] = (sz.bytes * sz.iters) / (1024 * 1024) / totalSec;
      }
      scalingRows.push({
        sizeLabel: sz.sizeLabel,
        bytes: sz.bytes,
        results,
      });
    }

    onBenchmarkComplete({
      timestamp: new Date().toLocaleTimeString('kk-KZ', { hour12: false }),
      payloadBytes: selectedOption.bytes,
      rows,
      scalingRows,
    });
    setProgressText('');
    setIsRunning(false);
  };

  const activeRows =
    report?.rows.filter((r) => r.engine === engineTab) ?? [];
  const maxThroughput = Math.max(
    1,
    ...activeRows.map((r) => r.throughputMBps)
  );

  return (
    <div className="space-y-8">
      {/* 1. Benchmark Runner & Throughput Visualization */}
      <section className="bg-white border border-slate-200 rounded-xl p-6">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-5 border-b border-slate-200">
          <div>
            <h2 className="text-xl font-bold text-slate-900 tracking-tight">
              01. Есептеу өнімділігін салыстырмалы сынау (Benchmark)
            </h2>
            <p className="text-sm text-slate-600 mt-1">
              Нақты браузерлік ортада SHA-1, SHA-2 және SHA-3 алгоритмдерінің өткізу қабілетін (МБ/с) және кідірісін (мс) өлшеу.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <select
              aria-label="Деректер көлемі"
              value={selectedPayloadIdx}
              onChange={(e) => setSelectedPayloadIdx(Number(e.target.value))}
              disabled={isRunning}
              className="px-3 py-2 text-xs font-semibold bg-white border border-slate-200 rounded-lg text-slate-800 cursor-pointer"
            >
              {PAYLOAD_OPTIONS.map((opt, idx) => (
                <option key={opt.label} value={idx}>
                  {opt.label}
                </option>
              ))}
            </select>

            <button
              type="button"
              onClick={() => void handleRunBenchmark()}
              disabled={isRunning}
              className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-sky-700 hover:bg-sky-800 disabled:opacity-60 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              {isRunning ? <Gauge className="w-4 h-4" /> : <Play className="w-4 h-4" />}
              <span>{isRunning ? progressText : 'Өнімділікті өлшеу'}</span>
            </button>
          </div>
        </div>

        {!report ? (
          <div className="py-12 text-center text-sm text-slate-500">
            Нақты уақыттағы өткізу қабілеті мен кідірісті өлшеу үшін жоғарыдағы «Өнімділікті өлшеу» батырмасын басыңыз.
          </div>
        ) : (
          <div className="space-y-6 mt-6">
            {/* Engine Switcher */}
            <div className="flex flex-wrap items-center justify-between gap-4">
              <div className="flex items-center gap-1 p-1 bg-slate-100 border border-slate-200 rounded-lg">
                <button
                  type="button"
                  onClick={() => setEngineTab('Pure TS')}
                  className={`px-3.5 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    engineTab === 'Pure TS'
                      ? 'bg-white text-slate-900 shadow-sm'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  Pure TypeScript (барлық 6 алгоритм)
                </button>
                <button
                  type="button"
                  onClick={() => setEngineTab('Native WebCrypto')}
                  className={`px-3.5 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    engineTab === 'Native WebCrypto'
                      ? 'bg-white text-slate-900 shadow-sm'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  Native WebCrypto API (аппараттық)
                </button>
              </div>
              <span className="text-xs font-mono text-slate-500">
                Өлшенген уақыт: {report.timestamp} · Пакет: {(report.payloadBytes / 1024).toFixed(0)} КБ
              </span>
            </div>

            {/* Throughput Horizontal Bar Chart + Table */}
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
              <div className="lg:col-span-5 border border-slate-200 rounded-xl p-4 bg-slate-50/50 space-y-3">
                <h3 className="text-sm font-semibold text-slate-900">
                  Өткізу қабілеті (МБ/с, жоғарысы жылдамырақ)
                </h3>
                <div className="space-y-3 pt-1">
                  {activeRows.map((row) => {
                    const widthPct = Math.max(
                      4,
                      (row.throughputMBps / maxThroughput) * 100
                    );
                    const isSha3 = row.algo.startsWith('SHA3');
                    return (
                      <div key={row.algo} className="space-y-1">
                        <div className="flex items-center justify-between text-xs">
                          <span className="font-semibold text-slate-800">
                            {ALGO_SPECS[row.algo].name}
                          </span>
                          <span className="font-mono tabular-nums font-semibold text-slate-900">
                            {row.throughputMBps.toFixed(2)} МБ/с
                          </span>
                        </div>
                        <div className="w-full h-3 bg-slate-200 rounded-sm overflow-hidden">
                          <div
                            className={`h-full rounded-sm ${
                              isSha3 ? 'bg-amber-600' : 'bg-sky-600'
                            }`}
                            style={{ width: `${widthPct}%` }}
                          />
                        </div>
                      </div>
                    );
                  })}
                </div>
                <p className="text-[11px] text-slate-500 pt-2">
                  Ескерту: Pure TS режимінде SHA-512 (64-биттік BigInt) JS-те эмуляцияланатындықтан баяуырақ, ал аппараттық C++/CPU ортасында (WebCrypto) 64-биттік операциялар жылдамырақ орындалады.
                </p>
              </div>

              <div className="lg:col-span-7 overflow-x-auto border border-slate-200 rounded-xl p-4">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-slate-200 text-slate-500 font-semibold">
                      <th className="py-2.5 pr-3">Алгоритм</th>
                      <th className="py-2.5 px-3">Конструкция</th>
                      <th className="py-2.5 px-3 text-right">Итерация</th>
                      <th className="py-2.5 px-3 text-right">Орташа уақыт</th>
                      <th className="py-2.5 px-3 text-right">Өткізу қабілеті</th>
                      <th className="py-2.5 pl-3 text-right">Қауіпсіздік</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 font-mono tabular-nums">
                    {activeRows.map((row) => (
                      <tr key={row.algo} className="hover:bg-slate-50">
                        <td className="py-3 pr-3 font-sans font-semibold text-slate-900">
                          {ALGO_SPECS[row.algo].name}
                        </td>
                        <td className="py-3 px-3 font-sans text-slate-600">
                          {ALGO_SPECS[row.algo].family}
                        </td>
                        <td className="py-3 px-3 text-right text-slate-700">
                          {row.iterations}×
                        </td>
                        <td className="py-3 px-3 text-right text-slate-900">
                          {row.latencyMs.toFixed(3)} мс
                        </td>
                        <td className="py-3 px-3 text-right font-semibold text-sky-700">
                          {row.throughputMBps.toFixed(2)} МБ/с
                        </td>
                        <td className="py-3 pl-3 text-right font-sans text-slate-700">
                          {ALGO_SPECS[row.algo].collisionSecurityBits}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        )}
      </section>

      {/* 2. Scaling Across Payload Sizes */}
      {report && (
        <section className="bg-white border border-slate-200 rounded-xl p-6">
          <div className="pb-4 border-b border-slate-200">
            <h2 className="text-lg font-bold text-slate-900">
              02. Деректер көлемі өскендегі өнімділіктің масштабталуы (Pure TS)
            </h2>
            <p className="text-xs text-slate-600 mt-1">
              4 КБ, 16 КБ және 64 КБ блоктарды өңдеу кезіндегі негізгі SHA алгоритмдерінің өткізу қабілеті (МБ/с).
            </p>
          </div>

          <div className="overflow-x-auto mt-4">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-200 text-slate-500 font-semibold">
                  <th className="py-2.5 pr-4">Пакет өлшемі</th>
                  <th className="py-2.5 px-4 text-right">SHA-1 (МБ/с)</th>
                  <th className="py-2.5 px-4 text-right">SHA-256 (МБ/с)</th>
                  <th className="py-2.5 px-4 text-right">SHA-512 (МБ/с)</th>
                  <th className="py-2.5 pl-4 text-right">SHA-3-256 (МБ/с)</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 font-mono tabular-nums">
                {report.scalingRows.map((s) => (
                  <tr key={s.sizeLabel} className="hover:bg-slate-50">
                    <td className="py-3 pr-4 font-sans font-semibold text-slate-900">
                      {s.sizeLabel}
                    </td>
                    <td className="py-3 px-4 text-right text-slate-800">
                      {s.results['SHA-1']?.toFixed(2)}
                    </td>
                    <td className="py-3 px-4 text-right font-semibold text-sky-700">
                      {s.results['SHA-256']?.toFixed(2)}
                    </td>
                    <td className="py-3 px-4 text-right text-slate-800">
                      {s.results['SHA-512']?.toFixed(2)}
                    </td>
                    <td className="py-3 pl-4 text-right font-semibold text-amber-700">
                      {s.results['SHA3-256']?.toFixed(2)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
};
