import React, { useMemo, useState } from 'react';
import { BarChart3, Shuffle } from 'lucide-react';
import {
  ALGO_ORDER,
  ALGO_SPECS,
  ShaAlgorithmId,
  bytesToHex,
  computeHammingDistance,
  digestPureSync,
  flipBitInBytes,
  utf8ToBytes,
} from '../crypto/shaAlgorithms';

export interface MonteCarloSummary {
  trials: number;
  baseInput: string;
  results: {
    algo: ShaAlgorithmId;
    meanPercent: number;
    stdDevPercent: number;
    minPercent: number;
    maxPercent: number;
    deviationFrom50: number;
  }[];
}

interface AvalancheLabProps {
  monteCarlo: MonteCarloSummary | null;
  onMonteCarloComplete: (summary: MonteCarloSummary) => void;
}

const BENCH_ALGOS: ShaAlgorithmId[] = ['SHA-1', 'SHA-256', 'SHA-512', 'SHA3-256'];

export const AvalancheLab: React.FC<AvalancheLabProps> = ({
  monteCarlo,
  onMonteCarloComplete,
}) => {
  const [inputA, setInputA] = useState<string>('Kazakhstan-Crypto-2026');
  const [mutationMode, setMutationMode] = useState<'bitflip' | 'manual'>('bitflip');
  const [flipBitIndex, setFlipBitIndex] = useState<number>(7);
  const [manualInputB, setManualInputB] = useState<string>('Kazakhstan-Crypto-2025');
  const [trialCount, setTrialCount] = useState<number>(100);
  const [isRunningTrials, setIsRunningTrials] = useState<boolean>(false);

  const bytesA = useMemo(() => {
    const raw = utf8ToBytes(inputA);
    return raw.length > 0 ? raw : new Uint8Array([0]);
  }, [inputA]);

  const totalInputBits = bytesA.length * 8;
  const clampedBitIndex = Math.min(flipBitIndex, Math.max(0, totalInputBits - 1));

  const bytesB = useMemo(() => {
    if (mutationMode === 'bitflip') {
      return flipBitInBytes(bytesA, clampedBitIndex);
    }
    return utf8ToBytes(manualInputB);
  }, [mutationMode, bytesA, clampedBitIndex, manualInputB]);

  const inputDiff = useMemo(() => {
    if (bytesA.length !== bytesB.length) {
      return {
        flippedBits: null as number | null,
        byteA: null as number | null,
        byteB: null as number | null,
        targetByteIdx: null as number | null,
      };
    }
    const h = computeHammingDistance(bytesA, bytesB);
    const targetByteIdx = Math.floor(clampedBitIndex / 8);
    return {
      flippedBits: h.flippedBits,
      byteA: bytesA[targetByteIdx],
      byteB: bytesB[targetByteIdx],
      targetByteIdx,
    };
  }, [bytesA, bytesB, clampedBitIndex]);

  const algoComparisons = useMemo(() => {
    return ALGO_ORDER.map((algo) => {
      const dA = digestPureSync(algo, bytesA);
      const dB = digestPureSync(algo, bytesB);
      const dist = computeHammingDistance(dA, dB);
      return {
        algo,
        spec: ALGO_SPECS[algo],
        hexA: bytesToHex(dA),
        hexB: bytesToHex(dB),
        ...dist,
        deltaFromIdeal: Math.abs(dist.avalanchePercent - 50),
      };
    });
  }, [bytesA, bytesB]);

  const handleRunMonteCarlo = () => {
    setIsRunningTrials(true);
    window.setTimeout(() => {
      const results = BENCH_ALGOS.map((algo) => {
        const baseDigest = digestPureSync(algo, bytesA);
        const samples: number[] = [];

        for (let t = 0; t < trialCount; t++) {
          // Deterministic + spread across all input bits + iteration salt if trials > totalInputBits
          const bitIdx = t % totalInputBits;
          const variant = new Uint8Array(bytesA);
          if (t >= totalInputBits) {
            const extraByte = Math.floor((t * 7) % variant.length);
            variant[extraByte] ^= (t & 0xff) || 1;
          }
          const flipped = flipBitInBytes(variant, bitIdx);
          const refBase = t >= totalInputBits ? digestPureSync(algo, variant) : baseDigest;
          const dFlip = digestPureSync(algo, flipped);
          const { avalanchePercent } = computeHammingDistance(refBase, dFlip);
          samples.push(avalanchePercent);
        }

        const mean = samples.reduce((acc, v) => acc + v, 0) / samples.length;
        const variance =
          samples.reduce((acc, v) => acc + (v - mean) ** 2, 0) / samples.length;
        const stdDev = Math.sqrt(variance);
        const min = Math.min(...samples);
        const max = Math.max(...samples);

        return {
          algo,
          meanPercent: mean,
          stdDevPercent: stdDev,
          minPercent: min,
          maxPercent: max,
          deviationFrom50: Math.abs(mean - 50),
        };
      });

      onMonteCarloComplete({
        trials: trialCount,
        baseInput: inputA,
        results,
      });
      setIsRunningTrials(false);
    }, 30);
  };

  return (
    <div className="space-y-8">
      {/* 1. Interactive Single-Bit Mutation & Bit-Diff Matrices */}
      <section className="bg-white border border-slate-200 rounded-xl p-6">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-5 border-b border-slate-200">
          <div>
            <h2 className="text-xl font-bold text-slate-900 tracking-tight">
              01. Лавиналық эффект (Strict Avalanche Criterion) талдауы
            </h2>
            <p className="text-sm text-slate-600 mt-1">
              Кіріс деректерінің дәл 1 битін өзгерткен кезде шығыс дайджестінің шамамен 50% биттерінің тәуелсіз инверсиялануын тексеріңіз.
            </p>
          </div>

          <div className="flex items-center gap-1 p-1 bg-slate-100 border border-slate-200 rounded-lg self-start lg:self-auto">
            <button
              type="button"
              onClick={() => setMutationMode('bitflip')}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                mutationMode === 'bitflip'
                  ? 'bg-white text-slate-900 shadow-sm'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              Дәл 1-бит инверсиясы
            </button>
            <button
              type="button"
              onClick={() => setMutationMode('manual')}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                mutationMode === 'manual'
                  ? 'bg-white text-slate-900 shadow-sm'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              Еркін мәтін салыстыру
            </button>
          </div>
        </div>

        {/* Input Controls */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 mt-5">
          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <label htmlFor="av-input-a" className="text-xs font-semibold text-slate-700">
                Кіріс A (Бастапқы хабарлама)
              </label>
              <span className="font-mono tabular-nums text-xs text-slate-500">
                {bytesA.length} байт · {totalInputBits} бит
              </span>
            </div>
            <input
              id="av-input-a"
              type="text"
              value={inputA}
              onChange={(e) => setInputA(e.target.value)}
              className="w-full px-3.5 py-2.5 text-sm font-mono bg-slate-50 border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-sky-500/30 focus:border-sky-600"
            />
          </div>

          {mutationMode === 'bitflip' ? (
            <div className="bg-slate-50 border border-slate-200 rounded-lg p-4 space-y-3">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-slate-700">
                  Инверсияланатын бит индексі
                </span>
                <div className="flex items-center gap-2">
                  <span className="font-mono tabular-nums text-xs font-semibold text-sky-700">
                    Бит #{clampedBitIndex} (Байт #{Math.floor(clampedBitIndex / 8)})
                  </span>
                  <button
                    type="button"
                    onClick={() =>
                      setFlipBitIndex(Math.floor(Math.random() * totalInputBits))
                    }
                    className="inline-flex items-center gap-1 px-2 py-1 text-xs font-medium text-slate-700 bg-white border border-slate-200 hover:bg-slate-100 rounded transition-colors cursor-pointer"
                  >
                    <Shuffle className="w-3 h-3" />
                    <span>Кездейсоқ</span>
                  </button>
                </div>
              </div>
              <input
                type="range"
                min={0}
                max={Math.max(0, totalInputBits - 1)}
                value={clampedBitIndex}
                onChange={(e) => setFlipBitIndex(Number(e.target.value))}
                aria-label="Бит индексі"
                className="w-full accent-sky-600 cursor-pointer"
              />
              {inputDiff.byteA !== null && inputDiff.byteB !== null && (
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono text-slate-700 pt-1">
                  <span>
                    Байт[{inputDiff.targetByteIdx}]:{' '}
                    <strong className="text-slate-900">
                      {inputDiff.byteA.toString(2).padStart(8, '0')}
                    </strong>{' '}
                    →{' '}
                    <strong className="text-sky-700">
                      {inputDiff.byteB.toString(2).padStart(8, '0')}
                    </strong>
                  </span>
                  <span className="text-slate-500">
                    Кіріс айырмасы: {inputDiff.flippedBits} бит
                  </span>
                </div>
              )}
            </div>
          ) : (
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <label htmlFor="av-input-b" className="text-xs font-semibold text-slate-700">
                  Кіріс B (Өзгертілген хабарлама)
                </label>
                <span className="font-mono tabular-nums text-xs text-slate-500">
                  {bytesB.length} байт ·{' '}
                  {inputDiff.flippedBits !== null
                    ? `Айырма: ${inputDiff.flippedBits} бит`
                    : 'Ұзындығы әртүрлі'}
                </span>
              </div>
              <input
                id="av-input-b"
                type="text"
                value={manualInputB}
                onChange={(e) => setManualInputB(e.target.value)}
                className="w-full px-3.5 py-2.5 text-sm font-mono bg-slate-50 border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-sky-500/30 focus:border-sky-600"
              />
            </div>
          )}
        </div>

        {/* 6-Algorithm Bit-Difference Heatmap Cards */}
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-5 mt-6">
          {algoComparisons.map((item) => {
            const isNearIdeal = item.deltaFromIdeal <= 5.0;
            const cols = item.totalBits === 160 ? 20 : 32;
            return (
              <div
                key={item.algo}
                className="border border-slate-200 rounded-xl p-4 bg-slate-50/50 flex flex-col justify-between gap-3"
              >
                <div>
                  <div className="flex items-baseline justify-between gap-2">
                    <h3 className="text-sm font-bold text-slate-900">
                      {item.spec.name}
                    </h3>
                    <span
                      className={`text-xs font-medium ${
                        isNearIdeal ? 'text-emerald-700' : 'text-amber-700'
                      }`}
                    >
                      {isNearIdeal ? '● Оңтайлы диффузия' : '▲ Статистикалық ауытқу'}
                    </span>
                  </div>
                  <p className="text-xs text-slate-500 font-mono mt-0.5">
                    {item.spec.construction} · {item.totalBits} бит
                  </p>
                </div>

                {/* Big KPI Row */}
                <div className="flex items-baseline justify-between border-y border-slate-200 py-2.5">
                  <div>
                    <span className="text-[11px] text-slate-500 block">
                      Лавиналық коэффициент (K_av)
                    </span>
                    <span className="text-2xl font-mono tabular-nums font-bold text-slate-900">
                      {item.avalanchePercent.toFixed(2)}%
                    </span>
                  </div>
                  <div className="text-right font-mono tabular-nums text-xs">
                    <div className="text-slate-700 font-medium">
                      d_H = {item.flippedBits} / {item.totalBits}
                    </div>
                    <div className="text-slate-500">
                      Δ50% = {item.deltaFromIdeal.toFixed(2)}%
                    </div>
                  </div>
                </div>

                {/* 2D Bit-Difference Heatmap */}
                <div>
                  <div className="flex items-center justify-between text-[11px] text-slate-500 mb-1.5">
                    <span>Биттік айырмашылық картасы (A ⊕ B)</span>
                    <span className="font-mono">
                      Көк = 1 ({item.flippedBits}) · Сұр = 0 ({item.totalBits - item.flippedBits})
                    </span>
                  </div>
                  <div
                    className="grid gap-[1px] bg-white p-1.5 border border-slate-200 rounded-md"
                    style={{
                      gridTemplateColumns: `repeat(${cols}, minmax(0, 1fr))`,
                    }}
                  >
                    {item.diffMask.map((bit, idx) => (
                      <div
                        key={idx}
                        className={`h-2 rounded-[1px] ${
                          bit === 1 ? 'bg-sky-600' : 'bg-slate-200'
                        }`}
                      />
                    ))}
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      </section>

      {/* 2. Statistical Monte Carlo SAC Experiment */}
      <section className="bg-white border border-slate-200 rounded-xl p-6">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-5 border-b border-slate-200">
          <div>
            <h2 className="text-xl font-bold text-slate-900 tracking-tight">
              02. Көп сынақты статистикалық бағалау (Monte Carlo SAC)
            </h2>
            <p className="text-sm text-slate-600 mt-1">
              N рет бірізді 1-биттік түрлендіру жүргізіп, орташа лавиналық коэффициентті (μ), стандартты ауытқуды (σ) және 50% эталоннан ауытқуды есептеңіз.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <select
              aria-label="Сынақ саны"
              value={trialCount}
              onChange={(e) => setTrialCount(Number(e.target.value))}
              className="px-3 py-2 text-xs font-semibold bg-white border border-slate-200 rounded-lg text-slate-800 cursor-pointer"
            >
              <option value={50}>50 сынақ</option>
              <option value={100}>100 сынақ</option>
              <option value={200}>200 сынақ</option>
            </select>

            <button
              type="button"
              onClick={handleRunMonteCarlo}
              disabled={isRunningTrials}
              className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-sky-700 hover:bg-sky-800 disabled:opacity-60 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <BarChart3 className="w-4 h-4" />
              <span>{isRunningTrials ? 'Есептелуде…' : 'Сериялық сынақты бастау'}</span>
            </button>
          </div>
        </div>

        {!monteCarlo ? (
          <div className="py-10 text-center text-sm text-slate-500">
            Эмпирикалық лавиналық үлестірімді алу үшін «Сериялық сынақты бастау» батырмасын басыңыз.
          </div>
        ) : (
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 mt-6">
            {/* SVG Range & Mean Chart around 50% Ideal Line */}
            <div className="lg:col-span-6 border border-slate-200 rounded-xl p-4 bg-slate-50/50">
              <div className="flex items-center justify-between mb-3">
                <h3 className="text-sm font-semibold text-slate-900">
                  Орташа K_av және min–max диапазоны (N = {monteCarlo.trials})
                </h3>
                <span className="text-xs font-mono text-slate-500">
                  Идеал SAC = 50.00%
                </span>
              </div>

              <svg viewBox="0 0 520 230" className="w-full h-auto">
                {/* Grid lines for 30%, 40%, 50%, 60%, 70% */}
                {[30, 40, 50, 60, 70].map((pct) => {
                  const x = 100 + ((pct - 25) / 50) * 390;
                  const is50 = pct === 50;
                  return (
                    <g key={pct}>
                      <line
                        x1={x}
                        y1={20}
                        x2={x}
                        y2={195}
                        stroke={is50 ? '#0284c7' : '#e2e8f0'}
                        strokeWidth={is50 ? 2 : 1}
                        strokeDasharray={is50 ? '4 3' : undefined}
                      />
                      <text
                        x={x}
                        y={214}
                        textAnchor="middle"
                        className="fill-slate-500 text-[11px] font-mono"
                      >
                        {pct}%
                      </text>
                    </g>
                  );
                })}

                {monteCarlo.results.map((r, idx) => {
                  const y = 46 + idx * 40;
                  const scaleX = (pct: number) =>
                    100 + ((Math.max(25, Math.min(75, pct)) - 25) / 50) * 390;
                  const xMin = scaleX(r.minPercent);
                  const xMax = scaleX(r.maxPercent);
                  const xMean = scaleX(r.meanPercent);
                  return (
                    <g key={r.algo}>
                      <text
                        x={12}
                        y={y + 4}
                        className="fill-slate-800 text-[12px] font-semibold"
                      >
                        {r.algo}
                      </text>
                      {/* Min-Max Whisker */}
                      <line
                        x1={xMin}
                        y1={y}
                        x2={xMax}
                        y2={y}
                        stroke="#94a3b8"
                        strokeWidth={3}
                        strokeLinecap="round"
                      />
                      <circle cx={xMin} cy={y} r={3.5} fill="#64748b" />
                      <circle cx={xMax} cy={y} r={3.5} fill="#64748b" />
                      {/* Mean Marker */}
                      <circle cx={xMean} cy={y} r={6} fill="#0284c7" />
                      <text
                        x={xMean}
                        y={y - 11}
                        textAnchor="middle"
                        className="fill-slate-900 text-[10px] font-mono font-semibold"
                      >
                        {r.meanPercent.toFixed(2)}%
                      </text>
                    </g>
                  );
                })}
              </svg>
            </div>

            {/* Tabular Summary */}
            <div className="lg:col-span-6 overflow-x-auto border border-slate-200 rounded-xl p-4">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-200 text-slate-500 font-semibold">
                    <th className="py-2.5 pr-3">Алгоритм</th>
                    <th className="py-2.5 px-3 text-right">Орташа (μ)</th>
                    <th className="py-2.5 px-3 text-right">Ауытқу (σ)</th>
                    <th className="py-2.5 px-3 text-right">Min / Max</th>
                    <th className="py-2.5 pl-3 text-right">|μ − 50%|</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 font-mono tabular-nums">
                  {monteCarlo.results.map((r) => (
                    <tr key={r.algo} className="hover:bg-slate-50">
                      <td className="py-3 pr-3 font-sans font-semibold text-slate-900">
                        {r.algo}
                      </td>
                      <td className="py-3 px-3 text-right font-semibold text-slate-900">
                        {r.meanPercent.toFixed(3)}%
                      </td>
                      <td className="py-3 px-3 text-right text-slate-700">
                        ±{r.stdDevPercent.toFixed(2)}%
                      </td>
                      <td className="py-3 px-3 text-right text-slate-600">
                        {r.minPercent.toFixed(1)}% – {r.maxPercent.toFixed(1)}%
                      </td>
                      <td className="py-3 pl-3 text-right font-semibold text-sky-700">
                        {r.deviationFrom50.toFixed(3)}%
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
              <p className="text-xs text-slate-500 mt-4 leading-relaxed">
                Теориялық биномиалды үлестірім бойынша N=256 биттік хэш үшін идеал стандартты ауытқу σ ≈ 3.125%, ал N=512 бит үшін σ ≈ 2.210% құрайды. Тәжірибе нәтижелері SHA-2 және SHA-3 функцияларының жоғары диффузиялық қасиетін растайды.
              </p>
            </div>
          </div>
        )}
      </section>
    </div>
  );
};
