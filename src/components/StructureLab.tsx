import React, { useEffect, useMemo, useState } from 'react';
import {
  ChevronLeft,
  ChevronRight,
  Pause,
  Play,
  RotateCcw,
  ShieldCheck,
} from 'lucide-react';
import {
  ALGO_ORDER,
  ALGO_SPECS,
  NistVerificationResult,
  bytesToHex,
  sha256WithTrace,
  sha3_256WithTrace,
  utf8ToBytes,
  verifyNistVectors,
} from '../crypto/shaAlgorithms';

type ModelMode = 'SHA-256' | 'SHA3-256';

const PRESET_INPUTS = [
  { label: 'Стандартты ("abc")', value: 'abc' },
  { label: 'Кириллица ("Сәлем, SHA!")', value: 'Сәлем, SHA!' },
  { label: 'Талдау блогы', value: 'Криптографиялық хэш-функциялардың құрылымы' },
];

const REG_NAMES = ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h'] as const;

function hex32(n: number): string {
  return (n >>> 0).toString(16).padStart(8, '0');
}

function hex64(n: bigint): string {
  return n.toString(16).padStart(16, '0');
}

export const StructureLab: React.FC = () => {
  const [selectedInput, setSelectedInput] = useState<string>('abc');
  const [modelMode, setModelMode] = useState<ModelMode>('SHA-256');
  const [sha256Round, setSha256Round] = useState<number>(0);
  const [sha3Round, setSha3Round] = useState<number>(0);
  const [isPlaying, setIsPlaying] = useState<boolean>(false);
  const [nistResults, setNistResults] = useState<NistVerificationResult[] | null>(null);

  const inputBytes = useMemo(() => utf8ToBytes(selectedInput), [selectedInput]);
  const sha256Trace = useMemo(() => sha256WithTrace(inputBytes), [inputBytes]);
  const sha3Trace = useMemo(() => sha3_256WithTrace(inputBytes), [inputBytes]);

  useEffect(() => {
    setIsPlaying(false);
    setSha256Round(0);
    setSha3Round(0);
  }, [selectedInput, modelMode]);

  useEffect(() => {
    if (!isPlaying) return;
    const maxRound = modelMode === 'SHA-256' ? 63 : 23;
    const timer = window.setInterval(() => {
      if (modelMode === 'SHA-256') {
        setSha256Round((prev) => {
          if (prev >= maxRound) {
            setIsPlaying(false);
            return prev;
          }
          return prev + 1;
        });
      } else {
        setSha3Round((prev) => {
          if (prev >= maxRound) {
            setIsPlaying(false);
            return prev;
          }
          return prev + 1;
        });
      }
    }, 220);

    return () => window.clearInterval(timer);
  }, [isPlaying, modelMode]);

  const currentSha256Snap = sha256Trace.rounds[sha256Round] ?? sha256Trace.rounds[0];
  const currentSha3Snap = sha3Trace.rounds[sha3Round] ?? sha3Trace.rounds[0];

  const handleVerifyNist = () => {
    setNistResults(verifyNistVectors());
  };

  const maxRounds = modelMode === 'SHA-256' ? 63 : 23;
  const currentRound = modelMode === 'SHA-256' ? sha256Round : sha3Round;
  const setRound = modelMode === 'SHA-256' ? setSha256Round : setSha3Round;

  return (
    <div className="space-y-8">
      {/* 1. Structural Architecture Matrix */}
      <section className="bg-white border border-slate-200 rounded-xl p-6">
        <div className="flex flex-col md:flex-row md:items-end justify-between gap-4 pb-5 border-b border-slate-200">
          <div>
            <h2 className="text-xl font-bold text-slate-900 tracking-tight">
              01. SHA тобы алгоритмдерінің құрылымдық сипаттамалары
            </h2>
            <p className="text-sm text-slate-600 mt-1 max-w-3xl">
              Merkle–Damgård итерациялық сұлбасы (SHA-1, SHA-2) мен Keccak губка конструкциясының (SHA-3) ішкі күй өлшемі, блок форматы және криптотөзімділік параметрлері.
            </p>
          </div>
          <button
            type="button"
            onClick={handleVerifyNist}
            className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-slate-800 bg-slate-100 hover:bg-slate-200 border border-slate-200 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <ShieldCheck className="w-4 h-4 text-sky-700" />
            <span>NIST векторларын тексеру</span>
          </button>
        </div>

        <div className="overflow-x-auto mt-5">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 text-xs font-semibold text-slate-500">
                <th className="py-3 pr-4">Алгоритм</th>
                <th className="py-3 px-4">Стандарт</th>
                <th className="py-3 px-4">Конструкция</th>
                <th className="py-3 px-4 text-right">Дайджест (бит)</th>
                <th className="py-3 px-4 text-right">Блок / Rate (бит)</th>
                <th className="py-3 px-4 text-right">Ішкі күй (бит)</th>
                <th className="py-3 px-4 text-right">Раундтар</th>
                <th className="py-3 px-4">Коллизияға төзімділік</th>
                <th className="py-3 pl-4">Мәртебе</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-sm">
              {ALGO_ORDER.map((id) => {
                const spec = ALGO_SPECS[id];
                const isDeprecated = spec.id === 'SHA-1';
                const isModern = spec.family === 'SHA-3';
                return (
                  <tr key={id} className="hover:bg-slate-50/80 transition-colors">
                    <td className="py-3.5 pr-4 font-semibold text-slate-900 whitespace-nowrap">
                      {spec.name}
                    </td>
                    <td className="py-3.5 px-4 font-mono text-xs text-slate-600 whitespace-nowrap">
                      {spec.standard} · {spec.year}
                    </td>
                    <td className="py-3.5 px-4 text-slate-700 whitespace-nowrap">
                      {spec.construction}
                    </td>
                    <td className="py-3.5 px-4 text-right font-mono tabular-nums text-slate-900 font-medium">
                      {spec.digestBits}
                    </td>
                    <td className="py-3.5 px-4 text-right font-mono tabular-nums text-slate-700">
                      {spec.blockOrRateBits}
                      {spec.capacityBits ? ` (c=${spec.capacityBits})` : ''}
                    </td>
                    <td className="py-3.5 px-4 text-right font-mono tabular-nums text-slate-700">
                      {spec.internalStateBits}
                    </td>
                    <td className="py-3.5 px-4 text-right font-mono tabular-nums text-slate-700">
                      {spec.rounds}
                    </td>
                    <td className="py-3.5 px-4 font-mono text-xs text-slate-700 whitespace-nowrap">
                      {spec.collisionSecurityBits}
                    </td>
                    <td className="py-3.5 pl-4 whitespace-nowrap text-xs font-medium">
                      {isDeprecated ? (
                        <span className="text-rose-700">✖ {spec.status}</span>
                      ) : isModern ? (
                        <span className="text-sky-700">● {spec.status}</span>
                      ) : (
                        <span className="text-emerald-700">● {spec.status}</span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>

        {nistResults && (
          <div className="mt-5 pt-5 border-t border-slate-200">
            <div className="flex items-center justify-between mb-3">
              <p className="text-xs font-semibold text-slate-700">
                NIST FIPS 180-4 / FIPS 202 стандарттық бақылау тесті (кіріс: "abc")
              </p>
              <button
                type="button"
                onClick={() => setNistResults(null)}
                className="text-xs text-slate-500 hover:text-slate-900 cursor-pointer"
              >
                Жасыру
              </button>
            </div>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              {nistResults.map((res) => (
                <div
                  key={res.algo}
                  className="bg-slate-50 border border-slate-200 rounded-lg p-3 text-xs"
                >
                  <div className="flex items-center justify-between mb-1">
                    <span className="font-semibold text-slate-900">{res.algo}</span>
                    <span className={res.passed ? 'text-emerald-700 font-medium' : 'text-rose-700 font-medium'}>
                      {res.passed ? '● NIST сәйкес' : '✖ Сәйкессіздік'}
                    </span>
                  </div>
                  <p className="font-mono text-[11px] text-slate-600 break-all">
                    {res.actual}
                  </p>
                </div>
              ))}
            </div>
          </div>
        )}
      </section>

      {/* 2. Interactive Structural Stepper */}
      <section className="bg-white border border-slate-200 rounded-xl p-6">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-5 border-b border-slate-200">
          <div>
            <h2 className="text-xl font-bold text-slate-900 tracking-tight">
              02. Ішкі раундтық түрлендіру және күй матрицасының моделі
            </h2>
            <p className="text-sm text-slate-600 mt-1">
              Merkle–Damgård блоктық толтыруын, 64-раундты қысу тіркеуіштерін (SHA-256) және Keccak-f[1600] губка матрицасын (SHA-3-256) қадамдап зерттеңіз.
            </p>
          </div>

          <div className="flex items-center gap-1 p-1 bg-slate-100 border border-slate-200 rounded-lg self-start lg:self-auto">
            <button
              type="button"
              onClick={() => setModelMode('SHA-256')}
              className={`px-3.5 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                modelMode === 'SHA-256'
                  ? 'bg-white text-slate-900 shadow-sm'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              SHA-256 (Merkle–Damgård)
            </button>
            <button
              type="button"
              onClick={() => setModelMode('SHA3-256')}
              className={`px-3.5 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                modelMode === 'SHA3-256'
                  ? 'bg-white text-slate-900 shadow-sm'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              SHA-3-256 (Sponge · Keccak)
            </button>
          </div>
        </div>

        {/* Input & Playback Controls */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 mt-5">
          <div className="lg:col-span-5 space-y-4">
            <div>
              <label htmlFor="structure-input" className="block text-xs font-semibold text-slate-700 mb-1.5">
                Зерттелетін кіріс хабарламасы (UTF-8)
              </label>
              <input
                id="structure-input"
                type="text"
                value={selectedInput}
                onChange={(e) => setSelectedInput(e.target.value)}
                placeholder="Мәтінді енгізіңіз..."
                className="w-full px-3.5 py-2.5 text-sm bg-slate-50 border border-slate-200 rounded-lg font-mono focus:outline-none focus:ring-2 focus:ring-sky-500/30 focus:border-sky-600"
              />
              <div className="flex flex-wrap items-center gap-2 mt-2">
                {PRESET_INPUTS.map((p) => (
                  <button
                    key={p.label}
                    type="button"
                    onClick={() => setSelectedInput(p.value)}
                    className="px-2.5 py-1 text-xs text-slate-600 hover:text-slate-900 bg-slate-100 hover:bg-slate-200 rounded-md transition-colors cursor-pointer"
                  >
                    {p.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="bg-slate-50 border border-slate-200 rounded-lg p-4 space-y-3">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-slate-700">
                  Раунд қадамын басқару
                </span>
                <span className="font-mono tabular-nums text-xs font-semibold text-sky-700">
                  t = {currentRound} / {maxRounds}
                </span>
              </div>

              <input
                type="range"
                min={0}
                max={maxRounds}
                value={currentRound}
                onChange={(e) => {
                  setIsPlaying(false);
                  setRound(Number(e.target.value));
                }}
                aria-label="Раунд нөмірі"
                className="w-full accent-sky-600 cursor-pointer"
              />

              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => {
                    if (currentRound >= maxRounds) setRound(0);
                    setIsPlaying((v) => !v);
                  }}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-sky-700 hover:bg-sky-800 rounded-md transition-colors cursor-pointer"
                >
                  {isPlaying ? <Pause className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
                  <span>{isPlaying ? 'Кідірту' : 'Іске қосу'}</span>
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setIsPlaying(false);
                    setRound(Math.max(0, currentRound - 1));
                  }}
                  disabled={currentRound === 0}
                  className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-200 hover:bg-slate-100 disabled:opacity-40 rounded-md transition-colors cursor-pointer"
                >
                  <ChevronLeft className="w-3.5 h-3.5" />
                  <span>Артқа</span>
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setIsPlaying(false);
                    setRound(Math.min(maxRounds, currentRound + 1));
                  }}
                  disabled={currentRound === maxRounds}
                  className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-200 hover:bg-slate-100 disabled:opacity-40 rounded-md transition-colors cursor-pointer"
                >
                  <span>Алға</span>
                  <ChevronRight className="w-3.5 h-3.5" />
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setIsPlaying(false);
                    setRound(0);
                  }}
                  className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-slate-600 hover:text-slate-900 ml-auto cursor-pointer"
                >
                  <RotateCcw className="w-3.5 h-3.5" />
                  <span>Басына</span>
                </button>
              </div>
            </div>

            <div className="bg-slate-50 border border-slate-200 rounded-lg p-4">
              <p className="text-xs font-semibold text-slate-700 mb-1.5">
                Қорытынды криптографиялық дайджест ({modelMode})
              </p>
              <p className="font-mono text-xs text-slate-900 break-all leading-relaxed select-all">
                {bytesToHex(modelMode === 'SHA-256' ? sha256Trace.digest : sha3Trace.digest)}
              </p>
              <p className="text-xs text-slate-500 mt-2 font-mono tabular-nums">
                Кіріс: {sha256Trace.inputByteLength} байт ({sha256Trace.inputBitLength} бит) · Блок саны:{' '}
                {modelMode === 'SHA-256' ? sha256Trace.blockCount : sha3Trace.blockCount}
              </p>
            </div>
          </div>

          {/* Right Stage: Internal Model Visualization */}
          <div className="lg:col-span-7 space-y-5">
            {modelMode === 'SHA-256' ? (
              <>
                {/* Padding 64-byte Block Grid */}
                <div className="border border-slate-200 rounded-lg p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
                    <h3 className="text-sm font-semibold text-slate-900">
                      1-блокты толтыру құрылымы (512 бит = 64 байт)
                    </h3>
                    <div className="flex flex-wrap items-center gap-3 text-xs text-slate-600">
                      <span className="inline-flex items-center gap-1.5">
                        <span className="w-2.5 h-2.5 rounded-xs bg-sky-600 inline-block" />
                        Деректер ({Math.min(sha256Trace.inputByteLength, 55)} Б)
                      </span>
                      <span className="inline-flex items-center gap-1.5">
                        <span className="w-2.5 h-2.5 rounded-xs bg-amber-500 inline-block" />
                        0x80 маркері
                      </span>
                      <span className="inline-flex items-center gap-1.5">
                        <span className="w-2.5 h-2.5 rounded-xs bg-slate-200 inline-block" />
                        0x00 толтыру
                      </span>
                      <span className="inline-flex items-center gap-1.5">
                        <span className="w-2.5 h-2.5 rounded-xs bg-emerald-600 inline-block" />
                        64-бит ұзындық
                      </span>
                    </div>
                  </div>
                  <div className="grid grid-cols-8 sm:grid-cols-16 gap-1">
                    {Array.from(sha256Trace.firstBlockBytes).map((byteVal, idx) => {
                      const msgLen = sha256Trace.inputByteLength;
                      let cellClass = 'bg-slate-100 text-slate-500 border-slate-200';
                      if (idx < msgLen && sha256Trace.blockCount === 1) {
                        cellClass = 'bg-sky-50 text-sky-900 border-sky-200 font-semibold';
                      } else if (sha256Trace.blockCount > 1 && idx < 64) {
                        cellClass = 'bg-sky-50 text-sky-900 border-sky-200 font-semibold';
                      } else if (sha256Trace.blockCount === 1 && idx === msgLen) {
                        cellClass = 'bg-amber-50 text-amber-800 border-amber-300 font-semibold';
                      } else if (sha256Trace.blockCount === 1 && idx >= 56) {
                        cellClass = 'bg-emerald-50 text-emerald-800 border-emerald-200 font-semibold';
                      }
                      return (
                        <div
                          key={idx}
                          title={`Байт #${idx}: 0x${byteVal.toString(16).padStart(2, '0')}`}
                          className={`border rounded text-[10px] font-mono tabular-nums text-center py-1 ${cellClass}`}
                        >
                          {byteVal.toString(16).padStart(2, '0')}
                        </div>
                      );
                    })}
                  </div>
                </div>

                {/* Round Equations & Registers */}
                <div className="border border-slate-200 rounded-lg p-4 space-y-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h3 className="text-sm font-semibold text-slate-900">
                      Қысу функциясының раундтық күйі (t = {currentSha256Snap.round})
                    </h3>
                    <span className="text-xs font-mono text-slate-500">
                      W[{currentSha256Snap.round}] = 0x{hex32(currentSha256Snap.w)} · K[{currentSha256Snap.round}] = 0x{hex32(currentSha256Snap.k)}
                    </span>
                  </div>

                  {/* Logical Intermediate Values */}
                  <div className="grid grid-cols-2 sm:grid-cols-3 gap-2.5 text-xs">
                    <div className="bg-slate-50 border border-slate-200 rounded-md p-2.5">
                      <span className="text-slate-500 block">Σ0(a)</span>
                      <span className="font-mono font-semibold text-slate-900">0x{hex32(currentSha256Snap.s0)}</span>
                    </div>
                    <div className="bg-slate-50 border border-slate-200 rounded-md p-2.5">
                      <span className="text-slate-500 block">Σ1(e)</span>
                      <span className="font-mono font-semibold text-slate-900">0x{hex32(currentSha256Snap.s1)}</span>
                    </div>
                    <div className="bg-slate-50 border border-slate-200 rounded-md p-2.5">
                      <span className="text-slate-500 block">Ch(e,f,g)</span>
                      <span className="font-mono font-semibold text-slate-900">0x{hex32(currentSha256Snap.ch)}</span>
                    </div>
                    <div className="bg-slate-50 border border-slate-200 rounded-md p-2.5">
                      <span className="text-slate-500 block">Maj(a,b,c)</span>
                      <span className="font-mono font-semibold text-slate-900">0x{hex32(currentSha256Snap.maj)}</span>
                    </div>
                    <div className="bg-sky-50 border border-sky-200 rounded-md p-2.5">
                      <span className="text-sky-700 block">T1 = h+Σ1+Ch+K+W</span>
                      <span className="font-mono font-semibold text-sky-950">0x{hex32(currentSha256Snap.t1)}</span>
                    </div>
                    <div className="bg-sky-50 border border-sky-200 rounded-md p-2.5">
                      <span className="text-sky-700 block">T2 = Σ0 + Maj</span>
                      <span className="font-mono font-semibold text-sky-950">0x{hex32(currentSha256Snap.t2)}</span>
                    </div>
                  </div>

                  {/* 8 Working Registers Before -> After */}
                  <div className="overflow-x-auto">
                    <table className="w-full text-xs border-collapse">
                      <thead>
                        <tr className="border-b border-slate-200 text-slate-500">
                          <th className="py-1.5 text-left font-medium">Тіркеуіш</th>
                          <th className="py-1.5 text-left font-medium">Раундқа дейін</th>
                          <th className="py-1.5 text-left font-medium">Раундтан кейін</th>
                          <th className="py-1.5 text-left font-medium">Өзгеріс сипаты</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100 font-mono">
                        {REG_NAMES.map((regName, idx) => {
                          const before = currentSha256Snap.regsBefore[idx];
                          const after = currentSha256Snap.regsAfter[idx];
                          const isUpdatedNew = idx === 0 || idx === 4;
                          return (
                            <tr key={regName}>
                              <td className="py-1.5 font-semibold text-slate-900">{regName}</td>
                              <td className="py-1.5 text-slate-600">0x{hex32(before)}</td>
                              <td className={`py-1.5 font-semibold ${isUpdatedNew ? 'text-sky-700' : 'text-slate-900'}`}>
                                0x{hex32(after)}
                              </td>
                              <td className="py-1.5 font-sans text-slate-500">
                                {idx === 0
                                  ? 'T1 + T2 (жаңа мән)'
                                  : idx === 4
                                  ? 'd + T1 (жаңа мән)'
                                  : `Ығысу (${REG_NAMES[idx - 1]} → ${regName})`}
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                </div>
              </>
            ) : (
              <>
                {/* SHA-3 Sponge Parameters */}
                <div className="border border-slate-200 rounded-lg p-4 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h3 className="text-sm font-semibold text-slate-900">
                      Губка архитектурасы: 1600-биттік күйді бөлу (r + c = 1600)
                    </h3>
                    <span className="font-mono text-xs text-slate-600">
                      r = 1088 бит (17 жолақ) · c = 512 бит (8 жолақ)
                    </span>
                  </div>
                  <div className="w-full h-7 rounded-md overflow-hidden flex border border-slate-200 text-xs font-medium">
                    <div
                      style={{ width: '68%' }}
                      className="bg-sky-600 text-white flex items-center justify-center whitespace-nowrap px-2"
                    >
                      Сіңіру жылдамдығы r = 1088 бит (68%)
                    </div>
                    <div
                      style={{ width: '32%' }}
                      className="bg-slate-800 text-slate-100 flex items-center justify-center whitespace-nowrap px-2"
                    >
                      Сыйымдылық c = 512 бит (32%)
                    </div>
                  </div>
                  <p className="text-xs text-slate-600">
                    Алдымен r-бөлігіне хабарлама блоктары XOR арқылы сіңіріледі (pad10*1 = 0x06...0x80), содан кейін Keccak-f[1600] 24 пермутация раунды (θ → ρ → π → χ → ι) орындалады. Сыйымдылық (c) сыртқы бақылаушыдан оқшауланып, ұзындықты кеңейту шабуылын болдырмайды.
                  </p>
                </div>

                {/* 5x5 State Matrix */}
                <div className="border border-slate-200 rounded-lg p-4 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h3 className="text-sm font-semibold text-slate-900">
                      Keccak-f[1600] 5×5 күй матрицасы (64-биттік жолақтар, r = {currentSha3Snap.round})
                    </h3>
                    <span className="font-mono text-xs text-slate-600">
                      RC[{currentSha3Snap.round}] = 0x{hex64(currentSha3Snap.rc)}
                    </span>
                  </div>
                  <div className="grid grid-cols-5 gap-2">
                    {Array.from({ length: 5 }).map((_, y) =>
                      Array.from({ length: 5 }).map((__, x) => {
                        const laneIdx = x + 5 * y;
                        const val = currentSha3Snap.stateLanes[laneIdx];
                        const isRate = laneIdx < 17;
                        return (
                          <div
                            key={`${x}-${y}`}
                            className={`border rounded-md p-2 ${
                              isRate
                                ? 'bg-sky-50/70 border-sky-200'
                                : 'bg-slate-50 border-slate-200'
                            }`}
                          >
                            <div className="flex items-center justify-between text-[10px] mb-1">
                              <span className="font-mono text-slate-500">
                                A[{x},{y}]
                              </span>
                              <span className={isRate ? 'text-sky-700 font-medium' : 'text-slate-500'}>
                                {isRate ? 'r' : 'c'}
                              </span>
                            </div>
                            <div className="font-mono text-[11px] font-medium text-slate-900 truncate" title={`0x${hex64(val)}`}>
                              {hex64(val)}
                            </div>
                          </div>
                        );
                      })
                    )}
                  </div>
                </div>
              </>
            )}
          </div>
        </div>
      </section>
    </div>
  );
};
