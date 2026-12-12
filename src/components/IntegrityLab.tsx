import React, { useMemo, useRef, useState } from 'react';
import {
  CheckCircle2,
  FileUp,
  RotateCcw,
  ShieldAlert,
  Zap,
} from 'lucide-react';
import {
  ALGO_ORDER,
  ALGO_SPECS,
  ShaAlgorithmId,
  bytesToHex,
  computeHammingDistance,
  digestPureSync,
  utf8ToBytes,
} from '../crypto/shaAlgorithms';

export interface IntegrityAuditRecord {
  id: string;
  timestamp: string;
  sourceName: string;
  algorithm: ShaAlgorithmId;
  byteLength: number;
  expectedHash: string;
  actualHash: string;
  intact: boolean;
  flippedBits: number;
  totalBits: number;
}

interface IntegrityLabProps {
  auditLog: IntegrityAuditRecord[];
  onAddAuditRecord: (record: IntegrityAuditRecord) => void;
  onClearAuditLog: () => void;
}

const DEFAULT_PAYLOAD = `{
  "document_id": "KZ-SEC-2026-041",
  "sender": "Орталық түйін",
  "amount_kzt": 1450000,
  "status": "APPROVED"
}`;

export const IntegrityLab: React.FC<IntegrityLabProps> = ({
  auditLog,
  onAddAuditRecord,
  onClearAuditLog,
}) => {
  const [mode, setMode] = useState<'text' | 'file'>('text');
  const [algorithm, setAlgorithm] = useState<ShaAlgorithmId>('SHA-256');

  // Text mode states
  const [originalText, setOriginalText] = useState<string>(DEFAULT_PAYLOAD);
  const [receivedText, setReceivedText] = useState<string>(DEFAULT_PAYLOAD);

  // File mode states
  const [refFileInfo, setRefFileInfo] = useState<{
    name: string;
    size: number;
    digest: Uint8Array;
  } | null>(null);
  const [checkFileInfo, setCheckFileInfo] = useState<{
    name: string;
    size: number;
    digest: Uint8Array;
  } | null>(null);

  const refFileInput = useRef<HTMLInputElement | null>(null);
  const checkFileInput = useRef<HTMLInputElement | null>(null);

  const originalBytes = useMemo(() => utf8ToBytes(originalText), [originalText]);
  const receivedBytes = useMemo(() => utf8ToBytes(receivedText), [receivedText]);

  const expectedDigest = useMemo(() => {
    if (mode === 'file') return refFileInfo?.digest ?? null;
    return digestPureSync(algorithm, originalBytes);
  }, [mode, refFileInfo, algorithm, originalBytes]);

  const actualDigest = useMemo(() => {
    if (mode === 'file') return checkFileInfo?.digest ?? null;
    return digestPureSync(algorithm, receivedBytes);
  }, [mode, checkFileInfo, algorithm, receivedBytes]);

  const comparison = useMemo(() => {
    if (!expectedDigest || !actualDigest) return null;
    const expectedHex = bytesToHex(expectedDigest);
    const actualHex = bytesToHex(actualDigest);
    const hamming = computeHammingDistance(expectedDigest, actualDigest);
    return {
      expectedHex,
      actualHex,
      intact: expectedHex === actualHex,
      ...hamming,
    };
  }, [expectedDigest, actualDigest]);

  const handleTamperSingleChar = () => {
    if (receivedText.length === 0) {
      setReceivedText('a');
      return;
    }
    const idx = Math.floor(receivedText.length / 2);
    const code = receivedText.charCodeAt(idx);
    const toggled = String.fromCharCode(code ^ 1);
    setReceivedText(
      receivedText.slice(0, idx) + toggled + receivedText.slice(idx + 1)
    );
  };

  const handleTamperWhitespace = () => {
    setReceivedText((prev) => prev + ' ');
  };

  const handleRestoreText = () => {
    setReceivedText(originalText);
  };

  const handleFileRead = async (
    file: File,
    target: 'ref' | 'check'
  ) => {
    const buffer = await file.arrayBuffer();
    const bytes = new Uint8Array(buffer);
    const digest = digestPureSync(algorithm, bytes);
    const info = { name: file.name, size: file.size, digest };
    if (target === 'ref') {
      setRefFileInfo(info);
    } else {
      setCheckFileInfo(info);
    }
  };

  const handleRehashFilesForAlgo = (newAlgo: ShaAlgorithmId) => {
    setAlgorithm(newAlgo);
    // Clear file cache when switching algorithm in file mode so user doesn't compare mismatched algo digests
    if (mode === 'file') {
      setRefFileInfo(null);
      setCheckFileInfo(null);
    }
  };

  const handleRecordAudit = () => {
    if (!comparison) return;
    const now = new Date();
    const timeStr = now.toLocaleTimeString('kk-KZ', { hour12: false });
    onAddAuditRecord({
      id: `${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      timestamp: timeStr,
      sourceName:
        mode === 'file'
          ? `${refFileInfo?.name ?? 'Файл'} → ${checkFileInfo?.name ?? 'Тексеріс'}`
          : `Мәтін пакеті (${receivedBytes.length} Б)`,
      algorithm,
      byteLength: mode === 'file' ? checkFileInfo?.size ?? 0 : receivedBytes.length,
      expectedHash: comparison.expectedHex,
      actualHash: comparison.actualHex,
      intact: comparison.intact,
      flippedBits: comparison.flippedBits,
      totalBits: comparison.totalBits,
    });
  };

  return (
    <div className="space-y-8">
      {/* Main Integrity Model Workspace */}
      <section className="bg-white border border-slate-200 rounded-xl p-6">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-5 border-b border-slate-200">
          <div>
            <h2 className="text-xl font-bold text-slate-900 tracking-tight">
              01. Деректер тұтастығын бақылаудың бағдарламалық моделі
            </h2>
            <p className="text-sm text-slate-600 mt-1">
              Эталонды бақылау сомасын тіркеп, деректерді тасымалдау арнасында бұрмалану (MITM, кездейсоқ бит қатесі) бар-жоғын тексеріңіз.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <div className="flex items-center gap-1 p-1 bg-slate-100 border border-slate-200 rounded-lg">
              <button
                type="button"
                onClick={() => setMode('text')}
                className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  mode === 'text'
                    ? 'bg-white text-slate-900 shadow-sm'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                Мәтіндік пакет
              </button>
              <button
                type="button"
                onClick={() => setMode('file')}
                className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  mode === 'file'
                    ? 'bg-white text-slate-900 shadow-sm'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                Файлды тексеру
              </button>
            </div>

            <select
              aria-label="Алгоритмді таңдау"
              value={algorithm}
              onChange={(e) => handleRehashFilesForAlgo(e.target.value as ShaAlgorithmId)}
              className="px-3 py-2 text-xs font-semibold bg-white border border-slate-200 rounded-lg text-slate-800 focus:outline-none focus:ring-2 focus:ring-sky-500/30 cursor-pointer"
            >
              {ALGO_ORDER.map((id) => (
                <option key={id} value={id}>
                  {ALGO_SPECS[id].name} ({ALGO_SPECS[id].digestBits} бит)
                </option>
              ))}
            </select>
          </div>
        </div>

        {/* Two-Column Sender vs Receiver Comparison */}
        {mode === 'text' ? (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 mt-6">
            {/* Reference Sender Payload */}
            <div className="space-y-3">
              <div className="flex items-center justify-between">
                <label htmlFor="ref-payload" className="text-sm font-semibold text-slate-900">
                  1. Бастапқы эталонды деректер (Жіберуші)
                </label>
                <span className="font-mono tabular-nums text-xs text-slate-500">
                  {originalBytes.length} байт ({originalBytes.length * 8} бит)
                </span>
              </div>
              <textarea
                id="ref-payload"
                rows={7}
                value={originalText}
                onChange={(e) => setOriginalText(e.target.value)}
                className="w-full p-3.5 text-xs font-mono leading-relaxed bg-slate-50 border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-sky-500/30 focus:border-sky-600"
              />
              <div className="bg-slate-50 border border-slate-200 rounded-lg p-3">
                <span className="text-xs font-medium text-slate-500 block mb-1">
                  Эталонды бақылау сомасы ({algorithm})
                </span>
                <code className="text-xs font-mono text-slate-900 break-all select-all">
                  {comparison?.expectedHex}
                </code>
              </div>
            </div>

            {/* Received Channel Payload */}
            <div className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <label htmlFor="recv-payload" className="text-sm font-semibold text-slate-900">
                  2. Қабылданған деректер (Бақылау арнасы)
                </label>
                <span className="font-mono tabular-nums text-xs text-slate-500">
                  {receivedBytes.length} байт ({receivedBytes.length * 8} бит)
                </span>
              </div>
              <textarea
                id="recv-payload"
                rows={7}
                value={receivedText}
                onChange={(e) => setReceivedText(e.target.value)}
                className="w-full p-3.5 text-xs font-mono leading-relaxed bg-white border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-sky-500/30 focus:border-sky-600"
              />
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={handleTamperSingleChar}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-amber-800 bg-amber-50 hover:bg-amber-100 border border-amber-200 rounded-md transition-colors cursor-pointer"
                >
                  <Zap className="w-3.5 h-3.5" />
                  <span>1 битты бұрмалау</span>
                </button>
                <button
                  type="button"
                  onClick={handleTamperWhitespace}
                  className="px-3 py-1.5 text-xs font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 rounded-md transition-colors cursor-pointer"
                >
                  Бос орын қосу
                </button>
                <button
                  type="button"
                  onClick={handleRestoreText}
                  className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-medium text-slate-700 hover:text-slate-900 ml-auto cursor-pointer"
                >
                  <RotateCcw className="w-3.5 h-3.5" />
                  <span>Эталонмен теңестіру</span>
                </button>
              </div>
            </div>
          </div>
        ) : (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 mt-6">
            {/* Reference File */}
            <div className="border border-dashed border-slate-300 rounded-xl p-6 bg-slate-50/70 flex flex-col justify-between gap-4">
              <div>
                <h3 className="text-sm font-semibold text-slate-900">
                  1. Эталонды файлды жүктеу
                </h3>
                <p className="text-xs text-slate-500 mt-1">
                  Кез келген жергілікті файлды таңдаңыз (деректер тек браузерде өңделеді).
                </p>
              </div>

              <input
                ref={refFileInput}
                type="file"
                className="hidden"
                onChange={(e) => {
                  const file = e.target.files?.[0];
                  if (file) void handleFileRead(file, 'ref');
                }}
              />
              <button
                type="button"
                onClick={() => refFileInput.current?.click()}
                className="inline-flex items-center justify-center gap-2 px-4 py-2.5 text-xs font-medium text-slate-800 bg-white border border-slate-200 hover:bg-slate-100 rounded-lg transition-colors cursor-pointer"
              >
                <FileUp className="w-4 h-4 text-sky-700" />
                <span>{refFileInfo ? 'Басқа эталон файл таңдау' : 'Эталон файлды таңдау'}</span>
              </button>

              {refFileInfo && (
                <div className="bg-white border border-slate-200 rounded-lg p-3 text-xs space-y-1">
                  <div className="flex justify-between">
                    <span className="font-semibold text-slate-900 truncate">{refFileInfo.name}</span>
                    <span className="font-mono tabular-nums text-slate-500">{refFileInfo.size} Б</span>
                  </div>
                  <p className="font-mono text-[11px] text-slate-700 break-all">
                    {bytesToHex(refFileInfo.digest)}
                  </p>
                </div>
              )}
            </div>

            {/* Target File */}
            <div className="border border-dashed border-slate-300 rounded-xl p-6 bg-slate-50/70 flex flex-col justify-between gap-4">
              <div>
                <h3 className="text-sm font-semibold text-slate-900">
                  2. Тексерілетін файлды жүктеу
                </h3>
                <p className="text-xs text-slate-500 mt-1">
                  Қабылданған немесе көшірілген файлдың тұтастығын эталонмен салыстырыңыз.
                </p>
              </div>

              <input
                ref={checkFileInput}
                type="file"
                className="hidden"
                onChange={(e) => {
                  const file = e.target.files?.[0];
                  if (file) void handleFileRead(file, 'check');
                }}
              />
              <button
                type="button"
                onClick={() => checkFileInput.current?.click()}
                className="inline-flex items-center justify-center gap-2 px-4 py-2.5 text-xs font-medium text-slate-800 bg-white border border-slate-200 hover:bg-slate-100 rounded-lg transition-colors cursor-pointer"
              >
                <FileUp className="w-4 h-4 text-sky-700" />
                <span>{checkFileInfo ? 'Басқа тексерілетін файл таңдау' : 'Тексерілетін файлды таңдау'}</span>
              </button>

              {checkFileInfo && (
                <div className="bg-white border border-slate-200 rounded-lg p-3 text-xs space-y-1">
                  <div className="flex justify-between">
                    <span className="font-semibold text-slate-900 truncate">{checkFileInfo.name}</span>
                    <span className="font-mono tabular-nums text-slate-500">{checkFileInfo.size} Б</span>
                  </div>
                  <p className="font-mono text-[11px] text-slate-700 break-all">
                    {bytesToHex(checkFileInfo.digest)}
                  </p>
                </div>
              )}
            </div>
          </div>
        )}

        {/* Verification Verdict Panel */}
        <div className="mt-6 pt-6 border-t border-slate-200">
          {comparison ? (
            <div className="bg-slate-50 border border-slate-200 rounded-xl p-5 space-y-4">
              <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
                <div className="flex items-start gap-3">
                  {comparison.intact ? (
                    <CheckCircle2 className="w-6 h-6 text-emerald-700 shrink-0 mt-0.5" />
                  ) : (
                    <ShieldAlert className="w-6 h-6 text-rose-700 shrink-0 mt-0.5" />
                  )}
                  <div>
                    <div className="flex items-center gap-2.5">
                      <span
                        className={`text-sm font-bold ${
                          comparison.intact ? 'text-emerald-800' : 'text-rose-800'
                        }`}
                      >
                        {comparison.intact
                          ? '● ТҰТАСТЫҚ РАСТАЛДЫ (Деректер өзгермеген)'
                          : '✖ БҰЗЫЛУ АНЫҚТАЛДЫ (Хэш сәйкес келмейді)'}
                      </span>
                    </div>
                    <p className="text-xs text-slate-600 mt-1 font-mono tabular-nums">
                      Алгоритм: {algorithm} · Биттік сәйкессіздік: {comparison.flippedBits} / {comparison.totalBits} бит ({comparison.avalanchePercent.toFixed(2)}%)
                    </p>
                  </div>
                </div>

                <button
                  type="button"
                  onClick={handleRecordAudit}
                  className="px-4 py-2 text-xs font-semibold text-white bg-slate-900 hover:bg-slate-800 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  Тексеру журналына тіркеу
                </button>
              </div>

              {/* Character-level Hex Comparison */}
              <div className="grid grid-cols-1 gap-2 text-xs">
                <div className="bg-white border border-slate-200 rounded-lg p-3">
                  <span className="text-slate-500 block mb-1">Эталонды дайджест:</span>
                  <div className="font-mono break-all text-slate-800">{comparison.expectedHex}</div>
                </div>
                <div className="bg-white border border-slate-200 rounded-lg p-3">
                  <span className="text-slate-500 block mb-1">Қабылданған дайджест (ерекшеленген айырмашылықпен):</span>
                  <div className="font-mono break-all">
                    {comparison.actualHex.split('').map((ch, i) => {
                      const diff = ch !== comparison.expectedHex[i];
                      return (
                        <span
                          key={i}
                          className={
                            diff
                              ? 'bg-rose-100 text-rose-800 font-bold rounded-xs'
                              : 'text-slate-800'
                          }
                        >
                          {ch}
                        </span>
                      );
                    })}
                  </div>
                </div>
              </div>
            </div>
          ) : (
            <div className="bg-slate-50 border border-slate-200 rounded-xl p-5 text-sm text-slate-600">
              Файл тұтастығын салыстыру үшін екі аймаққа да файл жүктеңіз.
            </div>
          )}
        </div>
      </section>

      {/* Audit Registry Table */}
      <section className="bg-white border border-slate-200 rounded-xl p-6">
        <div className="flex items-center justify-between gap-4 pb-4 border-b border-slate-200">
          <div>
            <h3 className="text-lg font-bold text-slate-900">
              02. Тұтастықты бақылау журналы
            </h3>
            <p className="text-xs text-slate-600 mt-0.5">
              Тіркелген тексерулер хаттамасы (сессия есебіне экспортталады).
            </p>
          </div>
          {auditLog.length > 0 && (
            <button
              type="button"
              onClick={onClearAuditLog}
              className="text-xs font-medium text-slate-600 hover:text-rose-700 cursor-pointer"
            >
              Журналды тазарту
            </button>
          )}
        </div>

        {auditLog.length === 0 ? (
          <p className="text-sm text-slate-500 py-8 text-center">
            Әзірге журналда жазбалар жоқ. Жоғарыда тексеру жүргізіп, «Тексеру журналына тіркеу» батырмасын басыңыз.
          </p>
        ) : (
          <div className="overflow-x-auto mt-4">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-200 text-slate-500 font-semibold">
                  <th className="py-2.5 pr-4">Уақыт</th>
                  <th className="py-2.5 px-4">Дереккөз</th>
                  <th className="py-2.5 px-4">Алгоритм</th>
                  <th className="py-2.5 px-4 text-right">Өлшемі</th>
                  <th className="py-2.5 px-4">Эталон хэш (қысқаша)</th>
                  <th className="py-2.5 px-4 text-right">Өзгерген биттер</th>
                  <th className="py-2.5 pl-4">Қорытынды</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {auditLog.map((row) => (
                  <tr key={row.id} className="hover:bg-slate-50">
                    <td className="py-2.5 pr-4 font-mono tabular-nums text-slate-600 whitespace-nowrap">
                      {row.timestamp}
                    </td>
                    <td className="py-2.5 px-4 text-slate-900 font-medium max-w-xs truncate">
                      {row.sourceName}
                    </td>
                    <td className="py-2.5 px-4 font-mono text-slate-700 whitespace-nowrap">
                      {row.algorithm}
                    </td>
                    <td className="py-2.5 px-4 text-right font-mono tabular-nums text-slate-700 whitespace-nowrap">
                      {row.byteLength} Б
                    </td>
                    <td className="py-2.5 px-4 font-mono text-slate-600 whitespace-nowrap">
                      {row.expectedHash.slice(0, 16)}…
                    </td>
                    <td className="py-2.5 px-4 text-right font-mono tabular-nums text-slate-800 whitespace-nowrap">
                      {row.flippedBits} / {row.totalBits}
                    </td>
                    <td className="py-2.5 pl-4 whitespace-nowrap font-semibold">
                      {row.intact ? (
                        <span className="text-emerald-700">● Расталды</span>
                      ) : (
                        <span className="text-rose-700">✖ Бұзылған</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
};
