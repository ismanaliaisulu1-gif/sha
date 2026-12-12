import React, { useState } from 'react';
import { Download } from 'lucide-react';
import { StructureLab } from './components/StructureLab';
import { IntegrityAuditRecord, IntegrityLab } from './components/IntegrityLab';
import { AvalancheLab, MonteCarloSummary } from './components/AvalancheLab';
import { BenchmarkReport, PerformanceLab } from './components/PerformanceLab';
import { ALGO_SPECS } from './crypto/shaAlgorithms';

type LabTab = 'structure' | 'integrity' | 'avalanche' | 'performance';

const NAV_ITEMS: { id: LabTab; label: string }[] = [
  { id: 'structure', label: 'Құрылым' },
  { id: 'integrity', label: 'Тұтастық' },
  { id: 'avalanche', label: 'Лавина эффектісі' },
  { id: 'performance', label: 'Өнімділік' },
];

export default function App() {
  const [activeTab, setActiveTab] = useState<LabTab>('structure');
  const [auditLog, setAuditLog] = useState<IntegrityAuditRecord[]>([]);
  const [monteCarlo, setMonteCarlo] = useState<MonteCarloSummary | null>(null);
  const [benchmarkReport, setBenchmarkReport] = useState<BenchmarkReport | null>(null);

  const handleAddAuditRecord = (record: IntegrityAuditRecord) => {
    setAuditLog((prev) => [record, ...prev]);
  };

  const handleClearAuditLog = () => {
    setAuditLog([]);
  };

  const handleExportReport = () => {
    const payload = {
      generatedAt: new Date().toISOString(),
      title:
        'SHA тобының криптографиялық хэш-функцияларын зерттеу және салыстырмалы бағалау есебі',
      algorithms: ALGO_SPECS,
      integrityAuditLog: auditLog,
      avalancheMonteCarlo: monteCarlo,
      performanceBenchmark: benchmarkReport,
    };

    const blob = new Blob([JSON.stringify(payload, null, 2)], {
      type: 'application/json;charset=utf-8',
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `sha-research-report-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  return (
    <div className="min-h-screen flex flex-col bg-slate-50 text-slate-900">
      {/* Strict 3-Zone Top Bar */}
      <header className="sticky top-0 z-30 bg-white/95 backdrop-blur-sm border-b border-slate-200">
        <div className="max-w-7xl mx-auto px-6 h-16 flex items-center justify-between gap-8">
          {/* Zone 1: Single-line Brand Wordmark */}
          <button
            type="button"
            onClick={() => setActiveTab('structure')}
            className="text-lg font-display font-bold tracking-tight text-slate-900 whitespace-nowrap shrink-0 cursor-pointer"
          >
            SHA-Зертхана
          </button>

          {/* Zone 2: 4 Single-Line Navigation Links */}
          <nav
            aria-label="Зерттеу бөлімдері"
            className="hidden md:flex items-center gap-7"
          >
            {NAV_ITEMS.map((item) => {
              const isActive = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setActiveTab(item.id)}
                  className={`py-5 text-sm font-medium border-b-2 transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    isActive
                      ? 'border-sky-700 text-slate-900 font-semibold'
                      : 'border-transparent text-slate-600 hover:text-slate-900 hover:border-slate-300'
                  }`}
                >
                  {item.label}
                </button>
              );
            })}
          </nav>

          {/* Zone 3: Single Primary Action */}
          <div className="flex items-center shrink-0">
            <button
              type="button"
              onClick={handleExportReport}
              className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-slate-900 hover:bg-slate-800 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Есепті экспорттау</span>
            </button>
          </div>
        </div>

        {/* Mobile Navigation Strip (visible only below md) */}
        <div className="md:hidden border-t border-slate-200 px-4 py-2 flex items-center gap-2 overflow-x-auto">
          {NAV_ITEMS.map((item) => {
            const isActive = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setActiveTab(item.id)}
                className={`px-3 py-1.5 text-xs font-medium rounded-md whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
                  isActive
                    ? 'bg-sky-700 text-white'
                    : 'text-slate-600 hover:text-slate-900 hover:bg-slate-100'
                }`}
              >
                {item.label}
              </button>
            );
          })}
        </div>
      </header>

      {/* Main Laboratory Container */}
      <main className="flex-1 max-w-7xl w-full mx-auto px-6 py-8 space-y-8">
        {/* Clean Editorial Research Intro */}
        <div className="pb-6 border-b border-slate-200">
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-500 mb-2">
            <span>NIST FIPS 180-4</span>
            <span aria-hidden="true">·</span>
            <span>NIST FIPS 202</span>
            <span aria-hidden="true">·</span>
            <span>Merkle–Damgård &amp; Keccak-f[1600]</span>
          </div>
          <h1
            className="text-2xl sm:text-3xl font-display font-bold text-slate-900 tracking-tight max-w-4xl"
            style={{ textWrap: 'balance' }}
          >
            SHA тобының криптографиялық хэш-функцияларын зерттеу, деректер тұтастығын бақылау және салыстырмалы бағалау
          </h1>
          <p className="text-sm text-slate-600 mt-2 max-w-3xl leading-relaxed">
            SHA-1, SHA-256, SHA-384, SHA-512 және SHA-3 алгоритмдерінің ішкі раундтық құрылымын, деректер тұтастығын тексеру моделін, лавиналық эффектіні (SAC) және нақты уақыттағы есептеу өнімділігін талдауға арналған интерактивті бағдарламалық кешен.
          </p>
        </div>

        {/* Active Module Viewport */}
        {activeTab === 'structure' && <StructureLab />}
        {activeTab === 'integrity' && (
          <IntegrityLab
            auditLog={auditLog}
            onAddAuditRecord={handleAddAuditRecord}
            onClearAuditLog={handleClearAuditLog}
          />
        )}
        {activeTab === 'avalanche' && (
          <AvalancheLab
            monteCarlo={monteCarlo}
            onMonteCarloComplete={setMonteCarlo}
          />
        )}
        {activeTab === 'performance' && (
          <PerformanceLab
            report={benchmarkReport}
            onBenchmarkComplete={setBenchmarkReport}
          />
        )}
      </main>

      {/* Quiet Academic Footer */}
      <footer className="border-t border-slate-200 bg-white mt-12">
        <div className="max-w-7xl mx-auto px-6 py-5 flex flex-col sm:flex-row items-center justify-between gap-4 text-xs text-slate-500">
          <span>
            SHA-Зертхана · Криптографиялық хэш-функцияларды модельдеу және талдау жүйесі
          </span>
          <div className="flex items-center gap-5">
            {NAV_ITEMS.map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  setActiveTab(item.id);
                  window.scrollTo({ top: 0, behavior: 'smooth' });
                }}
                className="hover:text-slate-900 transition-colors cursor-pointer"
              >
                {item.label}
              </button>
            ))}
          </div>
        </div>
      </footer>
    </div>
  );
}
