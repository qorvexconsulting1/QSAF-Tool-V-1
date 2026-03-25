import SeverityBadge from '../components/SeverityBadge'
import { sevColors, CHART_COLORS } from '../utils/colors'

function LayerCard({ layer }) {
  const c = sevColors(layer.max_severity)
  return (
    <div className={`rounded-2xl border-l-4 p-4 ${c.bg} ${c.border}`} style={{ borderLeftColor: CHART_COLORS[layer.max_severity] ?? '#16a34a' }}>
      <div className="flex items-start justify-between gap-2 mb-2">
        <div>
          <div className="text-xs font-bold text-slate-500 uppercase tracking-widest">{layer.id}</div>
          <div className="font-bold text-slate-800 mt-0.5">{layer.name}</div>
        </div>
        <SeverityBadge sev={layer.max_severity} />
      </div>
      <p className="text-xs text-slate-600 leading-relaxed mb-3">{layer.description}</p>
      <div className="flex items-center justify-between text-xs">
        <div className="flex gap-3">
          <span className="text-blue-600 font-semibold">{layer.traditional_count} traditional</span>
          <span className="text-violet-600 font-semibold">{layer.agentic_count} agentic</span>
        </div>
        <div className="text-2xl font-black text-slate-700">{layer.finding_count}</div>
      </div>
    </div>
  )
}

function DomainRow({ label, count }) {
  return (
    <div className="flex items-center justify-between py-2 border-b border-slate-50 last:border-0">
      <span className="text-sm text-slate-700">{label}</span>
      <span className="text-xs font-bold bg-slate-100 text-slate-600 px-2.5 py-0.5 rounded-full">{count}</span>
    </div>
  )
}

export default function MaestroTab({ report }) {
  const m = report.maestro
  const findings = report.qsaf.findings

  // Group domain counts by trad / agentic
  const AGENTIC_DOMAINS = new Set(['D1: Prompt Injection Protection', 'D2: Role & Context Manipulation',
    'D3: Plugin Abuse Monitoring', 'D4: Output Risk & Response Control',
    'D5: Behavioral Anomaly Detection', 'D7: Source Attribution & RAG Monitoring'])
  const TRAD_DOMAINS = new Set(['D6: Payload Integrity & Signing',
    'D8: Data Governance & Retention', 'D9: Cross-Environment Defense'])

  const tradCounts = {}, agenCounts = {}
  findings.forEach(f => {
    if (TRAD_DOMAINS.has(f.domain)) tradCounts[f.domain] = (tradCounts[f.domain] ?? 0) + 1
    if (AGENTIC_DOMAINS.has(f.domain)) agenCounts[f.domain] = (agenCounts[f.domain] ?? 0) + 1
  })

  const maxFactor = Math.max(...m.agentic_factors.map(f => f.count), 1)

  return (
    <div className="space-y-5">
      {/* Summary cards */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
        {[
          { label: 'Highest Risk Layer', value: m.highest_risk_layer, color: 'text-red-600' },
          { label: 'Most Exposed Factor', value: m.most_exposed_factor.length > 30 ? m.most_exposed_factor.slice(0, 30) + '…' : m.most_exposed_factor, color: 'text-violet-600' },
          { label: 'Traditional Threats', value: m.traditional_total, color: 'text-blue-600' },
          { label: 'Agentic Threats', value: m.agentic_total, color: 'text-violet-600' },
        ].map(card => (
          <div key={card.label} className="bg-white rounded-2xl shadow-sm border border-slate-200 p-4">
            <div className={`font-bold text-base ${card.color}`}>{card.value}</div>
            <div className="text-xs text-slate-500 uppercase tracking-wider mt-1">{card.label}</div>
          </div>
        ))}
      </div>

      {/* 7-layer grid */}
      <div className="bg-white rounded-2xl shadow-sm border border-slate-200 p-5">
        <h2 className="text-xs font-bold text-slate-500 uppercase tracking-widest mb-4">7-Layer Threat Analysis</h2>
        <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-3 gap-4">
          {m.layers.map(l => <LayerCard key={l.id} layer={l} />)}
        </div>
      </div>

      {/* Traditional vs Agentic */}
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-5">
        <div className="bg-white rounded-2xl shadow-sm border border-slate-200 p-5">
          <h2 className="text-xs font-bold text-slate-500 uppercase tracking-widest mb-3">
            Traditional Threats
            <span className="ml-2 text-slate-400 normal-case font-normal">— inherent security risks</span>
          </h2>
          {Object.entries(tradCounts).length === 0
            ? <p className="text-sm text-slate-400 italic">No traditional threat findings.</p>
            : Object.entries(tradCounts).sort((a, b) => b[1] - a[1]).map(([d, c]) => <DomainRow key={d} label={d} count={c} />)
          }
        </div>
        <div className="bg-white rounded-2xl shadow-sm border border-slate-200 p-5">
          <h2 className="text-xs font-bold text-slate-500 uppercase tracking-widest mb-3">
            Agentic Threats
            <span className="ml-2 text-slate-400 normal-case font-normal">— novel AI-driven risks</span>
          </h2>
          {Object.entries(agenCounts).length === 0
            ? <p className="text-sm text-slate-400 italic">No agentic threat findings.</p>
            : Object.entries(agenCounts).sort((a, b) => b[1] - a[1]).map(([d, c]) => <DomainRow key={d} label={d} count={c} />)
          }
        </div>
      </div>

      {/* Agentic factors */}
      <div className="bg-white rounded-2xl shadow-sm border border-slate-200 p-5">
        <h2 className="text-xs font-bold text-slate-500 uppercase tracking-widest mb-4">Agentic Factors Exposed</h2>
        <div className="space-y-3">
          {m.agentic_factors.map(f => (
            <div key={f.name}>
              <div className="flex justify-between text-sm mb-1">
                <span className="font-medium text-slate-700">{f.name}</span>
                <span className="text-slate-500 font-semibold">{f.count} findings</span>
              </div>
              <div className="h-2 bg-slate-100 rounded-full overflow-hidden">
                <div
                  className="h-full bg-violet-500 rounded-full transition-all duration-700"
                  style={{ width: `${Math.round(f.count / maxFactor * 100)}%` }}
                />
              </div>
            </div>
          ))}
        </div>
        <p className="text-xs text-slate-400 mt-4 italic">
          Source: CSA MAESTRO · suggest-threats-for-layer.ts · github.com/CloudSecurityAlliance/MAESTRO
        </p>
      </div>
    </div>
  )
}
