import { useState, useMemo } from 'react'
import SeverityBadge from '../components/SeverityBadge'
import { sevColors } from '../utils/colors'

const SEV_ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']

function FindingCard({ f }) {
  const [open, setOpen] = useState(false)
  const c = sevColors(f.severity)
  return (
    <div
      className={`rounded-2xl border-l-4 p-4 cursor-pointer transition-shadow hover:shadow-md ${c.bg} ${c.border}`}
      style={{ borderLeftColor: c.hex }}
      onClick={() => setOpen(o => !o)}
    >
      <div className="flex items-start justify-between gap-3">
        <div className="flex-1 min-w-0">
          <div className="flex items-center gap-2 flex-wrap">
            <SeverityBadge sev={f.severity} />
            <code className="text-xs font-mono text-slate-500 bg-white/60 px-1.5 py-0.5 rounded">{f.control_id}</code>
            <span className={`text-xs px-2 py-0.5 rounded-full font-semibold ${f.threat_type === 'Agentic' ? 'bg-violet-100 text-violet-700' : 'bg-blue-100 text-blue-700'}`}>
              {f.threat_type}
            </span>
          </div>
          {/* Control name (proper title) */}
          <p className="font-bold text-slate-800 mt-1.5 text-sm">{f.control_title}</p>
          {/* Finding-specific message */}
          <p className="text-xs text-slate-600 mt-0.5 italic">{f.title}</p>
          <p className="text-xs text-slate-400 mt-0.5">{f.domain}</p>
        </div>
        <div className="flex items-center gap-2 flex-shrink-0">
          <span className="text-xs text-slate-400 hidden sm:block">Risk {f.risk_score}</span>
          <span className={`text-slate-400 transition-transform duration-200 ${open ? 'rotate-180' : ''}`}>▾</span>
        </div>
      </div>

      {open && (
        <div className="mt-3 pt-3 border-t border-white/50 space-y-2" onClick={e => e.stopPropagation()}>
          <p className="text-sm text-slate-700 leading-relaxed">{f.description}</p>
          {f.evidence && (
            <div className="text-xs bg-white/70 rounded-lg px-3 py-2 font-mono text-slate-600 break-all">
              <span className="font-semibold text-slate-500">Evidence: </span>{f.evidence}
            </div>
          )}
          {f.remediation && (
            <div className="text-xs bg-green-50 border border-green-200 rounded-lg px-3 py-2 text-green-800">
              <span className="font-semibold">🔧 Remediation: </span>{f.remediation}
            </div>
          )}
          <div className="flex gap-2 flex-wrap pt-1">
            <span className="text-xs bg-white/60 text-slate-500 px-2 py-0.5 rounded-full border border-white">{f.maestro_layer}</span>
            <span className="text-xs bg-white/60 text-slate-500 px-2 py-0.5 rounded-full border border-white">Risk score: {f.risk_score}</span>
          </div>
        </div>
      )}
    </div>
  )
}

export default function FindingsTab({ report }) {
  const [sev, setSev]     = useState('ALL')
  const [query, setQuery] = useState('')

  const sc = report.qsaf.severity_counts ?? {}

  const filtered = useMemo(() => {
    const sorted = [...report.qsaf.findings].sort(
      (a, b) => SEV_ORDER.indexOf(a.severity) - SEV_ORDER.indexOf(b.severity)
    )
    return sorted.filter(f => {
      const sevOk = sev === 'ALL' || f.severity === sev
      const q = query.toLowerCase()
      const searchOk = !q || f.title.toLowerCase().includes(q) ||
        f.control_id.toLowerCase().includes(q) ||
        (f.control_title ?? '').toLowerCase().includes(q) ||
        f.domain.toLowerCase().includes(q) ||
        f.description.toLowerCase().includes(q)
      return sevOk && searchOk
    })
  }, [report.qsaf.findings, sev, query])

  const filters = [
    { id: 'ALL',      label: 'All',      count: report.qsaf.finding_count, cls: 'bg-slate-900 text-white',   inact: 'hover:bg-slate-100 text-slate-600' },
    { id: 'CRITICAL', label: 'Critical', count: sc.CRITICAL ?? 0,          cls: 'bg-red-600 text-white',     inact: 'hover:bg-red-50 text-red-600 border-red-200' },
    { id: 'HIGH',     label: 'High',     count: sc.HIGH ?? 0,               cls: 'bg-orange-600 text-white',  inact: 'hover:bg-orange-50 text-orange-600 border-orange-200' },
    { id: 'MEDIUM',   label: 'Medium',   count: sc.MEDIUM ?? 0,             cls: 'bg-yellow-500 text-white',  inact: 'hover:bg-yellow-50 text-yellow-600 border-yellow-200' },
    { id: 'LOW',      label: 'Low',      count: sc.LOW ?? 0,                cls: 'bg-blue-600 text-white',    inact: 'hover:bg-blue-50 text-blue-600 border-blue-200' },
    { id: 'INFO',     label: 'Info',     count: sc.INFO ?? 0,               cls: 'bg-gray-500 text-white',    inact: 'hover:bg-gray-50 text-gray-600 border-gray-200' },
  ]

  return (
    <div className="space-y-4">
      {/* Filter bar */}
      <div className="flex gap-2 flex-wrap">
        {filters.map(f => (
          <button
            key={f.id}
            onClick={() => setSev(f.id)}
            className={`flex items-center gap-1.5 px-3.5 py-2 rounded-xl text-sm font-semibold border transition-all ${
              sev === f.id ? f.cls + ' shadow-sm border-transparent' : 'bg-white border-slate-200 ' + f.inact
            }`}
          >
            {f.label}
            <span className={`text-xs px-1.5 py-0.5 rounded-full font-bold ${
              sev === f.id ? 'bg-white/25' : 'bg-slate-100 text-slate-500'
            }`}>{f.count}</span>
          </button>
        ))}
      </div>

      {/* Search */}
      <input
        type="text"
        value={query}
        onChange={e => setQuery(e.target.value)}
        placeholder="Search by title, control ID, or domain…"
        className="w-full max-w-xl px-4 py-2.5 text-sm rounded-xl border border-slate-200 bg-white shadow-sm focus:outline-none focus:ring-2 focus:ring-blue-400 focus:border-transparent"
      />

      {/* Results count */}
      <div className="text-xs text-slate-400 font-medium">
        Showing {filtered.length} of {report.qsaf.finding_count} findings
      </div>

      {/* Findings list */}
      {filtered.length === 0 ? (
        <div className="text-center py-16 text-slate-400">
          <div className="text-4xl mb-3">🔍</div>
          <p className="font-medium">No findings match the current filter.</p>
        </div>
      ) : (
        <div className="space-y-3">
          {filtered.map((f, i) => <FindingCard key={`${f.control_id}-${i}`} f={f} />)}
        </div>
      )}
    </div>
  )
}
