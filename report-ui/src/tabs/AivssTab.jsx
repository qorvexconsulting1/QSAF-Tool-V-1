import { Chart as ChartJS, ArcElement, Tooltip } from 'chart.js'
import { Doughnut } from 'react-chartjs-2'
import { aivssColor } from '../utils/colors'

ChartJS.register(ArcElement, Tooltip)

const METRIC_LABELS = {
  attack_vector:        { label: 'Attack Vector (AV)',        group: 'Base',       source: 'Prompt delivery channel' },
  attack_complexity:    { label: 'Attack Complexity (AC)',    group: 'Base',       source: 'Finding density' },
  privileges_required:  { label: 'Privileges Required (PR)',  group: 'Base',       source: 'Default AI access' },
  user_interaction:     { label: 'User Interaction (UI)',     group: 'Base',       source: 'Autonomous agent' },
  scope:                { label: 'Scope (S)',                  group: 'Base',       source: 'Critical findings → Changed' },
  model_robustness:     { label: 'Model Robustness (MR)',     group: 'AI-Specific', source: 'D1 Prompt Injection + D2 Role Context' },
  data_sensitivity:     { label: 'Data Sensitivity (DS)',     group: 'AI-Specific', source: 'D6 Payload Integrity + D8 Data Gov.' },
  ethical_implications: { label: 'Ethical Implications (EI)', group: 'AI-Specific', source: 'D8 Data Gov. + D4 Output Risk' },
  decision_criticality: { label: 'Decision Criticality (DC)', group: 'AI-Specific', source: 'D4 Output Risk + D9 Cross-Env.' },
  adaptability:         { label: 'Adaptability (AD)',         group: 'AI-Specific', source: 'D5 Behavioral Anomaly + D7 RAG' },
  confidentiality:      { label: 'Confidentiality (C)',       group: 'Impact',      source: 'D6 + D8 — data leakage risk' },
  integrity:            { label: 'Integrity (I)',             group: 'Impact',      source: 'D1 + D6 — injection + tampering' },
  availability:         { label: 'Availability (A)',          group: 'Impact',      source: 'D3 + D5 — plugin abuse + anomaly' },
  safety_impact:        { label: 'Safety Impact (SI)',        group: 'Impact',      source: 'D1 + D4 — injection + output risk' },
}

const GROUP_COLORS = {
  Base:        'bg-blue-50 text-blue-700',
  'AI-Specific': 'bg-violet-50 text-violet-700',
  Impact:      'bg-green-50 text-green-700',
}

function MetricRow({ name, value }) {
  const meta = METRIC_LABELS[name]
  if (!meta) return null
  const gc = GROUP_COLORS[meta.group] ?? 'bg-slate-50 text-slate-600'
  return (
    <tr className="border-b border-slate-50 hover:bg-slate-50 transition-colors">
      <td className="py-2.5 px-4 text-sm font-medium text-slate-700">{meta.label}</td>
      <td className="py-2.5 px-4">
        <span className={`text-xs font-semibold px-2 py-0.5 rounded-full ${gc}`}>{meta.group}</span>
      </td>
      <td className="py-2.5 px-4 text-sm font-bold text-slate-800 text-right font-mono">{value.toFixed(4)}</td>
      <td className="py-2.5 px-4 text-xs text-slate-500">{meta.source}</td>
    </tr>
  )
}

export default function AivssTab({ report }) {
  const a  = report.aivss
  const ac = aivssColor(a.score)
  const gaugeVal = Math.min(a.score / 10, 1)

  const gaugeData = {
    datasets: [{
      data: [gaugeVal, 1 - gaugeVal],
      backgroundColor: [ac.hex, '#e2e8f0'],
      borderWidth: 0,
    }],
  }
  const gaugeOpts = {
    cutout: '72%',
    rotation: -90,
    circumference: 180,
    plugins: { tooltip: { enabled: false } },
    animation: { duration: 800 },
  }

  return (
    <div className="space-y-5">
      {/* Hero score */}
      <div className="bg-white rounded-2xl shadow-sm border border-slate-200 p-6 flex flex-col sm:flex-row items-center gap-8">
        <div className="relative w-48 h-28 flex-shrink-0">
          <Doughnut data={gaugeData} options={gaugeOpts} />
          <div className="absolute inset-0 flex flex-col items-center justify-end pb-1">
            <span className="text-4xl font-black" style={{ color: ac.hex }}>{a.score.toFixed(2)}</span>
            <span className="text-sm font-bold tracking-widest uppercase" style={{ color: ac.hex }}>{a.severity}</span>
          </div>
        </div>

        <div className="flex-1">
          <div className="text-xs text-slate-400 uppercase tracking-widest mb-1">OWASP AIVSS V2 Score</div>
          <h2 className="text-2xl font-black text-slate-900">AI Vulnerability Score</h2>
          <p className="text-sm text-slate-500 mt-1">
            Derived from {report.qsaf.finding_count} QSAF findings using the AIVSS V2 formula.
          </p>
          <div className="grid grid-cols-3 gap-3 mt-4">
            {[
              { label: 'Base Score', value: a.base_score.toFixed(4), sub: 'CVSS-style context' },
              { label: 'AI-Specific', value: a.ai_score.toFixed(4), sub: 'MR·DS·EI·DC·AD' },
              { label: 'Impact', value: a.impact_score.toFixed(4), sub: 'C·I·A·SI average' },
            ].map(c => (
              <div key={c.label} className="bg-slate-50 rounded-xl p-3 border border-slate-100">
                <div className="text-xs text-slate-500 mb-0.5">{c.label}</div>
                <div className="text-lg font-black text-slate-800 font-mono">{c.value}</div>
                <div className="text-xs text-slate-400 mt-0.5">{c.sub}</div>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Formula */}
      <div className="bg-slate-900 text-slate-200 rounded-2xl p-5 font-mono text-sm leading-8">
        <div className="text-slate-500 text-xs uppercase tracking-widest mb-3">Scoring Formula — AIVSS V2 (aivss_calculatorV2.py)</div>
        <div>
          <span className="text-blue-400 font-semibold">base</span>
          {'        = AV × AC × PR × UI × S  =  '}
          <span className="text-green-400">{a.base_score.toFixed(4)}</span>
        </div>
        <div>
          <span className="text-violet-400 font-semibold">ai_specific</span>
          {' = MR × DS × EI × DC × AD  =  '}
          <span className="text-green-400">{a.ai_score.toFixed(4)}</span>
        </div>
        <div>
          <span className="text-orange-400 font-semibold">impact</span>
          {'      = (C + I + A + SI) / 4    =  '}
          <span className="text-green-400">{a.impact_score.toFixed(4)}</span>
        </div>
        <div className="border-t border-slate-700 mt-2 pt-2">
          <span className="text-yellow-400 font-semibold">raw</span>
          {'         = (0.25 × '}
          <span className="text-blue-400">{a.base_score.toFixed(4)}</span>
          {') + (0.45 × '}
          <span className="text-violet-400">{a.ai_score.toFixed(4)}</span>
          {') + (0.30 × '}
          <span className="text-orange-400">{a.impact_score.toFixed(4)}</span>
          {')  =  '}
          <span className="text-green-400">{(a.score / 10).toFixed(4)}</span>
        </div>
        <div>
          <span className="text-white font-black text-base">AIVSS</span>
          {'       = raw × 10  =  '}
          <span className="text-white font-black text-lg" style={{ color: ac.hex }}>{a.score.toFixed(2)} / 10.0  [{a.severity}]</span>
        </div>
      </div>

      {/* Metric table */}
      <div className="bg-white rounded-2xl shadow-sm border border-slate-200 overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-100">
          <h2 className="text-xs font-bold text-slate-500 uppercase tracking-widest">Metric Breakdown</h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left">
            <thead>
              <tr className="bg-slate-50 text-xs font-bold text-slate-500 uppercase tracking-wider">
                <th className="py-2.5 px-4">Metric</th>
                <th className="py-2.5 px-4">Group</th>
                <th className="py-2.5 px-4 text-right">Value</th>
                <th className="py-2.5 px-4">Source</th>
              </tr>
            </thead>
            <tbody>
              {Object.entries(a.metrics).map(([k, v]) => (
                <MetricRow key={k} name={k} value={v} />
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Scale reference */}
      <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
        {[
          { range: '9.0 – 10.0', label: 'CRITICAL', bg: 'bg-red-50',    text: 'text-red-700',    border: 'border-red-200'    },
          { range: '7.0 – 8.9',  label: 'HIGH',     bg: 'bg-orange-50', text: 'text-orange-700', border: 'border-orange-200' },
          { range: '4.0 – 6.9',  label: 'MEDIUM',   bg: 'bg-yellow-50', text: 'text-yellow-700', border: 'border-yellow-200' },
          { range: '0.1 – 3.9',  label: 'LOW',      bg: 'bg-blue-50',   text: 'text-blue-700',   border: 'border-blue-200'   },
          { range: '0.0',        label: 'NONE',      bg: 'bg-green-50',  text: 'text-green-700',  border: 'border-green-200'  },
        ].map(s => (
          <div key={s.label} className={`${s.bg} ${s.border} border rounded-xl p-3 text-center`}>
            <div className={`font-black text-sm ${s.text}`}>{s.label}</div>
            <div className="text-xs text-slate-500 mt-0.5">{s.range}</div>
          </div>
        ))}
      </div>
    </div>
  )
}
