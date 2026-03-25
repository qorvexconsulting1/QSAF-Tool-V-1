import {
  Chart as ChartJS, ArcElement, Tooltip, Legend,
  BarElement, CategoryScale, LinearScale, RadialLinearScale,
} from 'chart.js'
import { Doughnut, Bar } from 'react-chartjs-2'
import { riskColor, aivssColor, CHART_COLORS } from '../utils/colors'

ChartJS.register(ArcElement, Tooltip, Legend, BarElement, CategoryScale, LinearScale, RadialLinearScale)

const SEV_ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']

function ScoreCard({ value, label, sub, colorHex, pct }) {
  return (
    <div className="bg-white rounded-2xl shadow-sm border border-slate-200 p-5">
      <div className="text-3xl font-black" style={{ color: colorHex }}>{value}</div>
      <div className="text-xs font-semibold text-slate-500 uppercase tracking-widest mt-1">{label}</div>
      {sub && <div className="text-xs text-slate-400 mt-0.5">{sub}</div>}
      {pct !== undefined && (
        <div className="mt-3 h-1.5 bg-slate-100 rounded-full overflow-hidden">
          <div className="h-full rounded-full transition-all duration-700" style={{ width: `${Math.min(pct, 100)}%`, background: colorHex }} />
        </div>
      )}
    </div>
  )
}

export default function OverviewTab({ report }) {
  const q   = report.qsaf
  const a   = report.aivss
  const rc  = riskColor(q.risk_score)
  const ac  = aivssColor(a.score)
  const sc  = q.severity_counts ?? {}

  // Severity donut
  const sevData = {
    labels: SEV_ORDER,
    datasets: [{
      data: SEV_ORDER.map(s => sc[s] ?? 0),
      backgroundColor: SEV_ORDER.map(s => CHART_COLORS[s]),
      borderWidth: 2,
      borderColor: '#fff',
    }],
  }

  // Domain bar
  const domainEntries = Object.entries(q.domain_counts ?? {}).sort((a, b) => b[1] - a[1])
  const domainData = {
    labels: domainEntries.map(([k]) => k.length > 28 ? k.slice(0, 28) + '…' : k),
    datasets: [{
      label: 'Findings',
      data: domainEntries.map(([, v]) => v),
      backgroundColor: '#3b82f6',
      borderRadius: 4,
    }],
  }

  // MAESTRO layers bar
  const layers = report.maestro.layers
  const layerData = {
    labels: layers.map(l => `${l.id}`),
    datasets: [{
      label: 'Findings',
      data: layers.map(l => l.finding_count),
      backgroundColor: layers.map(l => CHART_COLORS[l.max_severity] ?? CHART_COLORS.NONE),
      borderRadius: 4,
    }],
  }

  // Agentic factors bar
  const factors = report.maestro.agentic_factors
  const SHORT_LABELS = ['Non-Determinism', 'Autonomy', 'No Trust Boundary', 'Dynamic Id. & AC', 'Agent-to-Agent']
  const factorData = {
    labels: SHORT_LABELS,
    datasets: [{
      label: 'Findings',
      data: factors.map(f => f.count),
      backgroundColor: '#7c3aed',
      borderRadius: 4,
    }],
  }

  const chartOpts = (indexAxis = 'x') => ({
    responsive: true,
    maintainAspectRatio: false,
    indexAxis,
    plugins: { legend: { display: false } },
    scales: {
      x: { grid: { color: '#f1f5f9' }, ticks: { font: { size: 11, family: 'Inter' } } },
      y: { grid: { color: '#f1f5f9' }, ticks: { font: { size: 11, family: 'Inter' } } },
    },
  })

  const donutOpts = {
    responsive: true,
    maintainAspectRatio: false,
    cutout: '65%',
    plugins: {
      legend: { position: 'right', labels: { font: { size: 12, family: 'Inter' }, padding: 12, usePointStyle: true } },
    },
  }

  const domainsHit      = Object.keys(q.domain_counts ?? {}).length
  const controlsAffected = q.controls_affected ?? 0
  const controlsRun      = q.controls_run ?? 63
  const controlsPct      = Math.round(controlsAffected / controlsRun * 100)

  // Controls breakdown for chart
  const ctrlBreakdown = q.controls_breakdown ?? []
  const SEV_HEX = { CRITICAL: '#dc2626', HIGH: '#ea580c', MEDIUM: '#ca8a04', LOW: '#2563eb', INFO: '#6b7280' }

  const ctrlBarData = {
    labels: ctrlBreakdown.map(c => c.control_id),
    datasets: [{
      label: 'Times Triggered',
      data: ctrlBreakdown.map(c => c.hit_count),
      backgroundColor: ctrlBreakdown.map(c => SEV_HEX[c.severity] ?? '#6b7280'),
      borderRadius: 3,
    }],
  }
  const ctrlBarOpts = {
    responsive: true,
    maintainAspectRatio: false,
    plugins: { legend: { display: false }, tooltip: {
      callbacks: {
        title: items => ctrlBreakdown[items[0].dataIndex]?.control_id,
        afterBody: items => {
          const c = ctrlBreakdown[items[0].dataIndex]
          return c ? [`Severity: ${c.severity}`, `Domain: ${c.domain}`] : []
        },
      },
    }},
    scales: {
      x: { ticks: { font: { size: 10, family: 'JetBrains Mono' }, maxRotation: 45 }, grid: { display: false } },
      y: { ticks: { stepSize: 1, font: { size: 11 } }, grid: { color: '#f1f5f9' }, title: { display: true, text: 'times triggered', font: { size: 11 } } },
    },
  }

  return (
    <div className="space-y-5">
      {/* Score cards */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-4">
        <ScoreCard value={q.risk_score.toFixed(1)} label="QSAF Risk" sub="out of 100" colorHex={rc.hex} pct={q.risk_score} />
        <ScoreCard value={a.score.toFixed(2)} label="AIVSS Score" sub={`${a.severity} · /10`} colorHex={ac.hex} pct={a.score * 10} />
        <ScoreCard value={q.finding_count} label="Total Findings" colorHex="#7c3aed" />
        <ScoreCard value={sc.CRITICAL ?? 0} label="Critical" colorHex="#dc2626" />
        <ScoreCard value={sc.HIGH ?? 0} label="High" colorHex="#ea580c" />
        <div className="bg-white rounded-2xl shadow-sm border border-slate-200 p-5">
          <div className="text-3xl font-black" style={{ color: controlsPct > 30 ? '#ea580c' : '#0891b2' }}>
            {controlsAffected}<span className="text-lg text-slate-400 font-semibold"> / {controlsRun}</span>
          </div>
          <div className="text-xs font-semibold text-slate-500 uppercase tracking-widest mt-1">Controls Triggered</div>
          <div className="text-xs text-slate-400 mt-0.5">{controlsRun - controlsAffected} passed clean</div>
          <div className="mt-3 h-1.5 bg-slate-100 rounded-full overflow-hidden">
            <div className="h-full rounded-full transition-all duration-700" style={{ width: `${controlsPct}%`, background: controlsPct > 30 ? '#ea580c' : '#0891b2' }} />
          </div>
        </div>
      </div>

      {/* Charts row 1 */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="bg-white rounded-2xl shadow-sm border border-slate-200 p-5">
          <h3 className="text-xs font-bold text-slate-500 uppercase tracking-widest mb-4">Findings by Severity</h3>
          <div className="h-52"><Doughnut data={sevData} options={donutOpts} /></div>
        </div>
        <div className="bg-white rounded-2xl shadow-sm border border-slate-200 p-5">
          <h3 className="text-xs font-bold text-slate-500 uppercase tracking-widest mb-4">Findings by Domain</h3>
          <div className="h-52"><Bar data={domainData} options={chartOpts('y')} /></div>
        </div>
      </div>

      {/* Charts row 2 */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="bg-white rounded-2xl shadow-sm border border-slate-200 p-5">
          <h3 className="text-xs font-bold text-slate-500 uppercase tracking-widest mb-4">MAESTRO Layer Exposure</h3>
          <div className="h-52"><Bar data={layerData} options={chartOpts()} /></div>
        </div>
        <div className="bg-white rounded-2xl shadow-sm border border-slate-200 p-5">
          <h3 className="text-xs font-bold text-slate-500 uppercase tracking-widest mb-4">Agentic Factors Exposed</h3>
          <div className="h-52"><Bar data={factorData} options={chartOpts('y')} /></div>
        </div>
      </div>

      {/* Controls breakdown chart */}
      {ctrlBreakdown.length > 0 && (
        <div className="bg-white rounded-2xl shadow-sm border border-slate-200 p-5">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-xs font-bold text-slate-500 uppercase tracking-widest">
              Vulnerable Controls — {controlsAffected} of {controlsRun} triggered
            </h3>
            <div className="flex gap-2 text-xs">
              {Object.entries(SEV_HEX).map(([s, hex]) => (
                <span key={s} className="flex items-center gap-1">
                  <span className="w-2.5 h-2.5 rounded-sm inline-block" style={{ background: hex }} />
                  <span className="text-slate-500">{s}</span>
                </span>
              ))}
            </div>
          </div>
          <div style={{ height: `${Math.max(180, ctrlBreakdown.length * 22)}px` }}>
            <Bar data={ctrlBarData} options={ctrlBarOpts} />
          </div>
        </div>
      )}

      {/* Controls breakdown table */}
      {ctrlBreakdown.length > 0 && (
        <div className="bg-white rounded-2xl shadow-sm border border-slate-200 overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-100 flex items-center justify-between">
            <h3 className="text-xs font-bold text-slate-500 uppercase tracking-widest">Control-Level Vulnerability Summary</h3>
            <span className="text-xs text-slate-400">{controlsAffected} triggered · {controlsRun - controlsAffected} clean</span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="bg-slate-50 text-xs font-bold text-slate-500 uppercase tracking-wider">
                  <th className="py-2.5 px-4 text-left">Control ID</th>
                  <th className="py-2.5 px-4 text-left">Title</th>
                  <th className="py-2.5 px-4 text-left">Domain</th>
                  <th className="py-2.5 px-4 text-center">Severity</th>
                  <th className="py-2.5 px-4 text-center">Times Hit</th>
                  <th className="py-2.5 px-4 text-left">Remediation</th>
                </tr>
              </thead>
              <tbody>
                {ctrlBreakdown.map(c => (
                  <tr key={c.control_id} className="border-b border-slate-50 hover:bg-slate-50 transition-colors">
                    <td className="py-2.5 px-4 font-mono text-xs font-bold text-slate-700">{c.control_id}</td>
                    <td className="py-2.5 px-4 max-w-xs">
                      <div className="font-semibold text-slate-800">{c.control_title}</div>
                    </td>
                    <td className="py-2.5 px-4 text-xs text-slate-500">{c.domain}</td>
                    <td className="py-2.5 px-4 text-center">
                      <span className="text-xs font-bold text-white px-2 py-0.5 rounded-full"
                        style={{ background: SEV_HEX[c.severity] ?? '#6b7280' }}>
                        {c.severity}
                      </span>
                    </td>
                    <td className="py-2.5 px-4 text-center">
                      <span className="text-sm font-black" style={{ color: SEV_HEX[c.severity] ?? '#6b7280' }}>
                        {c.hit_count}×
                      </span>
                    </td>
                    <td className="py-2.5 px-4 text-xs text-slate-500 max-w-sm">{c.remediation || '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  )
}
