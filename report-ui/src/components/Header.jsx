import { riskColor, aivssColor } from '../utils/colors'

export default function Header({ report }) {
  const ts   = new Date(report.meta.timestamp).toLocaleString('en-GB', { dateStyle: 'medium', timeStyle: 'short' })
  const rc   = riskColor(report.qsaf.risk_score)
  const ac   = aivssColor(report.aivss.score)
  const scen = report.scenario.charAt(0).toUpperCase() + report.scenario.slice(1)

  return (
    <header className="bg-slate-900 text-white">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 py-4 flex items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <div className="w-9 h-9 rounded-xl bg-gradient-to-br from-blue-500 to-violet-600 flex items-center justify-center font-black text-lg shadow-lg">
            Q
          </div>
          <div>
            <h1 className="text-base font-bold leading-tight">QSAF Security Assessment</h1>
            <p className="text-slate-400 text-xs mt-0.5">
              Qorvex Security AI Framework &nbsp;·&nbsp; {ts}
            </p>
          </div>
        </div>

        <div className="hidden sm:flex items-center gap-6 text-right">
          <div>
            <div className={`text-xl font-black ${rc.text}`}>{report.qsaf.risk_score.toFixed(1)}</div>
            <div className="text-slate-400 text-xs">QSAF / 100</div>
          </div>
          <div className="w-px h-10 bg-slate-700" />
          <div>
            <div className={`text-xl font-black ${ac.text}`}>{report.aivss.score.toFixed(2)}</div>
            <div className="text-slate-400 text-xs">AIVSS / 10</div>
          </div>
          <div className="w-px h-10 bg-slate-700" />
          <div>
            <div className="text-sm font-semibold text-slate-200">{scen}</div>
            <div className="text-slate-400 text-xs font-mono">{report.meta.assessment_id.slice(0, 12)}…</div>
          </div>
        </div>
      </div>
    </header>
  )
}
