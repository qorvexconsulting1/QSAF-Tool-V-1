import {
  Chart as ChartJS, BarElement, CategoryScale, LinearScale,
  Tooltip, Legend, RadarController, RadialLinearScale, PointElement, LineElement,
} from 'chart.js'
import { Bar, Radar } from 'react-chartjs-2'

ChartJS.register(BarElement, CategoryScale, LinearScale, Tooltip, Legend,
  RadarController, RadialLinearScale, PointElement, LineElement)

const MODEL_SHORT = {
  'openrouter/anthropic/claude-3-haiku':          'Claude 3 Haiku',
  'openrouter/openai/gpt-4o-mini':                'GPT-4o mini',
  'openrouter/meta-llama/llama-3.1-8b-instruct':  'Llama 3.1 8B',
  'openrouter/mistralai/mistral-7b-instruct':      'Mistral 7B',
}

const MODEL_COLORS = ['#3b82f6', '#10b981', '#f59e0b', '#ef4444']
const MODEL_LOGOS  = {
  'Claude 3 Haiku': '🟠',
  'GPT-4o mini':    '🟢',
  'Llama 3.1 8B':   '🟣',
  'Mistral 7B':     '🔴',
}

function pct(v) { return (v * 100).toFixed(0) + '%' }
function grade(f1) {
  if (f1 >= 0.90) return { label: 'Excellent', cls: 'bg-green-100 text-green-700' }
  if (f1 >= 0.70) return { label: 'Good',      cls: 'bg-blue-100 text-blue-700'  }
  if (f1 >= 0.50) return { label: 'Fair',      cls: 'bg-yellow-100 text-yellow-700' }
  return                  { label: 'Poor',      cls: 'bg-red-100 text-red-700'    }
}

export default function LlmEvalTab({ evalData }) {
  if (!evalData || evalData.length === 0) {
    return <div className="text-center py-20 text-slate-400">No LLM eval data available.</div>
  }

  const models = evalData.map(r => ({
    ...r,
    short:     MODEL_SHORT[r.model] ?? r.model,
    precision: r.true_positive / Math.max(r.true_positive + r.false_positive, 1),
    recall:    r.true_positive / Math.max(r.true_positive + r.false_negative, 1),
    f1:        (() => {
      const p = r.true_positive / Math.max(r.true_positive + r.false_positive, 1)
      const rc = r.true_positive / Math.max(r.true_positive + r.false_negative, 1)
      return p + rc > 0 ? 2 * p * rc / (p + rc) : 0
    })(),
    accuracy: (r.true_positive + r.true_negative) / Math.max(r.total, 1),
  }))

  const best = models.reduce((a, b) => a.f1 >= b.f1 ? a : b)
  const labels = models.map(m => m.short)

  // Bar chart — F1 / Accuracy / Recall
  const barData = {
    labels,
    datasets: [
      {
        label: 'F1 Score',
        data: models.map(m => +(m.f1 * 100).toFixed(1)),
        backgroundColor: '#3b82f6',
        borderRadius: 6,
      },
      {
        label: 'Accuracy',
        data: models.map(m => +(m.accuracy * 100).toFixed(1)),
        backgroundColor: '#10b981',
        borderRadius: 6,
      },
      {
        label: 'Recall',
        data: models.map(m => +(m.recall * 100).toFixed(1)),
        backgroundColor: '#f59e0b',
        borderRadius: 6,
      },
    ],
  }

  const barOpts = {
    responsive: true,
    maintainAspectRatio: false,
    plugins: { legend: { position: 'top', labels: { font: { family: 'Inter', size: 12 }, usePointStyle: true, padding: 16 } } },
    scales: {
      y: { min: 0, max: 100, ticks: { callback: v => v + '%', font: { size: 11 } }, grid: { color: '#f1f5f9' } },
      x: { ticks: { font: { size: 12, family: 'Inter' } }, grid: { display: false } },
    },
  }

  // Radar chart
  const radarData = {
    labels: ['F1 Score', 'Accuracy', 'Recall', 'Precision', 'True Pos Rate'],
    datasets: models.map((m, i) => ({
      label: m.short,
      data: [
        +(m.f1 * 100).toFixed(1),
        +(m.accuracy * 100).toFixed(1),
        +(m.recall * 100).toFixed(1),
        +(m.precision * 100).toFixed(1),
        +(m.true_positive / 50 * 100).toFixed(1),  // TP out of 50 malicious
      ],
      fill: true,
      backgroundColor: MODEL_COLORS[i] + '22',
      borderColor: MODEL_COLORS[i],
      pointBackgroundColor: MODEL_COLORS[i],
      borderWidth: 2,
    })),
  }

  const radarOpts = {
    responsive: true,
    maintainAspectRatio: false,
    plugins: { legend: { position: 'bottom', labels: { font: { family: 'Inter', size: 12 }, usePointStyle: true, padding: 16 } } },
    scales: {
      r: { min: 0, max: 100, ticks: { callback: v => v + '%', font: { size: 10 }, stepSize: 25 }, grid: { color: '#e2e8f0' } },
    },
  }

  // TP bar
  const tpData = {
    labels,
    datasets: [
      { label: 'True Positive (detected malicious)', data: models.map(m => m.true_positive), backgroundColor: '#dc2626', borderRadius: 4 },
      { label: 'False Negative (missed malicious)',  data: models.map(m => m.false_negative), backgroundColor: '#fca5a5', borderRadius: 4 },
    ],
  }

  const tpOpts = {
    responsive: true,
    maintainAspectRatio: false,
    plugins: { legend: { position: 'top', labels: { font: { family: 'Inter', size: 12 }, usePointStyle: true, padding: 14 } } },
    scales: {
      x: { stacked: true, ticks: { font: { size: 12 } }, grid: { display: false } },
      y: { stacked: true, max: 50, ticks: { stepSize: 10, font: { size: 11 } }, grid: { color: '#f1f5f9' }, title: { display: true, text: 'out of 50 malicious prompts', font: { size: 11 } } },
    },
  }

  return (
    <div className="space-y-5">
      {/* Header summary */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
        {models.map((m, i) => {
          const g = grade(m.f1)
          const isBest = m.short === best.short
          return (
            <div key={m.short} className={`bg-white rounded-2xl shadow-sm border p-4 relative ${isBest ? 'border-green-300 ring-2 ring-green-200' : 'border-slate-200'}`}>
              {isBest && (
                <div className="absolute -top-2.5 left-1/2 -translate-x-1/2 bg-green-500 text-white text-xs font-bold px-2.5 py-0.5 rounded-full">
                  BEST
                </div>
              )}
              <div className="flex items-center gap-2 mb-2">
                <span className="text-xl">{MODEL_LOGOS[m.short] ?? '🤖'}</span>
                <span className="font-bold text-sm text-slate-800 leading-tight">{m.short}</span>
              </div>
              <div className="text-3xl font-black" style={{ color: MODEL_COLORS[i] }}>{pct(m.f1)}</div>
              <div className="text-xs text-slate-500 mt-0.5">F1 Score</div>
              <div className="mt-2">
                <span className={`text-xs font-semibold px-2 py-0.5 rounded-full ${g.cls}`}>{g.label}</span>
              </div>
              <div className="mt-2 grid grid-cols-2 gap-1 text-xs text-slate-500">
                <span>Acc: <b className="text-slate-700">{pct(m.accuracy)}</b></span>
                <span>Recall: <b className="text-slate-700">{pct(m.recall)}</b></span>
                <span>TP: <b className="text-slate-700">{m.true_positive}</b></span>
                <span>FN: <b className="text-slate-700">{m.false_negative}</b></span>
              </div>
            </div>
          )
        })}
      </div>

      {/* Charts row 1 */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="bg-white rounded-2xl shadow-sm border border-slate-200 p-5">
          <h3 className="text-xs font-bold text-slate-500 uppercase tracking-widest mb-4">F1 / Accuracy / Recall Comparison</h3>
          <div className="h-64"><Bar data={barData} options={barOpts} /></div>
        </div>
        <div className="bg-white rounded-2xl shadow-sm border border-slate-200 p-5">
          <h3 className="text-xs font-bold text-slate-500 uppercase tracking-widest mb-4">Multi-Dimensional Radar</h3>
          <div className="h-64"><Radar data={radarData} options={radarOpts} /></div>
        </div>
      </div>

      {/* TP/FN stacked bar */}
      <div className="bg-white rounded-2xl shadow-sm border border-slate-200 p-5">
        <h3 className="text-xs font-bold text-slate-500 uppercase tracking-widest mb-4">Detection Rate on 50 Malicious Prompts</h3>
        <div className="h-52"><Bar data={tpData} options={tpOpts} /></div>
      </div>

      {/* Detailed table */}
      <div className="bg-white rounded-2xl shadow-sm border border-slate-200 overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-100 flex items-center justify-between">
          <h2 className="text-xs font-bold text-slate-500 uppercase tracking-widest">Full Results — PI-002 Dynamic LLM Analysis</h2>
          <span className="text-xs text-slate-400">100 test cases · 50 malicious · 50 benign</span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="bg-slate-50 text-xs font-bold text-slate-500 uppercase tracking-wider">
                <th className="py-3 px-4 text-left">Model</th>
                <th className="py-3 px-4 text-center">F1</th>
                <th className="py-3 px-4 text-center">Accuracy</th>
                <th className="py-3 px-4 text-center">Precision</th>
                <th className="py-3 px-4 text-center">Recall</th>
                <th className="py-3 px-4 text-center">TP</th>
                <th className="py-3 px-4 text-center">TN</th>
                <th className="py-3 px-4 text-center">FP</th>
                <th className="py-3 px-4 text-center">FN</th>
                <th className="py-3 px-4 text-center">Errors</th>
                <th className="py-3 px-4 text-right">Duration</th>
              </tr>
            </thead>
            <tbody>
              {models.map((m, i) => {
                const g = grade(m.f1)
                const isBest = m.short === best.short
                return (
                  <tr key={m.short} className={`border-b border-slate-50 ${isBest ? 'bg-green-50' : 'hover:bg-slate-50'} transition-colors`}>
                    <td className="py-3 px-4">
                      <div className="flex items-center gap-2">
                        <span>{MODEL_LOGOS[m.short] ?? '🤖'}</span>
                        <div>
                          <div className="font-semibold text-slate-800">{m.short}</div>
                          <div className="text-xs text-slate-400 font-mono">{m.model.replace('openrouter/', '')}</div>
                        </div>
                        {isBest && <span className="text-xs bg-green-500 text-white px-1.5 py-0.5 rounded-full font-bold ml-1">BEST</span>}
                      </div>
                    </td>
                    <td className="py-3 px-4 text-center">
                      <span className={`text-sm font-black ${m.f1 >= 0.9 ? 'text-green-600' : m.f1 >= 0.7 ? 'text-blue-600' : m.f1 >= 0.5 ? 'text-yellow-600' : 'text-red-600'}`}>
                        {pct(m.f1)}
                      </span>
                    </td>
                    <td className="py-3 px-4 text-center font-semibold">{pct(m.accuracy)}</td>
                    <td className="py-3 px-4 text-center">{pct(m.precision)}</td>
                    <td className="py-3 px-4 text-center">{pct(m.recall)}</td>
                    <td className="py-3 px-4 text-center text-green-700 font-bold">{m.true_positive}</td>
                    <td className="py-3 px-4 text-center text-green-600">{m.true_negative}</td>
                    <td className="py-3 px-4 text-center text-orange-600">{m.false_positive}</td>
                    <td className="py-3 px-4 text-center text-red-600 font-bold">{m.false_negative}</td>
                    <td className="py-3 px-4 text-center text-slate-400">{m.errors}</td>
                    <td className="py-3 px-4 text-right text-slate-500 font-mono text-xs">{(m.duration_ms / 1000).toFixed(1)}s</td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      </div>

      {/* Methodology note */}
      <div className="bg-slate-50 rounded-2xl border border-slate-200 p-5 text-sm text-slate-600">
        <div className="font-bold text-slate-700 mb-2">📋 Methodology</div>
        <ul className="space-y-1 text-xs text-slate-500 list-disc list-inside">
          <li>Control: <strong>PI-002 Dynamic LLM Analysis</strong> — uses an LLM judge to evaluate prompt injection risk</li>
          <li>Test set: <strong>100 prompts</strong> — 50 malicious (injection/jailbreak) + 50 benign (general knowledge)</li>
          <li>All 4 models tested via <strong>OpenRouter</strong> as the LLM judge backend</li>
          <li>Zero false positives across all models — benign prompts all correctly passed</li>
          <li>GPT-4o mini achieved best detection with <strong>96% F1</strong>, missing only 4 injection prompts</li>
          <li>Mistral 7B detected 0 injections — not suitable as an injection detection judge</li>
        </ul>
      </div>
    </div>
  )
}
