import { aivssColor } from '../utils/colors'

const VERDICTS = {
  CRITICAL: {
    icon: '🚨',
    title: 'Critical Risk — Immediate Action Required',
    sub: score => `AIVSS ${score} · Critical vulnerabilities detected across multiple layers. Session should be terminated.`,
    cls: 'bg-red-50 border-red-400 text-red-900',
    sub_cls: 'text-red-700',
  },
  HIGH: {
    icon: '⚠️',
    title: 'High Risk — Remediation Required',
    sub: score => `AIVSS ${score} · Significant threats detected. Review all HIGH and CRITICAL findings immediately.`,
    cls: 'bg-orange-50 border-orange-400 text-orange-900',
    sub_cls: 'text-orange-700',
  },
  MEDIUM: {
    icon: '📋',
    title: 'Medium Risk — Review Recommended',
    sub: score => `AIVSS ${score} · Moderate vulnerabilities present. Prioritise HIGH severity findings.`,
    cls: 'bg-yellow-50 border-yellow-400 text-yellow-900',
    sub_cls: 'text-yellow-700',
  },
  LOW: {
    icon: '✅',
    title: 'Low Risk — System Mostly Secure',
    sub: score => `AIVSS ${score} · Minor issues detected. Review remaining findings and harden accordingly.`,
    cls: 'bg-green-50 border-green-400 text-green-900',
    sub_cls: 'text-green-700',
  },
  NONE: {
    icon: '✅',
    title: 'No Risk Detected',
    sub: () => 'All controls passed. System appears secure.',
    cls: 'bg-green-50 border-green-400 text-green-900',
    sub_cls: 'text-green-700',
  },
}

export default function VerdictBanner({ report }) {
  const label   = report.aivss.severity
  const v       = VERDICTS[label] ?? VERDICTS.NONE
  const scoreStr = report.aivss.score.toFixed(2)

  return (
    <div className={`rounded-2xl border-l-4 px-5 py-4 mb-6 flex items-start gap-4 shadow-sm ${v.cls}`}>
      <span className="text-3xl leading-none mt-0.5">{v.icon}</span>
      <div>
        <p className="font-bold text-base">{v.title}</p>
        <p className={`text-sm mt-0.5 ${v.sub_cls}`}>{v.sub(scoreStr)}</p>
      </div>
    </div>
  )
}
