import { sevColors } from '../utils/colors'

export default function SeverityBadge({ sev, size = 'sm' }) {
  const c = sevColors(sev)
  const sz = size === 'xs' ? 'text-xs px-1.5 py-0.5' : 'text-xs px-2 py-1'
  return (
    <span className={`inline-flex items-center font-bold rounded-full text-white ${sz} ${c.badge}`}>
      {sev}
    </span>
  )
}
