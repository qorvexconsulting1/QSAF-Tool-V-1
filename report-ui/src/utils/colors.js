export const SEV = {
  CRITICAL: { text: 'text-red-600',    bg: 'bg-red-50',    border: 'border-red-200',    badge: 'bg-red-600',    hex: '#dc2626', bghex: '#fef2f2' },
  HIGH:     { text: 'text-orange-600', bg: 'bg-orange-50', border: 'border-orange-200', badge: 'bg-orange-600', hex: '#ea580c', bghex: '#fff7ed' },
  MEDIUM:   { text: 'text-yellow-600', bg: 'bg-yellow-50', border: 'border-yellow-200', badge: 'bg-yellow-600', hex: '#ca8a04', bghex: '#fefce8' },
  LOW:      { text: 'text-blue-600',   bg: 'bg-blue-50',   border: 'border-blue-200',   badge: 'bg-blue-600',   hex: '#2563eb', bghex: '#eff6ff' },
  INFO:     { text: 'text-gray-500',   bg: 'bg-gray-50',   border: 'border-gray-200',   badge: 'bg-gray-500',   hex: '#6b7280', bghex: '#f9fafb' },
  NONE:     { text: 'text-green-600',  bg: 'bg-green-50',  border: 'border-green-200',  badge: 'bg-green-600',  hex: '#16a34a', bghex: '#f0fdf4' },
}

export function sevColors(sev) {
  return SEV[sev] ?? SEV.NONE
}

export function riskColor(score) {
  if (score >= 75) return { text: 'text-red-600',    hex: '#dc2626' }
  if (score >= 50) return { text: 'text-orange-600', hex: '#ea580c' }
  if (score >= 25) return { text: 'text-yellow-600', hex: '#ca8a04' }
  return { text: 'text-green-600', hex: '#16a34a' }
}

export function aivssColor(score) {
  if (score >= 9.0) return { text: 'text-red-600',    hex: '#dc2626', label: 'CRITICAL' }
  if (score >= 7.0) return { text: 'text-orange-600', hex: '#ea580c', label: 'HIGH'     }
  if (score >= 4.0) return { text: 'text-yellow-600', hex: '#ca8a04', label: 'MEDIUM'   }
  if (score > 0)    return { text: 'text-blue-600',   hex: '#2563eb', label: 'LOW'      }
  return { text: 'text-green-600', hex: '#16a34a', label: 'NONE' }
}

export const CHART_COLORS = {
  CRITICAL: '#dc2626',
  HIGH:     '#ea580c',
  MEDIUM:   '#ca8a04',
  LOW:      '#2563eb',
  INFO:     '#6b7280',
  NONE:     '#16a34a',
}
