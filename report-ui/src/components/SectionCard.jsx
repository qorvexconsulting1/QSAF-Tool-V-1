export default function SectionCard({ title, icon, children, className = '' }) {
  return (
    <div className={`bg-white rounded-2xl shadow-sm border border-slate-200 p-5 ${className}`}>
      {title && (
        <div className="flex items-center gap-2 mb-4 pb-3 border-b border-slate-100">
          {icon && <span className="text-base">{icon}</span>}
          <h2 className="font-bold text-slate-800 text-sm tracking-wide uppercase">{title}</h2>
        </div>
      )}
      {children}
    </div>
  )
}
