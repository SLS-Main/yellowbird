import { useState } from 'react'
import { ChevronDown } from 'lucide-react'
import type { Snapshot } from '../worker/model'

export function Chart({ data }: { data: Snapshot }) {
  const [period, setPeriod] = useState(24)
  const [hover, setHover] = useState<number>()
  const count = period === 168 ? 28 : period,
    step = period / count
  const end = Math.floor(data.now / 3600000)
  const series = Array.from({ length: count }, (_, i) => {
    const hour = end - (count - 1 - i) * step
    const value = data.activity.reduce(
      (v, b) => v + (b.hour <= hour && b.hour > hour - step ? b.count : 0),
      0,
    )
    return { value, date: new Date(hour * 3600000) }
  })
  const max = Math.max(4, ...series.map((p) => p.value))
  const tick = Math.ceil(max / 4)
  const X = (i: number) => (i * 600) / (count - 1)
  const Y = (i: number) => 200 - (200 * series[i].value) / (tick * 4)
  const path = series
    .map((_, i) => {
      if (!i) return `M0,${Y(0)}`
      const delta = (X(i) - X(i - 1)) * 0.4
      return `C${X(i - 1) + delta},${Y(i - 1)} ${X(i) - delta},${Y(i)} ${X(i)},${Y(i)}`
    })
    .join(' ')
  const format = (date: Date) => date.toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' })
  const active = hover !== undefined && hover < count ? hover : undefined
  return (
    <section className="panel activity">
      <div className="panel-head">
        <h2>Alert activity</h2>
        <label className="select">
          <select
            aria-label="Activity period"
            value={period}
            onChange={(e) => setPeriod(Number(e.target.value))}
          >
            <option value={12}>Last 12 hours</option>
            <option value={24}>Last 24 hours</option>
            <option value={168}>Last 7 days</option>
          </select>
          <ChevronDown />
        </label>
      </div>
      <div
        className="plot"
        onPointerMove={(e) => {
          const rect = e.currentTarget.getBoundingClientRect()
          setHover(
            Math.max(
              0,
              Math.min(count - 1, Math.round(((e.clientX - rect.left) * (count - 1)) / rect.width)),
            ),
          )
        }}
        onPointerLeave={() => setHover(undefined)}
      >
        {[4, 3, 2, 1, 0].map((n) => (
          <div key={n} style={{ top: (4 - n) * 25 + '%' }} className="gridline">
            <span>{n * tick}</span>
          </div>
        ))}
        <svg
          viewBox="0 0 600 200"
          preserveAspectRatio="none"
          role="img"
          aria-label={`${series.reduce((v, b) => v + b.value, 0)} alerts in the last ${period} hours`}
        >
          <defs>
            <linearGradient id="fill" x1="0" x2="0" y1="0" y2="1">
              <stop stopColor="#ffca1c" stopOpacity=".4" />
              <stop offset="1" stopColor="#ffda4a" stopOpacity=".035" />
            </linearGradient>
          </defs>
          <path d={path + ' L600 200 L0 200Z'} fill="url(#fill)" />
          <path
            d={path}
            stroke="#efb408"
            strokeWidth="2.8"
            fill="none"
            vectorEffect="non-scaling-stroke"
            strokeLinejoin="round"
            strokeLinecap="round"
          />
        </svg>
        <div className="axis">
          {Array.from({ length: 7 }, (_, n) => {
            const date = series[Math.round((n * (count - 1)) / 6)].date
            return (
              <span key={n}>
                {n === 6
                  ? 'Now'
                  : period === 168
                    ? date.toLocaleDateString('en-US', { weekday: 'short' })
                    : format(date)}
              </span>
            )
          })}
        </div>
        {active !== undefined && (
          <div className="cursor" style={{ left: X(active) / 6 + '%' }}>
            <i style={{ top: Y(active) / 2 + '%' }} />
            <span
              style={{
                left: active > count / 2 ? 'auto' : '8px',
                right: active > count / 2 ? '8px' : 'auto',
              }}
            >
              {format(series[active].date)} · {series[active].value} alerts
            </span>
          </div>
        )}
        {!series.some((b) => b.value) && <span className="noactivity">No alerts in this period</span>}
      </div>
    </section>
  )
}
