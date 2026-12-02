/** A small trend line for a strip cell. Zero baseline, nulls break the line, no animation, nothing under two numbers. */
export function Sparkline({ values, label, tone = 's1' }: { values: (number | null)[]; label: string; tone?: 's1' | 's2' }) {
  const nums = values.filter((v): v is number => typeof v === 'number')
  if (nums.length < 2) return null
  const max = Math.max(...nums, 0)
  const min = Math.min(...nums)
  const W = 100
  const H = 36
  const PAD = 3
  const x = (i: number) => (values.length === 1 ? 0 : (i / (values.length - 1)) * W)
  const y = (v: number) => (max <= 0 ? H - PAD : H - PAD - (v / max) * (H - 2 * PAD))
  const segments: string[] = []
  let cur = ''
  values.forEach((v, i) => {
    if (typeof v !== 'number') { if (cur) segments.push(cur); cur = ''; return }
    cur += `${cur ? 'L' : 'M'}${x(i).toFixed(2)} ${y(v).toFixed(2)}`
  })
  if (cur) segments.push(cur)
  const first = nums[0]
  const last = nums[nums.length - 1]
  const sentence = `${label}. First ${first}, last ${last}, lowest ${min}, highest ${Math.max(...nums)} over ${nums.length} snapshots.`
  return (
    <svg viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" role="img" aria-label={sentence} className="block h-9 w-full">
      <line x1="0" x2={W} y1={H - PAD} y2={H - PAD} stroke="var(--color-grid)" strokeWidth="1" vectorEffect="non-scaling-stroke" />
      {segments.map((d, i) => (
        <path key={i} d={d} fill="none" stroke={`var(--color-${tone})`} strokeWidth="2" strokeLinejoin="round" strokeLinecap="round" vectorEffect="non-scaling-stroke" />
      ))}
    </svg>
  )
}
