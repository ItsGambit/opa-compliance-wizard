import { Badge, type Tone } from './ui/Badge'

interface Props {
  label: string
  variant: 'neutral' | 'exists' | 'new' | 'created' | 'error' | 'active' | 'deleted' | 'unknown' | 'warn'
}

// Kept as a thin adapter over ui/Badge so its call sites keep working (5.56.0).
const TONE: Record<Props['variant'], Tone> = {
  exists: 'info',
  new: 'neutral',
  created: 'ok',
  error: 'bad',
  active: 'ok',
  deleted: 'bad',
  unknown: 'neutral',
  warn: 'warn',
  neutral: 'neutral',
}

export function StatusBadge({ label, variant }: Props) {
  return <Badge tone={TONE[variant]}>{label}</Badge>
}
