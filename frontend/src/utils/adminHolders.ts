export interface HolderPoint { t: string; count: number }

/**
 * Puts the Okta and OPA admin-holder series on one shared daily axis (5.58.1).
 *
 * The two series come from different snapshots, taken seconds apart by the same refresh, so their timestamps never
 * match exactly. Matching on the exact timestamp left each series with a value only where the other had none: the chart
 * saw two sets of lonely points and drew almost no line. Here each series is bucketed by UTC day (the newest point of
 * a day wins) and a day's label is the newest real timestamp seen that day, so the readout still shows a real time.
 * A day on which one series has no snapshot stays null for that series; the chart can bridge it.
 */
export function alignDailyPoints(okta: readonly HolderPoint[], opa: readonly HolderPoint[]): { labels: string[]; okta: (number | null)[]; opa: (number | null)[] } {
  const day = (t: string) => t.slice(0, 10)
  const label = new Map<string, string>()
  const lastPerDay = (pts: readonly HolderPoint[]) => {
    const m = new Map<string, HolderPoint>()
    for (const p of pts) {
      if (typeof p.t !== 'string' || typeof p.count !== 'number') continue
      const d = day(p.t)
      const have = m.get(d)
      if (!have || p.t > have.t) m.set(d, p)
      const seen = label.get(d)
      if (!seen || p.t > seen) label.set(d, p.t)
    }
    return m
  }
  const a = lastPerDay(okta)
  const b = lastPerDay(opa)
  const days = [...label.keys()].sort()
  return {
    labels: days.map(d => label.get(d)!),
    okta: days.map(d => a.get(d)?.count ?? null),
    opa: days.map(d => b.get(d)?.count ?? null),
  }
}
