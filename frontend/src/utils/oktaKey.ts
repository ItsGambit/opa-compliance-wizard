/** 5.64.0: the age of an Okta sign-in key, and when the tool reminds the owner to rotate it. */
export const KEY_REMINDER_DAYS = 365

export function keyAgeDays(created: string | undefined, now = Date.now()): number | null {
  const t = created ? Date.parse(created) : NaN
  return Number.isFinite(t) ? Math.max(0, Math.floor((now - t) / 86_400_000)) : null
}
