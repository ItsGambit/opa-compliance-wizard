export const EXPIRING_SOON_SECONDS = 60
export const LAST_CALL_SECONDS = 30

/** What a screen reader hears while the unlock runs: the minute it is on, then "1 minute left", then the last half minute. Never a count of
 * seconds (a status that changed every second was announced sixty times). */
export function announcement(left: number): string {
  if (left > EXPIRING_SOON_SECONDS) return `Unlocked for changes in OPA and Okta, ${Math.ceil(left / 60)} minutes left`
  if (left > LAST_CALL_SECONDS) return 'Unlocked for changes in OPA and Okta, 1 minute left'
  return 'Unlocked for changes in OPA and Okta, less than 30 seconds left'
}
