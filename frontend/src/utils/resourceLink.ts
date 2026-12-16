/** The hash of one resource's full page: ids only (person, resource ref, environment). Never a name. */
export function resourceHash(personId: string, ref: string, environmentId: string): string {
  return `#/access/users/${encodeURIComponent(personId)}/resource/${encodeURIComponent(ref)}?env=${encodeURIComponent(environmentId)}`
}
