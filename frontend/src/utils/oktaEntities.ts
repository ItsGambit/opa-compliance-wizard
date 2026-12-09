import type { OktaEntity } from '../types'

/** What the Okta apps and policies page calls each kind of thing it can link (5.61.0). */
export const ENTITY_LABEL: Record<OktaEntity, string> = { user: 'User', group: 'Group', app: 'App', policy: 'Policy', device: 'Device' }

export interface Selection { entity: OktaEntity; id: string }
