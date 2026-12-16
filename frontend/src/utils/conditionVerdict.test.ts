import { describe, expect, it } from 'vitest'
import { policy, rule } from '../test/accessFixtures'
import type { PolicyRuleCondition } from '../types'
import { conditionVerdict, durationRange, durationText } from './conditionVerdict'
import { describeCondition } from './policy'
import { verbsFor, verbsText } from './verbs'

const mfa = (s?: number): PolicyRuleCondition => ({ condition_type: 'mfa', condition_value: s ? { re_auth_frequency_in_seconds: s } : {} })
const approval = (s: number): PolicyRuleCondition => ({ condition_type: 'access_request', condition_value: { request_type_name: 'r', expires_after_seconds: s } })
const gateway = (rec: boolean): PolicyRuleCondition => ({ condition_type: 'gateway', condition_value: { session_recording: rec } })
const way = (conditions: PolicyRuleCondition[], inactive = false) => ({ policy: policy('p', 'P', [], [], { active: !inactive }), rule: rule('R', 'Servers', [], { conditions }), inactive })

describe('conditionVerdict', () => {
  it('formats durations exactly, never rounding a policy value', () => {
    expect([45, 900, 3600, 28800].map(durationText)).toEqual(['45 s', '15 min', '60 min', '8 h'])
    expect([90, 100, 3599, 5400, 5430, 86400, 7200].map(durationText)).toEqual(['1 min 30 s', '1 min 40 s', '59 min 59 s', '90 min', '90 min 30 s', '24 h', '2 h'])
    expect(durationRange(1800, 3600)).toBe('30–60 min')
    expect(durationRange(900, 28800)).toBe('15 min to 8 h')
    expect(durationRange(7200, 28800)).toBe('2–8 h')
  })

  it('words a condition the same in the list as in the chip', () => {
    expect(describeCondition({ condition_type: 'mfa', condition_value: { re_auth_frequency_in_seconds: 90 } })).toBe('MFA required (every 1 min 30 s)')
    expect(conditionVerdict([way([mfa(90)])]).chips[0].text).toBe('MFA · every 1 min 30 s')
    expect(describeCondition({ condition_type: 'access_request', condition_value: { request_type_name: 'r', expires_after_seconds: 3600 } })).toContain('expires after 60 min')
    expect(conditionVerdict([way([approval(3600)])]).chips[0].text).toBe('Approval · 60 min')
  })

  it('states what one way in lists', () => {
    const v = conditionVerdict([way([mfa(3600), gateway(true)])])
    expect(v.line).toBe('On this way in: MFA · every 60 min, Gateway, Recording')
    expect(v.risky).toBe(false)
  })

  it('intersects the kinds across active ways in and shows a range', () => {
    const v = conditionVerdict([way([mfa(1800), gateway(false)]), way([mfa(3600)])])
    expect(v.line).toBe('On every way in: MFA · every 30–60 min')
    expect(v.varies).toBe(true)
    expect(v.chips.map(c => c.text)).toContain('Varies by way in')
  })

  it('says once per session, and lists approval durations', () => {
    expect(conditionVerdict([way([mfa()])]).chips[0].text).toBe('MFA · once per session')
    expect(conditionVerdict([way([approval(900)]), way([approval(28800)])]).chips[0].text).toBe('Approval · 15 min, 8 h')
  })

  it('says when nothing is common, and flags a way in with neither MFA nor approval', () => {
    const v = conditionVerdict([way([mfa(60)]), way([])])
    expect(v.line).toBe('No condition is listed on every way in.')
    expect(v.risky).toBe(true)
    expect(conditionVerdict([way([])]).line).toBe('No condition is listed.')
  })

  it('ignores inactive ways in', () => {
    const v = conditionVerdict([way([mfa(60)]), way([], true)])
    expect(v.risky).toBe(false)
    expect(v.activeWays).toBe(1)
    expect(v.inactiveWays).toBe(1)
    expect(conditionVerdict([way([], true)]).line).toBe('')
  })
})

describe('verbs', () => {
  it('keeps the fixed order and the full phrase', () => {
    const v = verbsFor(['Rotate the password', 'List', 'Check out the password for SSH', 'View the password', 'Something else'])
    expect(v.map(x => x.short)).toEqual(['List', 'View', 'Check out SSH', 'Rotate', 'Something else'])
    expect(v[1].full).toBe('View the password')
    expect(verbsText(['SSH as admin', 'List'])).toBe('List, SSH as admin')
  })
})
