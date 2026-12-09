// The feedback form end to end, in a browser, against a PREVIEW build with the form switched on (see README, "The feedback form").
//   node tests/browser/feedback.mjs https://127.0.0.1:8443 <app-dir>
// <app-dir> is the folder serve.sh was given: it holds config/feedback.php (enabled, origin = the base URL, per_client_per_day = 3) and data/.
import { createRequire } from 'node:module'
import fs from 'node:fs'
import path from 'node:path'
let chromium
try { ({ chromium } = await import('playwright')) } catch { ({ chromium } = createRequire(path.join(process.env.PLAYWRIGHT_DIR || '.', 'x.js'))('playwright')) }
const [base, appDir, shots] = process.argv.slice(2)
let failed = 0, passed = 0
const ok = (c, name, d = '') => { if (c) passed++; else { failed++; console.log('FAIL', name, d) } }
const stored = () => fs.readdirSync(path.join(appDir, 'data')).filter(f => f.startsWith('feedback-')).flatMap(f => fs.readFileSync(path.join(appDir, 'data', f), 'utf8').trim().split('\n').filter(Boolean).map(l => JSON.parse(l)))
const browser = await chromium.launch()
for (const width of [390, 1440]) {
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width, height: 900 } })
  const page = await ctx.newPage(); const bad = []
  page.on('console', m => { if (/Content Security Policy|Refused to|violates/i.test(m.text())) bad.push(m.text()) })
  page.on('pageerror', e => bad.push(String(e)))
  page.on('request', r => { if (new URL(r.url()).origin !== new URL(base).origin) bad.push('outside ' + r.url()) })
  const tokenSeen = page.waitForResponse(r => r.url().endsWith('/api/feedback-token.php'))
  await page.goto(base + '/feedback/')
  ok((await tokenSeen).status() === 200, `${width}: the page fetched a token`)
  ok(await page.isVisible('#fb-form') && !(await page.isVisible('#fb-closed')), `${width}: the form is shown`)
  const before = stored().length

  await page.click('#fb-send')
  ok(await page.isVisible('#fb-summary') && await page.evaluate(() => document.activeElement.id === 'fb-summary'), `${width}: empty send shows the summary and moves focus to it`)
  ok((await page.textContent('#fb-summary h2')) === 'Not sent yet. Fix 3 things:', `${width}: the summary counts the problems`, await page.textContent('#fb-summary h2'))
  ok(await page.getAttribute('#fb-message', 'aria-invalid') === 'true' && await page.isVisible('#fb-message-err'), `${width}: the message field is marked and explained`)
  await page.click('#fb-summary a[href="#fb-message"]')
  ok(await page.evaluate(() => document.activeElement.id === 'fb-message'), `${width}: a summary link moves focus to its field`)
  if (shots && width === 390) await page.screenshot({ path: path.join(shots, 'feedback-live-errors-390.png'), fullPage: true })

  await page.check('#fb-type-idea', { force: true })
  await page.fill('#fb-message', 'my key is 00' + 'Ab1_'.repeat(10))
  await page.fill('#fb-email', 'name@example')
  await page.check('#fb-consent')
  await page.click('#fb-send')
  ok((await page.textContent('#fb-message-err')).includes('looks like it contains a token'), `${width}: token-like text is caught in the page`)
  ok((await page.textContent('#fb-email-err')).includes('name@example.com'), `${width}: a bad address is explained`)
  ok(stored().length === before, `${width}: nothing was sent`)

  const text = `Browser test ${width}: the weekly chart would be easier to read with a legend. <b>not markup</b>`
  await page.fill('#fb-message', text); await page.fill('#fb-email', ''); await page.fill('#fb-version', '5.60.0')
  ok((await page.textContent('#fb-count')).startsWith(String(text.length)), `${width}: the counter follows the text`)
  await page.waitForTimeout(3200)   // the server refuses a message sent within 3 seconds of loading the form
  const posted = page.waitForResponse(r => r.url().endsWith('/api/feedback.php'))
  await page.click('#fb-send')
  const res = await posted
  ok(res.status() === 200 && res.request().method() === 'POST' && res.request().headers()['content-type'] === 'application/json', `${width}: the message was posted as JSON`, res.status())
  await page.waitForSelector('#fb-success:not([hidden])')
  ok(await page.evaluate(() => document.activeElement.id === 'fb-success') && !(await page.isVisible('#fb-form')), `${width}: success is shown and focused; the form is gone`)
  const all = stored(); const last = all[all.length - 1]
  ok(all.length === before + 1 && last.message === text && last.type === 'idea' && last.version === '5.60.0' && last.email === null, `${width}: exactly that message is stored`, JSON.stringify(last))
  if (shots && width === 390) await page.screenshot({ path: path.join(shots, 'feedback-live-sent-390.png') })
  await page.click('#fb-again')
  ok(await page.isVisible('#fb-form') && (await page.inputValue('#fb-message')) === '' && await page.evaluate(() => document.activeElement.id === 'fb-message'), `${width}: Send another message gives an empty form`)
  if (shots) await page.screenshot({ path: path.join(shots, `feedback-live-empty-${width}.png`), fullPage: true })
  ok(bad.length === 0, `${width}: no policy violation, script error or outside request`, bad[0])
  await ctx.close()
}
// The daily limit (3 in the test settings; two are used): one more is stored, the next is refused and the page says why.
{
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 390, height: 844 } }); const page = await ctx.newPage()
  await page.goto(base + '/feedback/')
  const send = async () => { await page.check('#fb-type-bug', { force: true }); await page.fill('#fb-message', 'Limit test'); await page.check('#fb-consent'); await page.waitForTimeout(3200); const r = page.waitForResponse(x => x.url().endsWith('/api/feedback.php')); await page.click('#fb-send'); return (await r).status() }
  ok(await send() === 200, 'third message of the day is stored')
  await page.click('#fb-again')
  ok(await send() === 429, 'fourth message of the day is refused (429)')
  await page.waitForSelector('#fb-failed:not([hidden])')
  ok(await page.isVisible('#fb-failed [data-why="rate"]') && !(await page.isVisible('#fb-failed [data-why="send"]')) && (await page.inputValue('#fb-message')) === 'Limit test', 'the page says why, and keeps the text')
  ok(await page.evaluate(() => document.activeElement.id === 'fb-failed'), 'focus moves to the explanation')
  await ctx.close()
}
// The server switch goes off while the page is built with the form: the page says the form is not available.
{
  const cfg = path.join(appDir, 'config', 'feedback.php'); fs.renameSync(cfg, cfg + '.off')
  try {
    const ctx = await browser.newContext({ ignoreHTTPSErrors: true }); const page = await ctx.newPage()
    await page.goto(base + '/feedback/'); await page.waitForSelector('#fb-closed:not([hidden])')
    ok(!(await page.isVisible('#fb-form')), 'endpoint off: the form is replaced by the "not available" note')
    await ctx.close()
  } finally { fs.renameSync(cfg + '.off', cfg) }
}
await browser.close()
console.log(`${passed} checks passed, ${failed} failed`)
process.exit(failed ? 1 : 0)
