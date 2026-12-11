// Browser checks of the built site, served by tests/serve.sh (the real .htaccess, so the real Content-Security-Policy).
//   node tests/browser/check.mjs https://127.0.0.1:8443 [--shots DIR] [--feedback-live]
// Needs Playwright with Chromium. If it is not installed next to this file, set PLAYWRIGHT_DIR to a folder that has node_modules/playwright.
// Every page, at 320, 390, 768 and 1440 px, in every theme: no policy violations, no request to another host, no sideways scrolling,
// only the active theme's images fetched. Then: links, the 404 page, theme default and persistence, no-JavaScript, copy buttons, keyboard,
// and the install guides (contents list, copy buttons, terminal windows, tables and code that scroll inside themselves at 320 px).
import { createRequire } from 'node:module'
import fs from 'node:fs'
import path from 'node:path'
import zlib from 'node:zlib'

let chromium
try { ({ chromium } = await import('playwright')) } catch {
  const dir = process.env.PLAYWRIGHT_DIR
  if (!dir) { console.error('Playwright not found. Set PLAYWRIGHT_DIR.'); process.exit(2) }
  ({ chromium } = createRequire(path.join(dir, 'x.js'))('playwright'))
}
const args = process.argv.slice(2)
const base = (args[0] || '').replace(/\/$/, '')
if (!/^https?:\/\//.test(base)) { console.error('usage: check.mjs <base-url> [--shots DIR] [--feedback-live]'); process.exit(2) }
const shots = args.includes('--shots') ? args[args.indexOf('--shots') + 1] : null
const feedbackLive = args.includes('--feedback-live')
if (shots) fs.mkdirSync(shots, { recursive: true })

const GUIDES = ['what-you-need', 'computer', 'server', 'server-manual', 'verify', 'upgrade', 'troubleshooting', 'glossary'].map(s => `/install/${s}/`)
const PAGES = ['/', '/features/', '/install/', ...GUIDES, '/install/supported-platforms/', '/security/', '/feedback/', '/404.html']
const WIDTHS = [320, 390, 768, 1440]
const THEMES = ['light', 'dark', 'bold', 'system']   // 'system' is run on a device set to dark
const KEY = 'ocw-site-theme'
let failed = 0, passed = 0
const ok = (cond, name, detail = '') => { if (cond) passed++; else { failed++; console.log('FAIL', name, detail) } }
const browser = await chromium.launch()
const origin = new URL(base).origin

function watch(page) {
  const w = { violations: [], outside: [], errors: [], images: [], bytes: {}, failedReq: [] }
  page.on('console', m => { if (/Content Security Policy|Refused to|violates/i.test(m.text())) w.violations.push(m.text().slice(0, 200)) })
  page.on('pageerror', e => w.errors.push(String(e).slice(0, 200)))
  page.on('request', r => { const u = new URL(r.url()); if (u.origin !== origin && u.protocol !== 'data:') w.outside.push(r.url()) })
  page.on('requestfailed', r => w.failedReq.push(r.url()))
  page.on('response', async r => {
    const u = new URL(r.url()); if (/\.(png|webp)$/.test(u.pathname) && u.pathname.startsWith('/assets/')) w.images.push(u.pathname)
    try { const b = await r.body(); w.bytes[u.pathname] = { raw: b.length, type: r.headers()['content-type'] || '', status: r.status() } } catch {}
  })
  return w
}
async function scrollAll(page) {
  const total = await page.evaluate(() => document.documentElement.scrollHeight)
  for (let y = 0; y < total; y += 700) { await page.evaluate(v => window.scrollTo({ top: v, behavior: 'instant' }), y); await page.waitForTimeout(25) }
  await page.evaluate(() => window.scrollTo({ top: 0, behavior: 'instant' }))
  await page.waitForLoadState('networkidle')
}
const context = (opts = {}) => browser.newContext({ ignoreHTTPSErrors: true, ...opts })

// ── 1. Every page x width x theme ──────────────────────────────────────────────────────────
const weights = {}
for (const p of PAGES) for (const width of WIDTHS) for (const theme of THEMES) {
  const ctx = await context({ viewport: { width, height: width < 700 ? 844 : 900 }, colorScheme: theme === 'light' ? 'light' : 'dark', deviceScaleFactor: width < 700 ? 2 : 1 })
  await ctx.addInitScript(([k, t]) => { try { localStorage.setItem(k, t) } catch {} }, [KEY, theme])
  const page = await ctx.newPage(); const w = watch(page)
  const res = await page.goto(base + p, { waitUntil: 'load' })
  await scrollAll(page)
  const want = theme === 'system' ? 'dark' : theme
  const s = await page.evaluate(() => ({
    theme: document.documentElement.getAttribute('data-theme'),
    over: document.documentElement.scrollWidth - document.documentElement.clientWidth,
    inline: document.querySelectorAll('[style]').length + [...document.scripts].filter(x => !x.src).length + document.querySelectorAll('style').length,
    broken: [...document.images].filter(i => i.offsetParent !== null && (!i.complete || i.naturalWidth === 0)).map(i => i.currentSrc || i.src),
    shown: [...document.querySelectorAll('.shot picture')].filter(x => getComputedStyle(x).display !== 'none').map(x => x.className),
    wide: [...document.querySelectorAll('*')].filter(e => e.getBoundingClientRect().right > document.documentElement.clientWidth + 1 && getComputedStyle(e).position !== 'absolute' && !e.closest('.table-wrap, pre, .vh, .hp')).slice(0, 3).map(e => e.tagName + '.' + e.className),
    codeColor: (() => { const c = document.querySelector('.code:not(.out) pre code'); if (!c) return null; return getComputedStyle(c).color + '|' + getComputedStyle(c.closest('.code')).backgroundColor })(),
  }))
  const id = `${p} ${width}px ${theme}`
  ok(res.status() === 200, id + ' status', res.status())
  ok(w.violations.length === 0, id + ' policy violations', w.violations[0])
  ok(w.errors.length === 0, id + ' script errors', w.errors[0])
  ok(w.outside.length === 0, id + ' outside requests', w.outside[0])
  ok(w.failedReq.length === 0, id + ' failed requests', w.failedReq[0])
  ok(s.theme === want, id + ' theme applied', s.theme)
  ok(s.over <= 0 && s.wide.length === 0, id + ' sideways overflow', s.over + ' ' + s.wide.join(','))
  ok(s.inline === 0, id + ' inline style or script', s.inline)
  ok(s.broken.length === 0, id + ' broken images', s.broken[0])
  ok(s.shown.every(c => c === 't-' + want || c === 't-all'), id + ' only the active theme picture is shown', s.shown.join(','))
  const otherTheme = w.images.filter(i => /-(light|dark|bold)-[wp]\./.test(i) && !i.includes(`-${want}-`))
  ok(otherTheme.length === 0, id + ' fetched another theme\'s image', otherTheme[0])
  ok(!w.images.some(i => i.endsWith('.png')), id + ' fetched a PNG although WebP is supported', w.images.find(i => i.endsWith('.png')))
  if (width < 700) { const desk = w.images.filter(i => /-w\./.test(i) && !/evidence-(coverage|matrix)|maintenance/.test(i)); ok(desk.length === 0, id + ' phone fetched a desktop image', desk.join(',')) }
  if (s.codeColor) { const [fg, bg] = s.codeColor.split('|'); ok(fg !== bg && /rgb\(2[0-9]{2}, 2[0-9]{2}, 2[0-9]{2}\)/.test(fg), id + ' command text readable', s.codeColor) }
  if (theme === 'light' || (theme === 'dark' && width === 390)) {
    const text = Object.entries(w.bytes).filter(([, v]) => /html|css|javascript/.test(v.type))
    const gz = text.reduce((n, [k, v]) => n + v.raw, 0)
    weights[`${p} ${width} ${theme}`] = { requests: Object.keys(w.bytes).length, raw: Object.values(w.bytes).reduce((n, v) => n + v.raw, 0), text: gz, images: w.images.length }
  }
  await ctx.close()
}

// Home on a phone: transfer size as the server would send it with compression of text (measured by gzip here; the test server sends text uncompressed).
{
  const ctx = await context({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 3 })
  const page = await ctx.newPage(); const w = watch(page)
  await page.goto(base + '/', { waitUntil: 'networkidle' })
  const first = { n: Object.keys(w.bytes).length, raw: Object.values(w.bytes).reduce((n, v) => n + v.raw, 0) }
  let firstGz = 0
  for (const [k, v] of Object.entries(w.bytes)) { const r = await ctx.request.get(base + k); const b = await r.body(); firstGz += /html|css|javascript|svg/.test(v.type) ? zlib.gzipSync(b).length : b.length }
  await scrollAll(page)
  let gz = 0
  for (const [k, v] of Object.entries(w.bytes)) { const r = await ctx.request.get(base + k); const b = await r.body(); gz += /html|css|javascript|svg/.test(v.type) ? zlib.gzipSync(b).length : b.length }
  const raw = Object.values(w.bytes).reduce((n, v) => n + v.raw, 0)
  console.log(`HOME on a phone (390 px, Light): first view ${first.n} requests, ${(first.raw / 1024).toFixed(0)} KB raw, ${(firstGz / 1024).toFixed(0)} KB with text gzipped; whole page scrolled ${Object.keys(w.bytes).length} requests, ${(raw / 1024).toFixed(0)} KB raw, ${(gz / 1024).toFixed(0)} KB with text gzipped`)
  for (const [k, v] of Object.entries(w.bytes).sort((a, b) => b[1].raw - a[1].raw).slice(0, 8)) console.log('   ', (v.raw / 1024).toFixed(0).padStart(4), 'KB', k)
  ok(gz < 600 * 1024, 'Home on a phone stays under 600 KB', gz)
  await ctx.close()
}
for (const [k, v] of Object.entries(weights)) if (k.includes(' 390 ') || k.includes(' 1440 light')) console.log(`weight ${k.padEnd(28)} ${String(v.requests).padStart(3)} requests ${(v.raw / 1024).toFixed(0).padStart(5)} KB raw, ${v.images} images`)

// Screenshots for a person to look at (only with --shots): every page, three themes, phone and desktop.
if (shots) for (const p of PAGES) for (const width of [390, 1440]) for (const theme of ['light', 'dark', 'bold']) {
  const ctx = await context({ viewport: { width, height: 900 }, deviceScaleFactor: 1 })
  await ctx.addInitScript(([k, t]) => { try { localStorage.setItem(k, t) } catch {} }, [KEY, theme])
  const page = await ctx.newPage(); await page.goto(base + p); await scrollAll(page)
  await page.screenshot({ path: path.join(shots, `${p.replace(/\W+/g, '') || 'home'}-${theme}-${width}.png`), fullPage: true })
  await ctx.close()
}

// ── 2. Links ────────────────────────────────────────────────────────────────────────────────
{
  const ctx = await context(); const page = await ctx.newPage(); const seen = new Set(), outside = new Set()
  for (const p of PAGES) {
    await page.goto(base + p)
    for (const h of await page.evaluate(() => [...document.querySelectorAll('a[href], link[href]:not([rel=canonical]), script[src], img[src], source[srcset]')].map(e => e.href || e.src || new URL(e.getAttribute('srcset'), location.href).href))) {
      const u = new URL(h); if (u.origin === origin) seen.add(u.pathname + u.hash); else outside.add(u.origin + u.pathname.split('/').slice(0, 3).join('/'))
    }
  }
  for (const target of seen) {
    const [pathname, hash] = target.split('#')
    const r = await ctx.request.get(base + pathname)
    ok(r.status() === 200, 'internal link ' + target, r.status())
    if (hash && r.headers()['content-type'].includes('html')) ok((await r.text()).includes(`id="${hash}"`), 'anchor exists ' + target)
  }
  console.log(`links: ${seen.size} internal addresses checked; outside links go only to: ${[...outside].join(', ')}`)
  ok([...outside].every(o => o === 'https://github.com/ItsGambit/opa-compliance-wizard'), 'outside links only to the project repository', [...outside].join(' '))
  for (const f of ['/robots.txt', '/sitemap.xml', '/.well-known/security.txt', '/favicon.ico', '/favicon.svg', '/apple-touch-icon.png', '/og.png', '/assets/fonts/Inter-OFL.txt']) ok((await ctx.request.get(base + f)).status() === 200, f + ' is served')
  for (const f of ['/.htaccess', '/api/app-dir.php', '/.git/config', '/.env', '/deploy.conf', '/README.md']) ok([403, 404].includes((await ctx.request.get(base + f)).status()), f + ' is not served')

  // The endpoint's answers pass through the same .htaccess: the policy is on them, and Cache-Control is a single no-store.
  for (const [method, ep] of [['POST', '/api/feedback.php'], ['GET', '/api/feedback-token.php']]) {
    const r = await ctx.request.fetch(base + ep, { method, headers: { 'Content-Type': 'application/json' }, data: method === 'POST' ? '{}' : undefined })
    const all = r.headersArray().filter(h => h.name.toLowerCase() === 'cache-control').map(h => h.value)
    ok(all.length === 1 && all[0] === 'no-store', `${ep}: exactly one Cache-Control, no-store`, JSON.stringify(all))
    ok((r.headers()['content-security-policy'] || '').startsWith("default-src 'none'"), `${ep}: carries the policy`)
    ok(r.headersArray().filter(h => h.name.toLowerCase() === 'content-security-policy').length === 1, `${ep}: the policy is sent once`)
    if (!feedbackLive) ok(r.status() === 503, `${ep}: 503 while the form is off`, r.status())
  }
  ok([403, 404].includes((await ctx.request.get(base + '/api/.user.ini')).status()), '/api/.user.ini is not served')

  // The 404 page
  const r = await page.goto(base + '/no-such-page/'); const w = watch(page)
  ok(r.status() === 404, '404 status', r.status())
  ok((await page.textContent('h1')) === 'Page not found', '404 page has its heading')
  ok((r.headers()['content-security-policy'] || '').startsWith("default-src 'none'"), '404 page carries the policy')
  ok(await page.evaluate(() => getComputedStyle(document.body).fontFamily.includes('Inter')), '404 page is styled (absolute asset paths)')
  await page.click('.toc a[href="/install/"]'); ok(new URL(page.url()).pathname === '/install/', '404 page links work from any depth')
  await ctx.close()
}

// ── 3. Theme: default Light, persistence, System, no flash ──────────────────────────────────
{
  const ctx = await context({ colorScheme: 'dark', viewport: { width: 1440, height: 900 } }); const page = await ctx.newPage()
  await page.goto(base + '/')
  const first = await page.evaluate(k => ({ t: document.documentElement.dataset.theme, sel: document.getElementById('theme-select').value, stored: localStorage.getItem(k), bg: getComputedStyle(document.body).backgroundColor }), KEY)
  ok(first.t === 'light' && first.sel === 'light' && first.stored === null && first.bg === 'rgb(255, 255, 255)', 'first visit is Light, even on a dark device', JSON.stringify(first))
  ok((await page.$$eval('#theme-select option', o => o.map(x => x.textContent).join(','))) === 'System,Light,Dark,Bold', 'the picker offers System, Light, Dark, Bold')
  for (const t of ['dark', 'bold']) {
    await page.selectOption('#theme-select', t)
    ok(await page.evaluate(() => document.documentElement.dataset.theme) === t, `choosing ${t} applies at once`)
    await page.reload()
    ok(await page.evaluate(() => document.documentElement.dataset.theme + '|' + document.getElementById('theme-select').value) === `${t}|${t}`, `${t} survives a reload`)
    await page.goto(base + '/install/')
    ok(await page.evaluate(() => document.documentElement.dataset.theme) === t, `${t} carries to another page`)
  }
  await page.selectOption('#theme-select', 'system')
  ok(await page.evaluate(() => document.documentElement.dataset.theme) === 'dark', 'System on a dark device is Dark')
  await page.emulateMedia({ colorScheme: 'light' })
  await page.waitForFunction(() => document.documentElement.dataset.theme === 'light', null, { timeout: 3000 }).catch(() => {})
  ok(await page.evaluate(() => document.documentElement.dataset.theme) === 'light', 'System follows the device when it changes')
  await page.reload(); ok(await page.evaluate(() => document.documentElement.dataset.theme + '|' + document.getElementById('theme-select').value) === 'light|system', 'System survives a reload')
  // No flash: the theme is already set when the first element of <body> is parsed, before anything can paint.
  await page.evaluate(k => localStorage.setItem(k, 'bold'), KEY)
  await page.route('**/site.*.js', r => r.abort())           // the deferred script plays no part in it
  await page.goto(base + '/features/', { waitUntil: 'commit' })
  await page.waitForSelector('body', { state: 'attached' })
  ok(await page.evaluate(() => document.documentElement.dataset.theme) === 'bold', 'the theme is set before the body exists (no flash)')
  const head = await page.evaluate(() => { const s = [...document.head.querySelectorAll('script')].map(x => ({ src: x.getAttribute('src'), defer: x.defer, async: x.async })); return s })
  ok(/theme\.[0-9a-f]{10}\.js$/.test(head[0].src) && !head[0].defer && !head[0].async, 'theme script is first, in <head>, and blocks rendering')
  await page.evaluate(k => localStorage.setItem(k, '<img src=x onerror=1>'), KEY); await page.unroute('**/site.*.js'); await page.reload()
  ok(await page.evaluate(() => document.documentElement.dataset.theme) === 'light', 'a junk stored value falls back to Light')
  await ctx.close()
}

// ── 4. Without JavaScript ───────────────────────────────────────────────────────────────────
for (const width of [390, 1440]) {
  const ctx = await context({ javaScriptEnabled: false, colorScheme: 'dark', viewport: { width, height: 900 } }); const page = await ctx.newPage(); const w = watch(page)
  await page.goto(base + '/install/')
  ok(await page.getAttribute('html', 'data-theme') === 'light', `no JavaScript ${width}: Light`)
  ok(!(await page.isVisible('.theme-pick')) && !(await page.isVisible('.copy-btn')), `no JavaScript ${width}: picker and Copy buttons hidden`)
  ok(await page.isVisible('#nav a[href="/security/"]'), `no JavaScript ${width}: navigation visible`)
  ok(!(await page.isVisible('.menu-btn')), `no JavaScript ${width}: no dead Menu button`)
  await page.goto(base + '/')
  ok(await page.locator('.hero-shot picture.t-light img').evaluate(i => i.complete && i.naturalWidth > 0), `no JavaScript ${width}: product image shown`)
  if (shots) await page.screenshot({ path: path.join(shots, `nojs-home-${width}.png`) })
  await page.goto(base + '/feedback/')
  ok(await page.isVisible(feedbackLive ? 'text=The form needs JavaScript' : 'text=Feedback form opens soon'), `no JavaScript ${width}: feedback page says what to do`)
  ok(w.violations.length === 0, `no JavaScript ${width}: no policy violations`)
  await ctx.close()
}

// ── 5. Copy buttons ─────────────────────────────────────────────────────────────────────────
{
  const ctx = await context({ viewport: { width: 390, height: 844 }, permissions: ['clipboard-read', 'clipboard-write'] }); const page = await ctx.newPage()
  for (const [pg, least] of [['/install/', 10], ['/install/computer/', 8], ['/install/server/', 15], ['/install/verify/', 5], ['/install/upgrade/', 10], ['/install/troubleshooting/', 3], ['/install/server-manual/', 3]]) {
  await page.goto(base + pg)
  const n = await page.locator('.copy-btn').count(); ok(n >= least, pg + ' has copy buttons', n)
  for (let i = 0; i < n; i++) {
    const btn = page.locator('.copy-btn').nth(i)
    const want = await btn.evaluate(b => b.closest('.code').querySelector('pre').textContent)
    await btn.click()
    await page.waitForFunction(() => document.getElementById('copy-status').textContent === 'Copied')
    const got = await page.evaluate(() => navigator.clipboard.readText())
    ok(got === want && want.length > 3, `${pg} copy button ${i} copies its block exactly`, got.slice(0, 60))
    ok((await btn.textContent()) === 'Copied', `${pg} copy button ${i} says Copied`)
    ok(/^Copy: /.test(await btn.getAttribute('aria-label')), `${pg} copy button ${i} names its block`)
    await page.evaluate(() => { document.getElementById('copy-status').textContent = '' })
  }
  }
  await page.goto(base + '/install/')
  ok(await page.locator('#copy-status').evaluate(e => e.getAttribute('aria-live') === 'polite' && e.getAttribute('role') === 'status'), 'Copied is announced through a polite live region')
  const key = await page.locator('.code:has-text("Release signing public key") pre').textContent()
  ok(/^RW[A-Za-z0-9+/]{54}$/.test(key), 'the public key line is on Install, alone in its block', key)
  await page.waitForTimeout(2200); ok((await page.locator('.copy-btn').first().textContent()) === 'Copy', 'the button label returns to Copy')
  // Clipboard refused: the page says so.
  const ctx2 = await context({ viewport: { width: 390, height: 844 } }); const p2 = await ctx2.newPage()
  await p2.addInitScript(() => { Object.defineProperty(navigator, 'clipboard', { value: { writeText: () => Promise.reject(new Error('no')) } }) })
  await p2.goto(base + '/install/'); await p2.locator('.copy-btn').first().click()
  await p2.waitForFunction(() => document.getElementById('copy-status').textContent.startsWith('Could not copy'))
  ok(true, 'a refused copy is announced')
  await ctx.close(); await ctx2.close()
}

// ── 6. Keyboard and focus ───────────────────────────────────────────────────────────────────
for (const theme of ['light', 'dark', 'bold']) for (const p of PAGES) for (const width of [1440, 390]) {
  if (theme !== 'light' && width === 390 && p !== '/') continue
  const ctx = await context({ viewport: { width, height: 900 }, reducedMotion: 'reduce' })   // smooth scrolling off, so positions can be read at once
  await ctx.addInitScript(([k, t]) => { try { localStorage.setItem(k, t) } catch {} }, [KEY, theme])
  const page = await ctx.newPage(); await page.goto(base + p)
  await page.keyboard.press('Tab')
  const skip = await page.evaluate(() => { const a = document.activeElement, r = a.getBoundingClientRect(); return { cls: a.className, top: r.top, text: a.textContent } })
  ok(skip.cls === 'skip' && skip.top >= 0, `${p} ${width} ${theme}: first Tab shows the skip link`, JSON.stringify(skip))
  if (width === 390) {
    await page.keyboard.press('Tab'); await page.keyboard.press('Tab'); await page.keyboard.press('Tab')
    const onMenu = await page.evaluate(() => document.activeElement.classList.contains('menu-btn'))
    ok(onMenu, `${p} 390: Tab reaches the Menu button`)
    await page.keyboard.press('Enter')
    ok(await page.evaluate(() => document.querySelector('.menu-btn').getAttribute('aria-expanded') === 'true' && getComputedStyle(document.getElementById('nav')).display !== 'none'), `${p} 390: Enter opens the menu`)
    await page.keyboard.press('Escape')
    ok(await page.evaluate(() => document.querySelector('.menu-btn').getAttribute('aria-expanded') === 'false' && document.activeElement.classList.contains('menu-btn') && getComputedStyle(document.getElementById('nav')).display === 'none'), `${p} 390: Escape closes it and returns focus`)
    await ctx.close(); continue
  }
  const total = await page.evaluate(() => [...document.querySelectorAll('a[href], button, input, select, textarea, [tabindex]:not([tabindex="-1"])')].filter(e => e.offsetParent !== null || e.className === 'skip').filter(e => !e.disabled && e.tabIndex >= 0).length)
  const seen = new Set(); let noRing = [], offscreen = []
  for (let i = 0; i < total + 5; i++) {
    const f = await page.evaluate(() => {
      const a = document.activeElement; if (!a || a === document.body) return null
      const cs = getComputedStyle(a), r = a.getBoundingClientRect()
      const sib = a.matches('.choice input') ? getComputedStyle(a.nextElementSibling) : null
      const ring = (cs.outlineStyle !== 'none' && parseFloat(cs.outlineWidth) >= 2) || (sib && sib.outlineStyle !== 'none' && parseFloat(sib.outlineWidth) >= 2)
      if (!a.dataset.k) a.dataset.k = Math.random().toString(36).slice(2)
      return { k: a.dataset.k, ring, vis: r.width > 0 && r.height > 0 && r.bottom > 0 && r.top < innerHeight, what: a.tagName + ' ' + (a.textContent || a.id).trim().slice(0, 30), color: cs.outlineColor }
    })
    if (f) { seen.add(f.k); if (!f.ring) noRing.push(f.what); if (!f.vis) offscreen.push(f.what) }
    await page.keyboard.press('Tab')
  }
  ok(seen.size >= total, `${p} ${width} ${theme}: Tab reaches every control (${seen.size} of ${total})`)
  ok(noRing.length === 0, `${p} ${width} ${theme}: every focused control shows a focus ring`, noRing.slice(0, 3).join(' | '))
  ok(offscreen.length === 0, `${p} ${width} ${theme}: focus is scrolled into view`, offscreen.slice(0, 3).join(' | '))
  await ctx.close()
}

// ── 7. Structure a screen reader relies on ──────────────────────────────────────────────────
{
  const ctx = await context(); const page = await ctx.newPage()
  for (const p of PAGES) {
    await page.goto(base + p)
    const a = await page.evaluate(() => {
      const hs = [...document.querySelectorAll('h1,h2,h3,h4')].filter(h => h.offsetParent !== null || h.closest('.vh')).map(h => +h.tagName[1])
      let skips = 0; for (let i = 1; i < hs.length; i++) if (hs[i] > hs[i - 1] + 1) skips++
      return {
        lang: document.documentElement.lang, h1: document.querySelectorAll('h1').length, skips,
        noAlt: [...document.images].filter(i => !i.hasAttribute('alt')).length,
        landmarks: ['header', 'main', 'footer', 'nav'].every(t => document.querySelector(t)),
        unnamed: [...document.querySelectorAll('a[href], button')].filter(e => e.offsetParent !== null && !(e.textContent.trim() || e.getAttribute('aria-label'))).length,
        navs: [...document.querySelectorAll('nav')].every(n => n.getAttribute('aria-label')),
        small: [...document.querySelectorAll('a[href], button, select, input:not([type=hidden])')].filter(e => e.offsetParent !== null && !e.closest('.hp')).filter(e => { const r = e.getBoundingClientRect(); const inline = getComputedStyle(e).display === 'inline'; return !inline && (r.width < 24 || r.height < 24) }).map(e => e.outerHTML.slice(0, 60)),
        title: document.title, desc: document.querySelector('meta[name=description]').content, canonical: (document.querySelector('link[rel=canonical]') || {}).href,
      }
    })
    ok(await page.locator('footer .privacy').textContent().then(t => /no cookies/.test(t) && /only in your browser/.test(t)), `${p}: the privacy line is in the footer`)
    ok(a.lang === 'en' && a.h1 === 1 && a.skips === 0, `${p}: language, one h1, no skipped heading level`, JSON.stringify(a))
    ok(a.noAlt === 0 && a.landmarks && a.unnamed === 0 && a.navs, `${p}: alt text, landmarks, named controls`, JSON.stringify(a))
    ok(a.small.length === 0, `${p}: targets at least 24 px`, a.small.join(' | '))
    if (p !== '/404.html') ok(a.canonical === 'https://ocw.ruchir.pw' + p, `${p}: canonical address`, a.canonical)
  }
  await ctx.close()
}

// ── 8. The install guides ───────────────────────────────────────────────────────────────────
{
  const ctx = await context({ viewport: { width: 1440, height: 900 }, reducedMotion: 'reduce' }); const page = await ctx.newPage()
  await page.goto(base + '/install/')
  const index = await page.$$eval('.guide-index a', a => a.map(x => new URL(x.href).pathname))
  ok(JSON.stringify(index) === JSON.stringify(GUIDES), 'Install lists every guide, in reading order', index.join(' '))
  ok(await page.$$eval('main a[href]', a => a.every(x => !/\/blob\/[^/]+\/docs\/(what-you-need|install-computer|install-server|install-server-manual|verifying-releases|upgrading|troubleshooting|glossary)\.md/.test(x.href))), 'Install no longer sends a reader to GitHub for a guide that is on the site')
  for (const id of ['choose', 'guides', 'need', 'computer', 'server', 'verify', 'upgrade']) ok(await page.locator('#' + id).count() === 1, `Install keeps its #${id} anchor`)
  for (const [i, g] of GUIDES.entries()) {
    await page.goto(base + g)
    const a = await page.evaluate(() => {
      const toc = [...document.querySelectorAll('.guide-toc a[href^="#"]')]
      const h2 = [...document.querySelectorAll('.md h2')].map(h => h.id)
      return {
        tocTargets: toc.map(x => x.getAttribute('href').slice(1)), h2,
        missing: toc.filter(x => !document.getElementById(x.getAttribute('href').slice(1))).length,
        current: document.querySelector('#nav a[aria-current]')?.getAttribute('href'), crumb: document.querySelector('.crumbs a')?.getAttribute('href'),
        version: document.querySelector('.guide-meta')?.textContent || '', gh: document.querySelector('.guide-meta a')?.href || '',
        termCopy: document.querySelectorAll('.term .copy-btn').length, terms: document.querySelectorAll('.term pre').length,
        codeNoCopy: [...document.querySelectorAll('.md .code')].filter(c => !c.querySelector('.copy-btn')).length,
        scrollersNoKeyboard: [...document.querySelectorAll('.md pre, .md .table-wrap')].filter(e => e.tabIndex !== 0 || !e.getAttribute('aria-label')).length,
        outsideLinks: [...document.querySelectorAll('.md a[href]')].map(x => x.href).filter(h => !h.startsWith(location.origin + '/') && !h.startsWith('https://github.com/ItsGambit/opa-compliance-wizard')),
        movingRef: [...document.querySelectorAll('.md a[href*="/blob/main/"], .md a[href*="/blob/master/"]')].length,
        placeholder: document.querySelector('.md').textContent.includes('X.Y.Z'),
        pager: [...document.querySelectorAll('.guide-pager a')].map(x => new URL(x.href).pathname),
        shots: document.querySelectorAll('.md .guide-shot').length, shotAlt: [...document.querySelectorAll('.md .guide-shot img')].every(im => im.alt.length > 40 && im.loading === 'lazy'),
      }
    })
    ok(a.tocTargets.length >= 2 && a.missing === 0, `${g}: every entry of "On this page" has its heading`, a.missing)
    ok(a.h2.every(id => a.tocTargets.includes(id)), `${g}: every section is in "On this page"`)
    ok(a.current === '/install/' && a.crumb === '/install/', `${g}: Install is marked in the navigation and in the breadcrumb`, a.current)
    ok(/describes version \d+\.\d+\.\d+/.test(a.version) && /\/blob\/(v\d+\.\d+\.\d+|[0-9a-f]{40})\/docs\//.test(a.gh), `${g}: says which version it describes and links the same text on GitHub at a fixed ref`, a.gh)
    ok(a.termCopy === 0 && a.codeNoCopy === 0, `${g}: commands have a copy button, terminal output has none`)
    ok(a.scrollersNoKeyboard === 0, `${g}: every block that can scroll sideways is reachable by keyboard and named`, a.scrollersNoKeyboard)
    ok(a.outsideLinks.length === 0 && a.movingRef === 0, `${g}: links go only to this site and to the repository at a fixed ref`, a.outsideLinks[0])
    ok(!a.placeholder, `${g}: no version placeholder left`)
    ok(JSON.stringify(a.pager) === JSON.stringify([GUIDES[i - 1], GUIDES[i + 1]].filter(Boolean)), `${g}: previous and next follow the reading order`, a.pager.join(' '))
    ok(a.shotAlt, `${g}: every picture has real alt text and loads lazily`)
    // A contents link moves its heading to the top of the window.
    const last = a.tocTargets[a.tocTargets.length - 1]
    await page.click(`.guide-toc a[href="#${last}"]`)
    await page.waitForTimeout(150)
    const top = await page.evaluate(id => document.getElementById(id).getBoundingClientRect().top, last)
    ok(new URL(page.url()).hash === '#' + last && top >= -2 && top < 700, `${g}: a contents link goes to its heading`, top)
    await page.waitForFunction(id => document.querySelector('.guide-toc a[aria-current="location"]')?.getAttribute('href') === '#' + id, last, { timeout: 2000 }).catch(() => {})
    const cur = await page.evaluate(() => ({ marked: [...document.querySelectorAll('.guide-toc a[aria-current]')].map(x => x.getAttribute('href')), open: document.querySelector('.guide-toc details').open, sticky: getComputedStyle(document.querySelector('.guide-toc')).position }))
    ok(cur.open && cur.sticky === 'sticky' && cur.marked.length <= 1, `${g}: beside the text the contents list is open, stays in view and marks at most one section`, JSON.stringify(cur))
  }
  await ctx.close()
  // On a 320 px phone: nothing but tables and code may be wider than the screen, and those scroll inside themselves.
  const phone = await context({ viewport: { width: 320, height: 700 }, deviceScaleFactor: 2 }); const pp = await phone.newPage()
  for (const g of GUIDES) {
    await pp.goto(base + g)
    const m = await pp.evaluate(() => {
      const vw = document.documentElement.clientWidth
      const boxes = [...document.querySelectorAll('.md pre, .md .table-wrap')]
      return { page: document.documentElement.scrollWidth - vw, outer: boxes.filter(b => b.getBoundingClientRect().right > vw + 1 || b.getBoundingClientRect().left < -1).length,
        inner: boxes.filter(b => b.scrollWidth > b.clientWidth + 1).length, cant: boxes.filter(b => b.scrollWidth > b.clientWidth + 1 && !/auto|scroll/.test(getComputedStyle(b).overflowX)).length,
        toc: getComputedStyle(document.querySelector('.guide-toc')).position, img: [...document.querySelectorAll('.md img')].filter(i => i.offsetParent && i.getBoundingClientRect().width > vw).length }
    })
    ok(m.page <= 0 && m.outer === 0 && m.img === 0, `${g} at 320 px: the page does not scroll sideways`, JSON.stringify(m))
    ok(m.cant === 0, `${g} at 320 px: wide code and tables scroll inside themselves (${m.inner} do)`, m.cant)
    ok(m.toc !== 'sticky', `${g} at 320 px: the contents list is not sticky`)
  }
  // The contents list is closed on a phone until asked for, and closes again when a link in it is used.
  await pp.goto(base + '/install/server/')
  ok(await pp.evaluate(() => !document.querySelector('.guide-toc details').open), 'on a phone the contents list starts closed')
  await pp.click('.guide-toc summary')
  ok(await pp.evaluate(() => document.querySelector('.guide-toc details').open) && await pp.isVisible('.guide-toc a[href="#step-2-run-the-installer"]'), 'on a phone the contents list opens when asked')
  await pp.click('.guide-toc a[href="#step-2-run-the-installer"]')
  await pp.waitForTimeout(1500)
  const after = await pp.evaluate(() => ({ open: document.querySelector('.guide-toc details').open, top: Math.round(document.getElementById('step-2-run-the-installer').getBoundingClientRect().top), hash: location.hash }))
  ok(!after.open && Math.abs(after.top) < 80 && after.hash === '#step-2-run-the-installer', 'a contents link on a phone closes the list and shows its heading', JSON.stringify(after))
  await phone.close()
  // Without JavaScript a guide still reads: commands are selectable text, and the Copy buttons are hidden.
  const nojs = await context({ javaScriptEnabled: false, viewport: { width: 390, height: 844 } }); const np = await nojs.newPage()
  await np.goto(base + '/install/computer/')
  ok(!(await np.isVisible('.copy-btn')) && await np.isVisible('.md .code pre') && await np.isVisible('.guide-toc a'), 'no JavaScript: a guide shows its commands and contents, without Copy buttons')
  await nojs.close()
}

await browser.close()
console.log(`${passed} checks passed, ${failed} failed`)
process.exit(failed ? 1 : 0)
