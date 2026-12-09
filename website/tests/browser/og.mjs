// Renders the link-preview image (public/og.png, 1200 x 630) from the real Home hero of a built, served site.
//   node tests/browser/og.mjs https://127.0.0.1:8443 website/public/og.png
// Run it again when the headline or the hero changes, then rebuild. Needs Playwright (see check.mjs).
import { createRequire } from 'node:module'
import path from 'node:path'
let chromium
try { ({ chromium } = await import('playwright')) } catch { ({ chromium } = createRequire(path.join(process.env.PLAYWRIGHT_DIR || '.', 'x.js'))('playwright')) }
const [base, out] = process.argv.slice(2)
const browser = await chromium.launch()
// The top 1200 x 630 of Home in the Light theme: brand, headline, subline and the 90-day figure.
const ctx = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1200, height: 630 }, deviceScaleFactor: 1, colorScheme: 'light' })
const page = await ctx.newPage()
await page.goto(base.replace(/\/$/, '') + '/', { waitUntil: 'networkidle' })
await page.evaluate(() => document.fonts.ready)
// The picture must not go stale with each release: the button loses its version number.
await page.evaluate(() => { for (const a of document.querySelectorAll('.hero .btn-primary')) a.textContent = 'Download OCW' })
await page.screenshot({ path: out, clip: { x: 0, y: 0, width: 1200, height: 630 } })
await browser.close()
console.log('wrote', out)
