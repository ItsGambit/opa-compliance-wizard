import { CONFIG_SENTENCE, } from '../../utils/accessMapText'
import { EXPORT_PRIVACY, LIGHT_TOKENS, PNG_TOO_LARGE, evidenceLines, pngPlan, type EvidenceHeader } from '../../utils/accessMapExport'
import { downloadBlob } from '../../utils/export'
import type { LegendItem } from './mapLegend'

// The image and the PDF of an Access map (5.62.0). The map is drawn by the same component, in an off-screen host, with the LIGHT tokens set on
// it; its computed colours are copied into presentation attributes, the whole thing (evidence header, map, legend, the configuration sentence)
// becomes one standalone SVG with no <foreignObject>, no external font and no external asset, and is drawn to a canvas through a blob: URL.
// A strict policy therefore needs img-src 'self' blob: and nothing else.

const BAKE = ['fill', 'stroke', 'stroke-width', 'stroke-dasharray', 'stroke-linecap', 'stroke-linejoin', 'paint-order', 'opacity', 'fill-opacity', 'font-size', 'font-weight', 'font-family'] as const
const FONT = 'Inter, -apple-system, "Segoe UI", Roboto, system-ui, sans-serif'
const esc = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;')

/** A host element with the light tokens set (custom properties through the DOM API, not an inline style attribute in the page). */
export function lightHost(): HTMLDivElement {
  const el = document.createElement('div')
  el.setAttribute('data-theme-export', 'light')
  for (const [k, v] of Object.entries(LIGHT_TOKENS)) el.style.setProperty(k, v)
  el.style.position = 'fixed'
  el.style.left = '-100000px'
  el.style.top = '0'
  el.style.width = '1400px'
  return el
}

/** Serialises an element's subtree with its computed colours and strokes written as attributes (no class, no CSS needed to read it back). */
export function bakeSvg(svg: SVGSVGElement): string {
  const clone = svg.cloneNode(true) as SVGSVGElement
  const live = [svg, ...Array.from(svg.querySelectorAll('*'))]
  const copy = [clone, ...Array.from(clone.querySelectorAll('*'))]
  const hide: Element[] = []
  live.forEach((src, i) => {
    const dst = copy[i]
    const cs = getComputedStyle(src)
    if (cs.display === 'none') { hide.push(dst); return }
    for (const prop of BAKE) {
      const v = cs.getPropertyValue(prop)
      if (v && v !== 'none' && !(prop === 'opacity' && v === '1')) dst.setAttribute(prop, v)
      else if (v === 'none' && (prop === 'fill' || prop === 'stroke')) dst.setAttribute(prop, 'none')
    }
    if (dst.getAttribute('stroke') === 'currentColor' || (src.tagName.toLowerCase() === 'svg' && src.getAttribute('stroke') === 'currentColor')) dst.setAttribute('stroke', cs.color)
    dst.removeAttribute('class')
    dst.removeAttribute('data-testid')
    dst.removeAttribute('data-path')
  })
  hide.forEach(h => h.remove())
  clone.querySelectorAll('title').forEach(t => t.remove())
  clone.removeAttribute('class')
  clone.removeAttribute('role')
  return new XMLSerializer().serializeToString(clone)
}

export interface Composed { svg: string; width: number; height: number }

function wrapText(text: string, chars: number): string[] {
  const out: string[] = []
  let cur = ''
  for (const w of text.split(/\s+/)) {
    if ((cur + ' ' + w).trim().length > chars && cur) { out.push(cur); cur = w } else cur = (cur + ' ' + w).trim()
  }
  if (cur) out.push(cur)
  return out
}

/** The whole page: title, evidence lines, the figure, the legend, the configuration sentence. `innerSvg` is already baked. */
export function composeExportSvg(innerSvg: string, innerW: number, innerH: number, header: EvidenceHeader, legend: LegendItem[], dimsNote?: string): Composed {
  const M = 40
  const W = Math.max(innerW, 1000) + M * 2
  const lines = evidenceLines(header)
  let y = M + 6
  const parts: string[] = []
  parts.push(`<text x="${M}" y="${y + 16}" font-size="22" font-weight="600" fill="#16191F">${esc(header.title)}</text>`)
  y += 40
  for (const l of lines) {
    const wrapped = wrapText(l.value, Math.floor((W - 2 * M - 170) / 7))
    parts.push(`<text x="${M}" y="${y + 12}" font-size="13" fill="#4A5261">${esc(l.label)}</text>`)
    wrapped.forEach((w, i) => parts.push(`<text x="${M + 170}" y="${y + 12 + i * 17}" font-size="13" fill="#16191F">${esc(w)}</text>`))
    y += 8 + wrapped.length * 17
  }
  y += 14
  parts.push(`<rect x="${M}" y="${y}" width="${innerW}" height="${innerH}" fill="${LIGHT_TOKENS['--map-ground']}" stroke="${LIGHT_TOKENS['--color-border']}"/>`)
  parts.push(`<g transform="translate(${M} ${y})">${innerSvg}</g>`)
  y += innerH + 22
  let x = M
  for (const item of legend) {
    const dash = item.dash ? ` stroke-dasharray="${item.dash}"` : ''
    parts.push(`<line x1="${x}" x2="${x + 30}" y1="${y}" y2="${y}" stroke="${LIGHT_TOKENS[item.token]}" stroke-width="${item.width ?? 2}"${dash} stroke-linecap="round"/>`)
    parts.push(`<text x="${x + 38}" y="${y + 4}" font-size="12" fill="#4A5261">${esc(item.label)}</text>`)
    x += 38 + item.label.length * 6.4 + 24
    if (x > W - 220) { x = M; y += 22 }
  }
  y += 34
  for (const line of [...wrapText(CONFIG_SENTENCE, Math.floor((W - 2 * M) / 6.6)), ...wrapText(EXPORT_PRIVACY, Math.floor((W - 2 * M) / 6.6)), ...(dimsNote ? wrapText(dimsNote, 140) : [])]) {
    parts.push(`<text x="${M}" y="${y}" font-size="12" fill="#4A5261">${esc(line)}</text>`)
    y += 17
  }
  const H = y + M - 8
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="${W}" height="${H}" viewBox="0 0 ${W} ${H}" font-family='${FONT}'><rect width="${W}" height="${H}" fill="#FFFFFF"/>${parts.join('')}</svg>`
  return { svg, width: W, height: H }
}

/** Draws a composed SVG to a PNG at twice its size (capped by area and by the long side). Throws PNG_TOO_LARGE when even 1x is too big. */
export async function svgToPngBlob(c: Composed): Promise<Blob> {
  const plan = pngPlan(c.width, c.height)
  if (!plan) throw new Error(PNG_TOO_LARGE)
  const url = URL.createObjectURL(new Blob([c.svg], { type: 'image/svg+xml;charset=utf-8' }))
  try {
    const img = new Image()
    img.decoding = 'async'
    await new Promise<void>((resolve, reject) => { img.onload = () => resolve(); img.onerror = () => reject(new Error('The image could not be drawn in this browser. Export a PDF or a CSV instead.')); img.src = url })
    const canvas = document.createElement('canvas')
    canvas.width = Math.ceil(c.width * plan.scale)
    canvas.height = Math.ceil(c.height * plan.scale)
    const ctx = canvas.getContext('2d')
    if (!ctx) throw new Error('This browser cannot draw the image. Export a PDF or a CSV instead.')
    ctx.fillStyle = '#FFFFFF'
    ctx.fillRect(0, 0, canvas.width, canvas.height)
    ctx.drawImage(img, 0, 0, canvas.width, canvas.height)
    return await new Promise<Blob>((resolve, reject) => canvas.toBlob(b => (b ? resolve(b) : reject(new Error('The image could not be saved. Export a PDF or a CSV instead.'))), 'image/png'))
  } finally {
    URL.revokeObjectURL(url)
  }
}

export async function downloadPng(c: Composed, base: string): Promise<void> {
  downloadBlob(`${base}.png`, await svgToPngBlob(c))
}

/** The PDF: the same page in a print layout and the browser's print dialog (the Overview's pattern); no PDF library. */
export function printPage(c: Composed, title: string): boolean {
  const w = window.open('', '_blank')
  if (!w) return false
  w.document.open()
  w.document.write(`<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${esc(title)}</title><style>@page{size:A4 landscape;margin:10mm}body{margin:0;background:#fff}svg{width:100%;height:auto;display:block}</style></head><body>${c.svg}<script>window.onload=function(){setTimeout(function(){window.print()},200)}</script></body></html>`)
  w.document.close()
  return true
}
