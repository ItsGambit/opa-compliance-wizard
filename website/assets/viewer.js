/* Image viewer for the product screenshots. Loaded with defer on pages that have pictures; no network calls except the big image itself,
   which is fetched only when a picture is opened. Without this script every picture is a plain link to the big image.
   A native <dialog> (showModal): the page behind is inert, Escape closes it, and Tab cannot reach the page. No inline style or script is used.
   Three views: the DEFAULT is the picture at its own size, but no wider than the window (so on a wide screen a tall screenshot
   opens at 100% and scrolls down; on a narrow one it fits the width); "Actual size" is 100% with panning; "Fit to window" shows all of it.
   A phone opens at actual size, because a picture fitted to a phone's width is no larger than in the page. */
(function () {
  if (!document.createElement('dialog').showModal) return          // an old browser keeps the plain links
  var dlg, stage, img, count, live, cap, capText, hint, loadMsg, actualBtn, fitBtn, prevBtn, nextBtn, tab, opener
  var list = [], at = 0, view = 'default', token = 0

  function visible() {
    return [].slice.call(document.querySelectorAll('a.shot-open')).filter(function (a) { return a.offsetParent !== null || getComputedStyle(a).display !== 'none' })
  }
  function el(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text) e.textContent = text; return e }
  function hide(n) { n.setAttribute('aria-hidden', 'true'); return n }
  /* A toolbar control: an icon, a text label (hidden on a phone), and the full name for assistive technology. */
  function ctl(tag, ico, label, short, keys, cls) {
    var b = el(tag, 'vw-btn' + (cls ? ' ' + cls : ''))
    if (tag === 'button') b.type = 'button'
    b.setAttribute('aria-label', label)
    if (keys) b.setAttribute('aria-keyshortcuts', keys)
    b.appendChild(hide(el('span', 'vw-ico', ico))); b.appendChild(hide(el('span', 'vw-lbl', short)))
    return b
  }
  function narrow() { return window.innerWidth < 700 }
  function firstSentence(t) { var m = /^[\s\S]*?[.!?](?=\s|$)/.exec(t); return (m ? m[0] : t).trim() }

  function build() {
    dlg = el('dialog', 'vw')
    var bar = el('div', 'vw-bar')
    count = el('span', 'vw-count'); hide(count)
    live = el('span', 'vh'); live.setAttribute('role', 'status')
    prevBtn = ctl('button', '‹', 'Previous image', 'Previous', 'ArrowLeft')
    nextBtn = ctl('button', '›', 'Next image', 'Next', 'ArrowRight')
    actualBtn = ctl('button', '1:1', 'Actual size', 'Actual size', '+')
    fitBtn = ctl('button', '⤢', 'Fit to window', 'Fit to window', '-', 'vw-fit')
    fitBtn.appendChild(hide(el('span', 'vw-lbl-s', 'Fit')))   // the short word a phone shows in place of the full label
    tab = ctl('a', '↗', 'Open image in new tab', 'New tab'); tab.target = '_blank'; tab.rel = 'noopener'
    var close = ctl('button', '✕', 'Close', 'Close', 'Escape', 'vw-close')
    ;[count, live, prevBtn, nextBtn, actualBtn, fitBtn, tab, close].forEach(function (n) { bar.appendChild(n) })
    stage = el('div', 'vw-stage'); stage.tabIndex = 0; stage.setAttribute('role', 'group'); stage.setAttribute('aria-label', 'Image. Arrow keys scroll when it is larger than the window.')
    img = document.createElement('img'); loadMsg = el('p', 'vw-load', 'Loading image…'); loadMsg.setAttribute('role', 'status')
    stage.appendChild(img); stage.appendChild(loadMsg)
    cap = el('div', 'vw-cap'); capText = el('p', ''); hint = el('p', 'vw-hint', 'Click the image for actual size, then drag to move around. Left and Right arrows change image.')
    cap.appendChild(capText); cap.appendChild(hint)
    ;[bar, stage, cap].forEach(function (n) { dlg.appendChild(n) })
    document.body.appendChild(dlg)

    close.addEventListener('click', function () { dlg.close() })
    prevBtn.addEventListener('click', function () { go(-1) })
    nextBtn.addEventListener('click', function () { go(1) })
    actualBtn.addEventListener('click', function () { setView(view === 'actual' ? 'default' : 'actual') })
    fitBtn.addEventListener('click', function () { setView(view === 'fit' ? 'default' : 'fit') })
    dlg.addEventListener('close', function () {
      document.documentElement.classList.remove('vw-lock'); token++; img.removeAttribute('src')
      if (opener && opener.focus) opener.focus()
    })
    dlg.addEventListener('keydown', function (e) {
      if (e.ctrlKey || e.metaKey || e.altKey) return
      var scrolling = e.target === stage && view !== 'fit' && (stage.scrollWidth > stage.clientWidth || stage.scrollHeight > stage.clientHeight)
      if (e.key === 'ArrowLeft' && !(scrolling && stage.scrollWidth > stage.clientWidth)) { e.preventDefault(); go(-1) }
      else if (e.key === 'ArrowRight' && !(scrolling && stage.scrollWidth > stage.clientWidth)) { e.preventDefault(); go(1) }
      else if (e.key === '+' || e.key === '=') { e.preventDefault(); setView('actual') }
      else if (e.key === '-' || e.key === '_') { e.preventDefault(); setView('fit') }
      else if (e.key === '0') { e.preventDefault(); setView('default') }
    })
    /* A click on the picture toggles actual size; dragging pans (a drag is not a click). */
    var sx, sy, sl, st, moved = false, down = false
    img.addEventListener('pointerdown', function (e) {
      if (e.pointerType === 'touch' || e.button !== 0) return
      down = true; moved = false; sx = e.clientX; sy = e.clientY; sl = stage.scrollLeft; st = stage.scrollTop
      if (stage.scrollWidth > stage.clientWidth || stage.scrollHeight > stage.clientHeight) { dlg.classList.add('is-panning'); img.setPointerCapture(e.pointerId) }
    })
    img.addEventListener('pointermove', function (e) {
      if (!down) return
      if (Math.abs(e.clientX - sx) + Math.abs(e.clientY - sy) > 4) moved = true
      if (moved) { stage.scrollLeft = sl - (e.clientX - sx); stage.scrollTop = st - (e.clientY - sy) }
    })
    function up() { down = false; dlg.classList.remove('is-panning') }
    img.addEventListener('pointerup', up); img.addEventListener('pointercancel', up)
    img.addEventListener('click', function () { if (moved) { moved = false; return } setView(view === 'actual' ? 'default' : 'actual') })
  }

  /* One of three views. Each toggle button keeps its own fixed name and says only whether its view is on. */
  function setView(v) {
    view = v
    dlg.classList.toggle('is-fit', v === 'fit'); dlg.classList.toggle('is-actual', v === 'actual')
    actualBtn.setAttribute('aria-pressed', v === 'actual' ? 'true' : 'false')
    fitBtn.setAttribute('aria-pressed', v === 'fit' ? 'true' : 'false')
    place()
  }
  /* Centering needs the picture's size, so it runs only once the picture has loaded. */
  function place() {
    if (!img.complete || !img.naturalWidth) return
    stage.scrollTop = 0
    stage.scrollLeft = view === 'actual' && !narrow() ? Math.max(0, (stage.scrollWidth - stage.clientWidth) / 2) : 0
  }

  function show(i) {
    at = (i + list.length) % list.length
    var a = list[at], thumb = a.querySelector('img'), fig = a.closest('figure'), fc = fig && fig.querySelector('figcaption')
    var text = (fc ? fc.textContent.trim() : '') || (thumb ? thumb.alt : '')
    var t = ++token
    dlg.classList.add('is-loading'); img.removeAttribute('src')
    img.alt = thumb ? thumb.alt : ''
    img.onload = img.onerror = function () { if (t !== token) return; dlg.classList.remove('is-loading'); place() }
    /* The picture's size in page pixels (a 2x file is twice that in device pixels), so that 100% means the size it has on a screen. */
    if (a.dataset.w && a.dataset.h) { img.setAttribute('width', a.dataset.w); img.setAttribute('height', a.dataset.h) }
    img.src = a.href; tab.href = a.href
    var n = 'Image ' + (at + 1) + ' of ' + list.length
    count.textContent = (at + 1) + ' of ' + list.length
    live.textContent = n + ': ' + firstSentence(text)
    dlg.setAttribute('aria-label', firstSentence(text))
    capText.textContent = text
    prevBtn.disabled = nextBtn.disabled = list.length < 2
    setView(narrow() ? 'actual' : 'default')
  }
  function go(d) { if (list.length > 1) show(at + d) }

  document.addEventListener('click', function (e) {
    var a = e.target.closest && e.target.closest('a.shot-open')
    if (!a || e.defaultPrevented || e.button !== 0 || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return   // open in a new tab etc. stays a plain link
    e.preventDefault()
    if (!dlg) build()
    list = visible(); opener = a
    var i = list.indexOf(a); show(i < 0 ? 0 : i)
    document.documentElement.classList.add('vw-lock')
    dlg.showModal(); actualBtn.focus()
  })
})()
