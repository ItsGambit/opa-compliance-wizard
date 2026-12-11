/* Image viewer for the product screenshots. Loaded with defer on pages that have pictures; no network calls except the big image itself,
   which is fetched only when a picture is opened. Without this script every picture is a plain link to the big image.
   A native <dialog> (showModal): the page behind is inert, focus cannot leave it, Escape closes it. No inline style or script is used. */
(function () {
  if (!document.createElement('dialog').showModal) return          // an old browser keeps the plain links
  var dlg, stage, img, count, cap, zoomBtn, prevBtn, nextBtn, tab, opener, list = [], at = 0, full = false

  function visible() {
    return [].slice.call(document.querySelectorAll('a.shot-open')).filter(function (a) { return a.offsetParent !== null || getComputedStyle(a).display !== 'none' })
  }
  function el(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text) e.textContent = text; return e }
  function btn(ico, label, cls) {
    var b = el('button', 'vw-btn' + (cls ? ' ' + cls : '')); b.type = 'button'; b.setAttribute('aria-label', label)
    b.appendChild(el('span', 'vw-ico', ico)); b.firstChild.setAttribute('aria-hidden', 'true')
    var l = el('span', 'vw-lbl', ' ' + label.split(' (')[0]); l.setAttribute('aria-hidden', 'true'); b.appendChild(l)
    return b
  }

  function build() {
    dlg = el('dialog', 'vw'); dlg.setAttribute('aria-label', 'Larger image')
    var bar = el('div', 'vw-bar')
    count = el('span', 'vw-count'); count.setAttribute('aria-live', 'polite')
    prevBtn = btn('‹', 'Previous image (Left arrow)'); nextBtn = btn('›', 'Next image (Right arrow)')
    zoomBtn = btn('+', 'Zoom to full size (+)')
    tab = el('a', 'vw-btn'); tab.target = '_blank'; tab.rel = 'noopener'; tab.setAttribute('aria-label', 'Open the image in a new tab, to pinch and zoom')
    tab.appendChild(el('span', 'vw-ico', '↗')); tab.firstChild.setAttribute('aria-hidden', 'true')
    var tl = el('span', 'vw-lbl', ' New tab'); tl.setAttribute('aria-hidden', 'true'); tab.appendChild(tl)
    var close = btn('✕', 'Close (Escape)', 'vw-close')
    ;[count, prevBtn, nextBtn, zoomBtn, tab, close].forEach(function (n) { bar.appendChild(n) })
    stage = el('div', 'vw-stage'); stage.tabIndex = 0; stage.setAttribute('role', 'group'); stage.setAttribute('aria-label', 'Image. Arrow keys scroll when zoomed in.')
    img = document.createElement('img'); stage.appendChild(img)
    cap = el('div', 'vw-cap'); cap.setAttribute('aria-live', 'off')
    ;[bar, stage, cap].forEach(function (n) { dlg.appendChild(n) })
    document.body.appendChild(dlg)

    close.addEventListener('click', function () { dlg.close() })
    prevBtn.addEventListener('click', function () { go(-1) })
    nextBtn.addEventListener('click', function () { go(1) })
    zoomBtn.addEventListener('click', function () { setFull(!full) })
    dlg.addEventListener('close', function () {
      document.documentElement.classList.remove('vw-lock'); img.removeAttribute('src')
      if (opener && opener.focus) opener.focus()
    })
    dlg.addEventListener('keydown', function (e) {
      if (e.ctrlKey || e.metaKey || e.altKey) return
      if (e.key === 'ArrowLeft' && !(full && e.target === stage)) { e.preventDefault(); go(-1) }
      else if (e.key === 'ArrowRight' && !(full && e.target === stage)) { e.preventDefault(); go(1) }
      else if (e.key === '+' || e.key === '=') { e.preventDefault(); setFull(true) }
      else if (e.key === '-' || e.key === '_' || e.key === '0') { e.preventDefault(); setFull(false) }
    })
    /* Click toggles zoom; dragging pans when zoomed in (a drag is not a click). */
    var sx, sy, sl, st, moved = false, down = false
    img.addEventListener('pointerdown', function (e) {
      if (e.pointerType === 'touch' || e.button !== 0) return
      down = true; moved = false; sx = e.clientX; sy = e.clientY; sl = stage.scrollLeft; st = stage.scrollTop
      if (full) { dlg.classList.add('is-panning'); img.setPointerCapture(e.pointerId) }
    })
    img.addEventListener('pointermove', function (e) {
      if (!down || !full) return
      if (Math.abs(e.clientX - sx) + Math.abs(e.clientY - sy) > 4) moved = true
      stage.scrollLeft = sl - (e.clientX - sx); stage.scrollTop = st - (e.clientY - sy)
    })
    function up() { down = false; dlg.classList.remove('is-panning') }
    img.addEventListener('pointerup', up); img.addEventListener('pointercancel', up)
    img.addEventListener('click', function () { if (moved) { moved = false; return } setFull(!full) })
    /* A click on the dark area around the dialog is not possible (it is full screen); the Close button and Escape close it. */
  }

  function setFull(on) {
    full = on; dlg.classList.toggle('is-full', on)
    zoomBtn.setAttribute('aria-label', on ? 'Fit to window (-)' : 'Zoom to full size (+)')
    zoomBtn.firstChild.textContent = on ? '−' : '+'
    zoomBtn.lastChild.textContent = on ? ' Fit to window' : ' Zoom to full size'
    zoomBtn.setAttribute('aria-pressed', on ? 'true' : 'false')
    if (on) {            /* start at the middle of the picture, or at its left edge on a phone, where the text starts */
      stage.scrollLeft = narrow() ? 0 : (stage.scrollWidth - stage.clientWidth) / 2; stage.scrollTop = 0
    }
  }

  function show(i) {
    at = (i + list.length) % list.length
    var a = list[at], thumb = a.querySelector('img'), fig = a.closest('figure'), fc = fig && fig.querySelector('figcaption')
    img.alt = thumb ? thumb.alt : ''
    img.src = a.href; tab.href = a.href
    count.textContent = 'Image ' + (at + 1) + ' of ' + list.length
    cap.textContent = ''
    var text = fc ? fc.textContent.trim() : ''
    var p = el('p', '', text || img.alt); cap.appendChild(p)
    if (text && img.alt && img.alt !== text) cap.appendChild(el('p', 'vw-hint', img.alt))
    cap.appendChild(el('p', 'vw-hint', 'Click the image to zoom to full size, then drag to move around. Left and Right arrows change image.'))
    prevBtn.disabled = nextBtn.disabled = list.length < 2
    setFull(narrow()); if (!narrow()) { stage.scrollLeft = 0; stage.scrollTop = 0 }   /* a phone opens at full size: fitted, the text would be no larger than in the page */
  }
  function narrow() { return window.innerWidth < 700 }
  function go(d) { if (list.length > 1) show(at + d) }

  document.addEventListener('click', function (e) {
    var a = e.target.closest && e.target.closest('a.shot-open')
    if (!a || e.defaultPrevented || e.button !== 0 || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return   // open in a new tab etc. stays a plain link
    e.preventDefault()
    if (!dlg) build()
    list = visible(); opener = a
    var i = list.indexOf(a); show(i < 0 ? 0 : i)
    document.documentElement.classList.add('vw-lock')
    dlg.showModal(); zoomBtn.focus()
  })
})()
