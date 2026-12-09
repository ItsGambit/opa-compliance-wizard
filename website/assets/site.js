/* Theme picker, mobile menu and copy buttons. No network calls. Loaded with defer; theme.js has already set the theme. */
(function () {
  var root = document.documentElement
  var KEY = 'ocw-site-theme'
  var CHOICES = ['system', 'light', 'dark', 'bold']
  var media = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null

  function current() { var c = root.getAttribute('data-theme-choice'); return CHOICES.indexOf(c) >= 0 ? c : 'light' }
  function apply(choice) {
    root.setAttribute('data-theme-choice', choice)
    root.setAttribute('data-theme', choice === 'system' ? (media && media.matches ? 'dark' : 'light') : choice)
  }

  var sel = document.getElementById('theme-select')
  if (sel) {
    sel.value = current()
    sel.addEventListener('change', function () {
      var v = CHOICES.indexOf(sel.value) >= 0 ? sel.value : 'light'
      try { localStorage.setItem(KEY, v) } catch (e) {}
      apply(v)
    })
  }
  /* System follows the device while the page is open. */
  if (media && media.addEventListener) media.addEventListener('change', function () { if (current() === 'system') apply('system') })
  /* A choice made in another tab applies here too. */
  window.addEventListener('storage', function (e) {
    if (e.key === KEY && CHOICES.indexOf(e.newValue) >= 0) { apply(e.newValue); if (sel) sel.value = e.newValue }
  })

  var mb = document.querySelector('.menu-btn'), nav = document.getElementById('nav')
  if (mb && nav) {
    var close = function (focus) { nav.classList.remove('open'); mb.setAttribute('aria-expanded', 'false'); if (focus) mb.focus() }
    mb.addEventListener('click', function () {
      var open = nav.classList.toggle('open')
      mb.setAttribute('aria-expanded', open ? 'true' : 'false')
    })
    document.addEventListener('keydown', function (e) { if (e.key === 'Escape' && nav.classList.contains('open')) close(true) })
    nav.addEventListener('click', function (e) { if (e.target.closest && e.target.closest('a')) close(false) })
  }

  /* A guide's contents list: closed on a phone until asked for, always open beside the text on a wide screen, and it marks the section being read. */
  var toc = document.querySelector('.guide-toc details')
  if (toc && window.matchMedia) {
    var wide = window.matchMedia('(min-width: 1080px)')
    var sum = toc.querySelector('summary')
    /* Beside the text the list cannot be closed, so its heading is not a control there. */
    var fit = function () { toc.open = wide.matches; if (wide.matches) sum.setAttribute('tabindex', '-1'); else sum.removeAttribute('tabindex') }
    fit()
    if (wide.addEventListener) wide.addEventListener('change', fit)
    sum.addEventListener('click', function (e) { if (wide.matches) e.preventDefault() })
    /* On a phone a link in the list closes it first, and only then goes to the heading: closing moves the page, so the order matters. */
    toc.addEventListener('click', function (e) {
      var a = e.target.closest ? e.target.closest('a[href^="#"]') : null
      if (wide.matches || !a) return
      var h = document.getElementById(a.getAttribute('href').slice(1))
      if (!h) return
      e.preventDefault(); toc.open = false
      if (history.pushState) history.pushState(null, '', '#' + h.id)
      h.scrollIntoView()
    })
    var links = {}, heads = []
    toc.querySelectorAll('a[href^="#"]').forEach(function (a) { var h = document.getElementById(a.getAttribute('href').slice(1)); if (h) { links[h.id] = a; heads.push(h) } })
    var marked = null, waiting = false
    var mark = function () {
      waiting = false
      var now = null
      for (var i = 0; i < heads.length; i++) { if (heads[i].getBoundingClientRect().top < 140) now = heads[i]; else break }
      var a = now ? links[now.id] : null
      if (a === marked) return
      if (marked) marked.removeAttribute('aria-current')
      if (a) a.setAttribute('aria-current', 'location')
      marked = a
    }
    window.addEventListener('scroll', function () { if (!waiting) { waiting = true; window.requestAnimationFrame(mark) } }, { passive: true })
    mark()
  }

  var status = document.getElementById('copy-status')
  function say(text) { if (status) { status.textContent = ''; setTimeout(function () { status.textContent = text }, 50) } }
  document.querySelectorAll('.copy-btn').forEach(function (btn) {
    var label = btn.closest('.code').querySelector('.code-head span')
    /* In a guide many blocks share a label ("On the server"), so the button's name also carries the section it is in. */
    var where = '', art = btn.closest('.md')
    if (art) art.querySelectorAll('h2, h3').forEach(function (h) { if (h.compareDocumentPosition(btn) & 4) where = h.textContent })
    if (label) btn.setAttribute('aria-label', 'Copy: ' + label.textContent + (where ? ' (' + where.replace(/\s+/g, ' ').trim() + ')' : ''))
    btn.addEventListener('click', function () {
      var pre = btn.closest('.code').querySelector('pre')
      var done = function () { btn.textContent = 'Copied'; say('Copied'); setTimeout(function () { btn.textContent = 'Copy' }, 2000) }
      var fail = function () { btn.textContent = 'Not copied'; say('Could not copy. Select the text instead.'); setTimeout(function () { btn.textContent = 'Copy' }, 3000) }
      if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(pre.textContent).then(done, fail)
      else fail()
    })
  })
})()
