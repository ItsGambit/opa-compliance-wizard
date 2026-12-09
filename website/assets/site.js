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

  var status = document.getElementById('copy-status')
  function say(text) { if (status) { status.textContent = ''; setTimeout(function () { status.textContent = text }, 50) } }
  document.querySelectorAll('.copy-btn').forEach(function (btn) {
    var label = btn.closest('.code').querySelector('.code-head span')
    if (label) btn.setAttribute('aria-label', 'Copy: ' + label.textContent)
    btn.addEventListener('click', function () {
      var pre = btn.closest('.code').querySelector('pre')
      var done = function () { btn.textContent = 'Copied'; say('Copied'); setTimeout(function () { btn.textContent = 'Copy' }, 2000) }
      var fail = function () { btn.textContent = 'Not copied'; say('Could not copy. Select the text instead.'); setTimeout(function () { btn.textContent = 'Copy' }, 3000) }
      if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(pre.textContent).then(done, fail)
      else fail()
    })
  })
})()
