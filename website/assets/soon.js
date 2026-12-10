/* The coming-soon page (the preview gate). Loaded in <head> without defer so the theme is set before the first paint: no inline script.
   It follows the visitor's system light or dark setting (the site's own pages default to Light and offer a picker; this one page has no picker).
   When the login sent the visitor back with a message (/#preview-denied), it ties that one message to the password box (aria-describedby,
   and aria-invalid for a wrong password) and moves focus there after the page has loaded and the browser has finished its jump to the message. */
(function () {
  var root = document.documentElement
  root.classList.remove('no-js')
  var dark = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches
  root.setAttribute('data-theme', dark ? 'dark' : 'light')
  window.addEventListener('load', function () {
    var id = location.hash.slice(1)
    if (!/^preview-(denied|wait|error)$/.test(id)) return
    var f = document.getElementById('preview-pw')
    if (!f) return
    f.setAttribute('aria-describedby', id)
    if (id === 'preview-denied') f.setAttribute('aria-invalid', 'true')
    setTimeout(function () { f.focus({ preventScroll: true }) }, 0)
  })
})()
