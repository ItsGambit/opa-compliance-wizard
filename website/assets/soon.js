/* The coming-soon page (the preview gate). Loaded in <head> without defer so the theme is set before the first paint: no inline script.
   It follows the visitor's system light or dark setting (the site's own pages default to Light and offer a picker; this one page has no picker).
   When the login sent the visitor back with an error (/#preview-denied), it moves focus to the password box so the next try starts there. */
(function () {
  var root = document.documentElement
  root.classList.remove('no-js')
  var dark = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches
  root.setAttribute('data-theme', dark ? 'dark' : 'light')
  document.addEventListener('DOMContentLoaded', function () {
    if (/^#preview-/.test(location.hash)) {
      var f = document.getElementById('preview-pw')
      if (f) f.focus({ preventScroll: true })
    }
  })
})()
