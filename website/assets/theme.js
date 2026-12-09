/* Loaded in <head> without defer, so the theme is set before the first paint: no flash of the wrong theme, and no inline script.
   A first visit is Light. The visitor's choice (System, Light, Dark or Bold) is kept in localStorage under one key. */
(function () {
  var root = document.documentElement
  root.classList.remove('no-js')
  var choice = 'light'
  try {
    var v = localStorage.getItem('ocw-site-theme')
    if (v === 'system' || v === 'light' || v === 'dark' || v === 'bold') choice = v
  } catch (e) {}
  var dark = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches
  root.setAttribute('data-theme', choice === 'system' ? (dark ? 'dark' : 'light') : choice)
  root.setAttribute('data-theme-choice', choice)
})()
