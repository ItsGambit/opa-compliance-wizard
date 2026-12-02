/* Sets the theme before first paint (UI v3 spec 6.1). External, same-origin, no imports: the page has no inline script.
   Reads two keys and writes neither:
     ocw-theme                      'light' | 'dark' | 'bold' | 'system'. Written only when the person chooses.
     opa-compliance-wizard-theme    the 5.55.0 key. 'light' is kept as a choice; 'dark' was written on every load, so it counts as unset.
   Keep the rules in step with src/hooks/useTheme.ts. */
(function () {
  var DEFAULT_CHOICE = 'light'
  var theme = 'light'
  try {
    var choice = localStorage.getItem('ocw-theme')
    if (choice !== 'light' && choice !== 'dark' && choice !== 'bold' && choice !== 'system') {
      choice = localStorage.getItem('opa-compliance-wizard-theme') === 'light' ? 'light' : DEFAULT_CHOICE
    }
    if (choice === 'dark' || choice === 'bold') theme = choice
    else if (choice === 'system') theme = window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'
  } catch { theme = 'light' }
  document.documentElement.setAttribute('data-theme', theme)
})()
