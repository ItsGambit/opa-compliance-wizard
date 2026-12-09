/* Feedback form (loaded only on the feedback page, and only when the form is switched on).
   It asks the server for a signed time token, checks the fields in the page, then posts JSON to the same origin.
   The server repeats every check; nothing here is a security control. */
(function () {
  var form = document.getElementById('fb-form'); if (!form) return
  var MAX = 4000
  var TOKEN_URL = '/api/feedback-token.php', SEND_URL = '/api/feedback.php'
  var live = document.getElementById('fb-live'), closed = document.getElementById('fb-closed')
  var msg = document.getElementById('fb-message'), email = document.getElementById('fb-email'), version = document.getElementById('fb-version')
  var consent = document.getElementById('fb-consent'), hp = document.getElementById('fb-website'), send = document.getElementById('fb-send')
  var count = document.getElementById('fb-count'), summary = document.getElementById('fb-summary'), list = summary.querySelector('ul')
  var failed = document.getElementById('fb-failed')
  var success = document.getElementById('fb-success'), intro = document.getElementById('fb-intro')
  /* The same patterns the server refuses: an Okta API token, a bearer token, a private key, a JSON web token. */
  var SECRET = /(\b00[A-Za-z0-9_-]{38,}\b|\bSSWS\s+\S+|\bBearer\s+[A-Za-z0-9._-]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.)/
  var token = null

  function getToken() {
    return fetch(TOKEN_URL, { method: 'GET', credentials: 'same-origin', cache: 'no-store', headers: { 'Accept': 'application/json' } })
      .then(function (r) { if (!r.ok) throw new Error('unavailable'); return r.json() })
      .then(function (j) { if (!j || typeof j.token !== 'string') throw new Error('unavailable'); token = j.token })
  }
  function shut() { live.hidden = true; failed.hidden = true; summary.hidden = true; closed.hidden = false }
  getToken().catch(shut)

  function updateCount() {
    var n = msg.value.length
    count.textContent = n.toLocaleString('en-US') + ' of 4,000 characters'
    count.classList.toggle('over', n > MAX)
  }
  msg.addEventListener('input', updateCount); updateCount()

  function setErr(input, id, text) {
    var box = document.getElementById(id)
    if (text) { box.querySelector('span').textContent = text; box.hidden = false; input.setAttribute('aria-invalid', 'true') }
    else { box.hidden = true; input.removeAttribute('aria-invalid') }
    return text ? { id: input.id, text: text } : null
  }
  function validate() {
    var errs = [], v = msg.value.trim()
    var first = document.getElementById('fb-type-bug'), picked = form.querySelector('input[name="type"]:checked')
    errs.push(setErr(first, 'fb-type-err', picked ? '' : 'Choose what kind of feedback it is.'))
    errs.push(setErr(msg, 'fb-message-err', !v ? 'Write a message before you send.'
      : msg.value.length > MAX ? 'Shorten the message to 4,000 characters or fewer. It is ' + msg.value.length.toLocaleString('en-US') + ' now.'
      : SECRET.test(msg.value) ? 'This message looks like it contains a token or a key. Remove it, then send again.' : ''))
    var e = email.value.trim()
    errs.push(setErr(email, 'fb-email-err', e && (e.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e)) ? 'Enter an address like name@example.com, or leave this field empty.' : ''))
    var ver = version.value.trim()
    errs.push(setErr(version, 'fb-version-err', ver && !/^[0-9A-Za-z][0-9A-Za-z.+-]{0,19}$/.test(ver) ? 'Enter a version like 5.60.0, or leave this field empty.' : ''))
    errs.push(setErr(consent, 'fb-consent-err', consent.checked ? '' : 'Select the checkbox to agree before you send.'))
    errs = errs.filter(Boolean)
    while (list.firstChild) list.removeChild(list.firstChild)
    errs.forEach(function (x) { var li = document.createElement('li'), a = document.createElement('a'); a.href = '#' + x.id; a.textContent = x.text; li.appendChild(a); list.appendChild(li) })
    summary.querySelector('h2').textContent = errs.length === 1 ? 'Not sent yet. Fix 1 thing:' : 'Not sent yet. Fix ' + errs.length + ' things:'
    summary.hidden = errs.length === 0
    return errs.length === 0
  }
  /* A link in the error summary moves focus to its field. */
  list.addEventListener('click', function (ev) {
    var a = ev.target.closest ? ev.target.closest('a') : null; if (!a) return
    var target = document.getElementById(a.getAttribute('href').slice(1)); if (!target) return
    ev.preventDefault(); target.focus()
  })

  function busy(on) { send.disabled = on; send.textContent = on ? 'Sending' : 'Send feedback' }
  function showFailed(why) {
    failed.querySelectorAll('[data-why]').forEach(function (p) { p.hidden = p.getAttribute('data-why') !== (why || 'send') })
    failed.hidden = false; failed.focus()
  }
  function showSuccess() { failed.hidden = true; summary.hidden = true; live.hidden = true; success.hidden = false; success.focus() }

  function post() {
    var picked = form.querySelector('input[name="type"]:checked')
    var body = JSON.stringify({ type: picked.value, message: msg.value, email: email.value.trim(), version: version.value.trim(), consent: true, website: hp.value, token: token })
    return fetch(SEND_URL, { method: 'POST', credentials: 'same-origin', cache: 'no-store', headers: { 'Content-Type': 'application/json', 'Accept': 'application/json' }, body: body })
      .then(function (r) { return r.json().catch(function () { return {} }).then(function (j) { return { status: r.status, body: j || {} } }) })
  }
  function wait(ms) { return new Promise(function (ok) { setTimeout(ok, ms) }) }

  form.addEventListener('submit', function (ev) {
    ev.preventDefault(); failed.hidden = true
    if (!validate()) { summary.focus(); return }
    busy(true)
    var retried = false
    var attempt = function () {
      return (token ? Promise.resolve() : getToken()).then(post).then(function (res) {
        if (res.status === 200 && res.body.ok === true) { showSuccess(); return }
        if (res.body.error === 'expired' && !retried) {
          /* The page sat open for more than an hour. Get a new token; the server wants it to be a few seconds old. */
          retried = true; token = null
          return getToken().then(function () { return wait(3500) }).then(attempt)
        }
        if (res.status === 503) { shut(); closed.focus(); return }
        if (res.status === 429) { showFailed('rate'); return }
        if (res.body.error === 'secret') { setErr(msg, 'fb-message-err', 'This message looks like it contains a token or a key. Remove it, then send again.'); showFailed('secret'); return }
        showFailed()
      })
    }
    attempt().catch(function () { showFailed() }).then(function () { busy(false) })
  })

  var again = document.getElementById('fb-again')
  if (again) again.addEventListener('click', function () {
    form.reset(); updateCount(); token = null
    ;['fb-type-err', 'fb-message-err', 'fb-email-err', 'fb-version-err', 'fb-consent-err'].forEach(function (id) { document.getElementById(id).hidden = true })
    success.hidden = true; live.hidden = false
    getToken().catch(shut)
    msg.focus()
  })
})()
