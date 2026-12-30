# ISSUE-012 (Medium, T52, open, for the future web app): escape transfer notes when showing them

**Risk:** L1 x I3 = 3. The API stores notes exactly as typed (case INJ-02 stored `<script>alert(1)</script>`), which is
right for an API: it returns JSON with `Content-Type: application/json`, `nosniff` and CSP `default-src 'none'`, so a
browser never runs it. A future web page that puts a note into HTML with `innerHTML` would run it in the receiver's
session (stored XSS).
**Rule for the UI:** render notes as text (`textContent`, or the framework's default escaping, never
`dangerouslySetInnerHTML` / `v-html`), and keep a strict CSP on the web app too.
