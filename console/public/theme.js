// Applied before first paint. Reading the stored theme in React would render
// the default palette for a frame first, which reads as a flash. A file, not an
// inline script, because the content security policy allows scripts from this
// origin only.
try {
  var t = localStorage.getItem('cp.theme')
  if (t) document.documentElement.setAttribute('data-theme', t)
} catch {
  /* private mode: fall back to the media query */
}
