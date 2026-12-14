- **XSS005 ported to Rust (fixes #850)** — a Tera / Askama
  `{{ value | safe }}` filter in an inline template
  (`render_str(..)`, `Tera::one_off(..)`, an Askama
  `#[template(source = "..")]` attribute, or a variable holding
  such a template literal passed to `render_str`) now fires XSS005
  (high, CWE-79): `| safe` switches off automatic escaping, so a
  user-controlled value lands in the page raw. Auto-escaped
  interpolation, a literal marked safe, a value escaped before
  `| safe`, and a sink named only in a comment stay silent; `.html`
  template files are not scanned as Rust, so only the inline shape
  is covered. Rust fixtures extended and covered by selftest;
  `scan --rules` lists XSS005 with `js,go,py,rb,cs,php,rs`.
