// Government hostnames. For clients in government, the addresses that
// matter most are the ones whose reverse DNS or Shodan hostnames sit under
// .gov, .mil or another suffix the viewer lists (fed.us, a state's domain).
//
// Interface:
//   DEFAULT_SUFFIXES                  -> '.gov, .mil'
//   suffixes(text)                    -> ['.gov', '.mil'] from what the viewer typed
//   names(row, list)                  -> the row's hostnames under those suffixes
(function (root) {
  'use strict';

  const DEFAULT_SUFFIXES = '.gov, .mil';

  // ".gov, mil; fed.us" -> ['.gov', '.mil', '.fed.us']
  function suffixes(text) {
    const out = [];
    for (const raw of String(text || '').toLowerCase().split(/[\s,;]+/)) {
      const s = raw.replace(/^\*?\.?/, '').replace(/\.+$/, '');
      if (s && /^[a-z0-9.-]+$/.test(s) && !out.includes('.' + s)) out.push('.' + s);
    }
    return out;
  }

  function under(name, suffix) {
    return name === suffix.slice(1) || name.endsWith(suffix);
  }

  // Hostnames from the PTR and Shodan columns of one row that end in one of
  // the suffixes, de-duplicated.
  function names(row, list) {
    if (!row || !list.length) return [];
    const all = `${row.ptr || ''} ${row.shodanHostnames || ''}`.toLowerCase().split(/\s+/).filter(Boolean);
    return [...new Set(all.map((n) => n.replace(/\.+$/, '')).filter((n) => list.some((s) => under(n, s))))];
  }

  const api = { DEFAULT_SUFFIXES, suffixes, names };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else (root.CTV = root.CTV || {}).gov = api;
})(this);
