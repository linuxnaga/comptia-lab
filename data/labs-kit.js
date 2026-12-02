/* ==========================================================================
   SecOps Academy :: lab content-pack toolkit
   --------------------------------------------------------------------------
   The labs-d*.js packs build scenario *families*: one generator function per
   family, plus a table of hand-written variants (different organisation,
   hosts, evidence, answers and difficulty). Every generated lab uses the same
   LABS_DATA schema documented in index.html and in docs/ADDING_CONTENT.md,
   and carries a `solution` array (commands and remediation picks) that the
   docs and the automated checker replay.

   Solution step formats:  'shell command'   |   'rem:<remediationId>:<optionIndex>'
   ========================================================================== */
(function () {
  const D = (window.SECPLUS_DATA = window.SECPLUS_DATA || { labs: [], flashcards: [], questions: [] });
  let next = 11; // LAB-001..LAB-010 are the hand-built seed labs inside index.html

  const K = {
    /** Register a lab and give it the next sequential ID. */
    add(lab) {
      lab.id = 'LAB-' + String(next++).padStart(3, '0');
      if (!lab.hints || !lab.hints.length) lab.hints = ['Read the scenario and the evidence files first (ls, cat).'];
      D.labs.push(lab);
      return lab;
    },
    /** Escape a literal for use inside a RegExp. */
    esc(s) {
      return String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    },
    /** Regex that matches the literal answer exactly (case-insensitive). */
    exact(s, alts) {
      const all = [s].concat(alts || []).map(K.esc).join('|');
      return new RegExp('^(?:' + all + ')$', 'i');
    },
    /** Index 0-2 Beginner, 3-6 Intermediate, 7-9 Incident Responder. */
    diff(i) {
      return i < 3 ? 'Beginner' : i < 7 ? 'Intermediate' : 'Incident Responder';
    },
    /** Deterministic PRNG so generated evidence is identical on every load. */
    rng(seed) {
      let a = seed >>> 0;
      return function () {
        a |= 0;
        a = (a + 0x6d2b79f5) | 0;
        let t = Math.imul(a ^ (a >>> 15), 1 | a);
        t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
        return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
      };
    },
    pick(r, arr) {
      return arr[Math.floor(r() * arr.length)];
    },
    pad(n, w) {
      return String(n).padStart(w || 2, '0');
    },
    /** hh:mm:ss from seconds since midnight */
    hms(sec) {
      sec = ((sec % 86400) + 86400) % 86400;
      return K.pad(Math.floor(sec / 3600)) + ':' + K.pad(Math.floor((sec % 3600) / 60)) + ':' + K.pad(sec % 60);
    },
    /** Pseudo-random lowercase hex string */
    hex(r, len) {
      let s = '';
      for (let i = 0; i < len; i++) s += '0123456789abcdef'[Math.floor(r() * 16)];
      return s;
    },
    /** Build a remediation item where `good` is placed at index `at`. */
    choice(id, prompt, good, bad, explain, at) {
      const pos = at == null ? 1 : at;
      const options = bad.slice(0, 3);
      options.splice(pos, 0, good);
      return { id, prompt, options, correct: pos, explain };
    },
    /** Shell-style ls output for the lab's evidence files. */
    lsOut(files) {
      return Object.keys(files).join('  ');
    },
  };
  window.SECPLUS_KIT = K;
})();
