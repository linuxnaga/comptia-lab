/* ==========================================================================
   Question content kit: small builders that push into window.SECPLUS_DATA.questions.
   IDs are explicit (Q-NNN) so adding questions never renumbers existing ones.
   The correct MCQ option is placed at a deterministic position derived from
   the id, so answer letters are spread evenly without hand-shuffling.
   ========================================================================== */
(function () {
  const D = (window.SECPLUS_DATA = window.SECPLUS_DATA || { labs: [], flashcards: [], questions: [] });
  const qid = (n) => 'Q-' + String(n).padStart(3, '0');
  const opt = ([text, why]) => ({ text, why });
  const Q = {
    /** mcq(n, domain, difficulty, stem, [correctText, why], [[wrongText, why] x3], explanation?) */
    mcq(n, domain, difficulty, stem, good, bad, explanation) {
      const at = (n * 7 + 3) % (bad.length + 1);
      const options = bad.map(opt);
      options.splice(at, 0, opt(good));
      D.questions.push({ id: qid(n), domain, difficulty, type: 'mcq', stem, options, answer: at, explanation });
    },
    /** multi(n, domain, difficulty, stem, [[correct, why]...], [[wrong, why]...], explanation?) */
    multi(n, domain, difficulty, stem, goods, bads, explanation) {
      const all = [];
      const answer = [];
      let g = 0, b = 0, i = 0;
      // interleave deterministically: correct options land at varied positions
      while (g < goods.length || b < bads.length) {
        const takeGood = g < goods.length && (b >= bads.length || ((n + i) % 3 === 0));
        if (takeGood) { answer.push(all.length); all.push(opt(goods[g++])); } else all.push(opt(bads[b++]));
        i++;
      }
      D.questions.push({ id: qid(n), domain, difficulty, type: 'multi', stem, options: all, answer, explanation });
    },
    /** order(n, domain, difficulty, stem, [[text, why]...in correct order], explanation, acceptAlso?: arrays of indexes) */
    order(n, domain, difficulty, stem, steps, explanation, acceptAlso) {
      const ids = steps.map((_, i) => String.fromCharCode(97 + i));
      D.questions.push({
        id: qid(n), domain, difficulty, type: 'order', stem,
        items: steps.map(([text, why], i) => ({ id: ids[i], text, why })),
        answer: ids, explanation,
        acceptAlso: (acceptAlso || []).map((ord) => ord.map((i) => ids[i])),
      });
    },
    /** match(n, domain, difficulty, stem, [[rowText, choice, why]...], extraChoices[], explanation) */
    match(n, domain, difficulty, stem, rows, extra, explanation) {
      const choices = [];
      rows.forEach((r) => { if (!choices.includes(r[1])) choices.push(r[1]); });
      (extra || []).forEach((c) => { if (!choices.includes(c)) choices.push(c); });
      choices.sort();
      const answer = {}, why = {};
      const rr = rows.map(([text, ch, w], i) => { const id = 'r' + (i + 1); answer[id] = ch; why[id] = w; return { id, text }; });
      D.questions.push({ id: qid(n), domain, difficulty, type: 'match', stem, rows: rr, choices, answer, why, explanation });
    },
  };
  window.SECPLUS_Q = Q;
})();
