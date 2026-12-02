# Adding Labs, Flashcards and Questions

All content lives in three arrays at the top of the `<script type="text/babel">` block in `index.html`:

| Array | What it holds |
|---|---|
| `LABS_DATA` | Interactive terminal and scenario labs |
| `FLASHCARDS_DATA` | Spaced-repetition cards |
| `QUESTIONS_DATA` | Multiple-choice questions and PBQs |

To add content, append objects to the right array. You don't need a build step. Save the file and reload the page.

**IDs must be unique and stable.** Progress in `localStorage` is keyed by ID, so if you rename an ID, learners lose their progress on that item. A good convention is `LAB-011`, `FC-026`, `Q-016`, and so on.

Domains are numbered `1`–`5`:

1. General Security Concepts (12%)
2. Threats, Vulnerabilities, and Mitigations (22%)
3. Security Architecture (18%)
4. Security Operations (28%)
5. Security Program Management and Oversight (20%)

---

## Labs (`LABS_DATA`)

```js
{
  id: 'LAB-011',
  title: 'DNS Tunneling Hunt',
  domain: 4,
  difficulty: 'Intermediate',          // 'Beginner' | 'Intermediate' | 'Incident Responder'
  estMinutes: 15,
  tags: ['dns', 'grep', 'exfiltration'],
  scenario: 'Brief shown at the top of the left pane.',
  topology: `ASCII diagram, rendered monospace`,
  artifact: { title: 'SIEM alert', content: 'Optional extra evidence' },
  prompt: 'analyst@soc-ws:~$',         // a prompt like 'C:\\Case>' switches the lab to Windows-style errors
  files: {                             // read by cat/type/head/tail/grep/findstr/wc/sort/uniq/awk/cut
    'dns.log': `line 1\nline 2`,
  },
  iptables: { INPUT: 'ACCEPT', OUTPUT: 'ACCEPT', FORWARD: 'DROP' }, // optional starting firewall state
  commands: [                          // checked before built-ins, first match wins
    { match: /^dig\s+.*exfil\.badco\.net/, output: '...realistic output...' },
    { match: /^rndc\s+flush$/, output: '', sets: ['flushed'] },          // sets a state flag
    { match: /^rndc\s+status$/, if: 'flushed', output: 'cache: 0 entries' },
    { match: /^rndc\s+status$/, unless: 'flushed', output: 'cache: 9,412 entries' },
  ],
  objectives: [
    { id: 'o1', text: 'Search dns.log for long subdomains.', check: { cmd: /grep\b.*dns\.log/ } },
    { id: 'o2', text: 'Submit the exfiltration domain.',     check: { submit: /^exfil\.badco\.net$/i } },
    { id: 'o3', text: 'Pick the containment action.',         check: { choice: 'r1' } },
  ],
  remediation: [
    { id: 'r1', prompt: 'Question?', options: ['A', 'B', 'C', 'D'], correct: 1, explain: 'Why B is right.' },
  ],
  hints: ['Gentle nudge', 'Stronger nudge', 'Near-answer'],  // each reveal costs 15 XP
  debrief: 'Shown when the lab is completed.',
}
```

### How validation works

- Before matching, the command line is trimmed and runs of spaces are collapsed to one.
- `check.cmd` is tested against the **whole** line, pipes included. Use lookaheads so flags can come in any order, for example `/^nmap\s+(?=.*-sV)(?=.*10\.0\.0\.5)/`.
- `check.submit` is tested against the text after `submit `. Make answers forgiving with alternations and the `i` flag.
- `check.choice` completes when the learner picks the `correct` option of that remediation item.
- In a pipeline (`cmd | grep x | wc -l`), only the **first** segment is matched against `commands`. Its output then flows through the built-in filters.

### Tips for realistic labs

- Use realistic but non-routable or documentation addresses (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, RFC 1918).
- Put the wrong-but-plausible variants into `commands` with an explanatory output. Good examples are `kill` before memory capture, or `md5sum` when policy needs SHA-256.
- Use state flags (`sets` / `if` / `unless`) so a follow-up command such as `ls -l` reflects a fix the learner already made.
- Inside template literals, escape Windows backslashes as `\\` and avoid writing `${`.
- Add a walkthrough for the new lab to `docs/LABS.md`.

---

## Flashcards (`FLASHCARDS_DATA`)

```js
{ id: 'FC-026', domain: 3, category: 'Ports', front: 'RADIUS', back: 'UDP 1812 (auth) / 1813 (accounting)', mnemonic: 'Optional memory aid' }
```

The category filters are built automatically from the `category` values.

---

## Questions (`QUESTIONS_DATA`)

Every question has: `id`, `domain`, `difficulty` (`Easy` | `Medium` | `Hard`), `type` and `stem`.

**Multiple choice**

```js
{ id: 'Q-016', domain: 2, difficulty: 'Medium', type: 'mcq', stem: '...',
  options: [ { text: 'Option A', why: 'Why it is right or wrong' }, ... ],
  answer: 1 }
```

**Choose N:** `type: 'multi'` with `answer: [0, 3]`.

**PBQ ordering** (firewall rules, IR phases, order of volatility):

```js
{ id: 'Q-017', domain: 3, difficulty: 'Hard', type: 'order', stem: '...',
  items: [ { id: 'a', text: 'DENY src 203.0.113.0/24 ...', why: '...' }, ... ],
  answer: ['a', 'b', 'c', 'd'],
  acceptAlso: [['a', 'c', 'b', 'd']],        // optional equivalent orders
  explanation: 'Shown after answering' }
```

**PBQ correlation / matching** (logs to attacks, controls to categories):

```js
{ id: 'Q-018', domain: 4, difficulty: 'Hard', type: 'match', stem: '...',
  rows: [ { id: 'r1', text: 'log line' }, ... ],
  choices: ['Directory traversal', 'Brute force', ...],
  answer: { r1: 'Directory traversal', ... },
  why: { r1: 'Explanation per row', ... },
  explanation: 'Overall explanation' }
```

---

## Progression rules (for reference)

| Event | XP |
|---|---|
| Lab completed (once per lab) | +100 |
| Question answered correctly (first time per question) | +25 |
| Flashcard reaches Leitner box 4 / mastered (once per card) | +10 |
| Lab hint revealed | −15 |

- The XP needed to reach level *n* is `25 × (n − 1) × n`, so level 10 needs 2,250 XP and level 25 needs 15,000 XP.
- Domain readiness is 40% labs completed, 40% questions answered correctly on the latest attempt, and 20% flashcard retention.
- The overall readiness score is weighted by the official domain weights.
