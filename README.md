# SecOps Academy · Security+ SY0-701 Lab Simulator

A gamified study app for **CompTIA Security+ (SY0-701)** with **200 hands-on labs, 200 exam-style questions and 250 flashcards**. The app is `index.html` plus plain content scripts in `data/`. React 18, Babel and Tailwind CSS load from CDNs, so there is no backend and no build step.

## Run it

Open `index.html` in a modern browser. Keep the `data/` folder next to it: the content packs load from there. The page needs internet access to load the CDN scripts. You can also serve the folder with any static server, for example:

```bash
python3 -m http.server 8080   # then browse to http://localhost:8080
```

It also works on GitHub Pages: enable Pages for the `main` branch, root folder.

## Features

- **HUD:** rank and level (Lvl 1 Script Kiddie up to Lvl 25 Principal Security Architect), an XP bar, a daily streak, overall exam readiness, and readiness bars for all five domains weighted 12/22/18/28/20%.
- **Ops dashboard:** a domain readiness radar, a per-domain breakdown, a recommended next lab, 15 badges and an activity feed.
- **Lab simulator:** 200 labs across all five domains (21/42/32/63/42, close to the exam weights) and three difficulty tiers. You can filter them by domain, difficulty, status and search text.
  - The left pane holds the scenario brief, topology, artifacts, evidence files, objectives and progressive hints (each hint costs 15 XP).
  - The right pane is a simulated terminal with pipes, history (↑/↓) and Tab completion. It also has a stateful `iptables` simulator, a remediation-decision panel and automatic objective validation.
- **Flashcards:** 250 cards on 3D flip cards. They are scheduled with SM-2 and shown in Leitner boxes. You rate each one Again, Hard, Good or Easy (keys 1–4; Space flips the card).
- **Question bank:** 200 questions weighted by exam domain (24/44/36/56/40), including 33 ordering and matching PBQs. There is an untimed practice mode and a timed exam mode with flag-for-review, a navigator and a scaled score out of 900 (750 to pass). Every option comes with an explanation.
- **Progress** is saved in `localStorage`. You can back it up and restore it with **Export** and **Import** (JSON) in the header.

## Documentation

- [docs/LABS.md](docs/LABS.md): how labs work and an index of all 200 labs. Full walkthroughs are split by domain in [docs/labs/](docs/labs/).
- [docs/ADDING_CONTENT.md](docs/ADDING_CONTENT.md): the data schemas and how to add labs, flashcards and questions.

## Project layout

| Path | Contents |
|---|---|
| `index.html` | The app, plus the 10 flagship labs, 25 seed flashcards and 15 seed questions |
| `data/labs-kit.js`, `data/labs-d1.js` … `labs-d5.js` | Labs 011–200, grouped by exam domain |
| `data/flashcards.js` | Flashcards FC-026–FC-250 |
| `data/questions-kit.js`, `data/questions-d1.js` … `questions-d5.js` | Questions Q-016–Q-200, grouped by exam domain |
| `docs/` | Lab guide, per-domain walkthroughs and the content authoring guide |

The `data/` files are ordinary `<script>` tags that push into `window.SECPLUS_DATA`. The app merges them into its built-in arrays at startup, so you still need no build step. See [docs/ADDING_CONTENT.md](docs/ADDING_CONTENT.md) to add more.

## Disclaimer

This is an unofficial study aid and is not affiliated with or endorsed by CompTIA. All IPs, hosts, hashes and organizations in the scenarios are fictional. Addresses use RFC 5737 documentation ranges and private ranges.
