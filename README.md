# SecOps Academy · Security+ SY0-701 Lab Simulator

A gamified study app for **CompTIA Security+ (SY0-701)**. It is a single, self-contained `index.html` file: React 18, Babel and Tailwind CSS load from CDNs, so there is no backend and no build step.

## Run it

Open `index.html` in a modern browser. The page needs internet access to load the CDN scripts. You can also serve the folder with any static server, for example:

```bash
python3 -m http.server 8080   # then browse to http://localhost:8080
```

It also works on GitHub Pages: enable Pages for the `main` branch, root folder.

## Features

- **HUD:** rank and level (Lvl 1 Script Kiddie up to Lvl 25 Principal Security Architect), an XP bar, a daily streak, overall exam readiness, and readiness bars for all five domains weighted 12/22/18/28/20%.
- **Ops dashboard:** a domain readiness radar, a per-domain breakdown, a recommended next lab, 15 badges and an activity feed.
- **Lab simulator:** 10 labs. You can filter them by domain, difficulty and status.
  - The left pane holds the scenario brief, topology, artifacts, evidence files, objectives and progressive hints (each hint costs 15 XP).
  - The right pane is a simulated terminal with pipes, history (↑/↓) and Tab completion. It also has a stateful `iptables` simulator, a remediation-decision panel and automatic objective validation.
- **Flashcards:** 25 cards on 3D flip cards. They are scheduled with SM-2 and shown in Leitner boxes. You rate each one Again, Hard, Good or Easy (keys 1–4; Space flips the card).
- **Question bank:** 15 questions, including firewall-ordering and log-correlation PBQs. There is an untimed practice mode and a timed exam mode with flag-for-review, a navigator and a scaled score out of 900 (750 to pass). Every option comes with an explanation.
- **Progress** is saved in `localStorage`. You can back it up and restore it with **Export** and **Import** (JSON) in the header.

## Documentation

- [docs/LABS.md](docs/LABS.md): every lab's scenario, objectives, hints and a full solution walkthrough.
- [docs/ADDING_CONTENT.md](docs/ADDING_CONTENT.md): the data schemas and how to add labs, flashcards and questions.

## Extending

`LABS_DATA`, `FLASHCARDS_DATA` and `QUESTIONS_DATA` are at the top of the script block in `index.html`. Append new objects and reload the page. The lab engine is designed for libraries of 200 or more labs.

## Disclaimer

This is an unofficial study aid and is not affiliated with or endorsed by CompTIA. All IPs, hosts, hashes and organizations in the scenarios are fictional. Addresses use RFC 5737 documentation ranges and private ranges.
