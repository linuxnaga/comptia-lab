/* ==========================================================================
   Domain 5.0 Security Program Management and Oversight — lab families
   A. Quantitative risk analysis & risk response (10)
   B. Breach response: evidence integrity & regulatory notification (10)
   C. Access recertification audit (10)
   D. Business continuity: RPO/RTO from backup evidence (10)
   ========================================================================== */
(function () {
  const K = window.SECPLUS_KIT;
  const money = (n) => n.toLocaleString('en-US');
  const numRe = (n) => {
    const s = String(n);
    const withCommas = money(n);
    return new RegExp('^\\$?(' + K.esc(s) + '|' + K.esc(withCommas) + ')(\\.0+)?$');
  };

  /* ----------------------------------------------------------------------
     A. QUANTITATIVE RISK
     ---------------------------------------------------------------------- */
  const RISK = [
    { org: 'Northwind Health', asset: 'EHR platform', threat: 'ransomware outage', av: 500000, ef: 0.6, freq: 'once every 4 years', aro: 0.25, control: 'immutable backups + EDR', cost: 20000, after: { ef: 0.1 }, decision: 'Mitigate' },
    { org: 'Contoso Logistics', asset: 'driver laptops (per device incl. data)', threat: 'laptop theft', av: 3000, ef: 1.0, freq: '12 times per year', aro: 12, control: 'full-disk encryption + remote wipe', cost: 9000, after: { ef: 0.3 }, decision: 'Mitigate' },
    { org: 'Fabrikam Bank', asset: 'ATM cash + card replacement exposure', threat: 'card skimming', av: 80000, ef: 0.25, freq: 'twice per year', aro: 2, control: 'anti-skimming kits on every ATM', cost: 55000, after: { ef: 0.05 }, decision: 'Accept' },
    { org: 'Tailspin Toys', asset: 'web store revenue (per outage)', threat: 'DDoS', av: 150000, ef: 0.2, freq: '3 times per year', aro: 3, control: 'CDN-based DDoS protection', cost: 24000, after: { ef: 0.02 }, decision: 'Mitigate' },
    { org: 'Adatum Energy', asset: 'riverside substation', threat: 'flood', av: 2000000, ef: 0.5, freq: 'once every 50 years', aro: 0.02, control: 'flood wall (annualized)', cost: 60000, after: { ef: 0.05 }, decision: 'Transfer', premium: 8000 },
    { org: 'Litware Labs', asset: 'proprietary source code', threat: 'insider leak', av: 1200000, ef: 0.15, freq: 'once every 10 years', aro: 0.1, control: 'enterprise DLP suite', cost: 30000, after: { aro: 0.02 }, decision: 'Accept' },
    { org: 'Proseware Insurance', asset: 'claims payout budget (per fraud wave)', threat: 'fraudulent claims', av: 400000, ef: 0.05, freq: '10 times per year', aro: 10, control: 'ML fraud-scoring service', cost: 70000, after: { aro: 2 }, decision: 'Mitigate' },
    { org: 'Woodgrove Retail', asset: 'cardholder data environment', threat: 'payment card breach', av: 3000000, ef: 0.3, freq: 'once every 5 years', aro: 0.2, control: 'P2PE + tokenization', cost: 50000, after: { aro: 0.02 }, decision: 'Mitigate' },
    { org: 'Wide World Importers', asset: 'legacy EDI server', threat: 'exploitation of unsupported OS', av: 100000, ef: 0.8, freq: 'once every 2 years', aro: 0.5, control: 'extended support + HIPS', cost: 45000, after: { ef: 0.2 }, decision: 'Avoid', avoidNote: 'Only one partner still uses it and an API replacement is ready; decommissioning costs 5,000 once.' },
    { org: 'Trey Research', asset: 'biobank freezer samples', threat: 'IoT sensor tampering', av: 250000, ef: 0.4, freq: 'once every 4 years', aro: 0.25, control: 'IoT network segmentation + monitoring', cost: 6000, after: { aro: 0.05 }, decision: 'Mitigate' },
  ];
  RISK.forEach((v, i) => {
    const sle = Math.round(v.av * v.ef);
    const ale = Math.round(sle * v.aro);
    const efA = v.after.ef != null ? v.after.ef : v.ef;
    const aroA = v.after.aro != null ? v.after.aro : v.aro;
    const aleA = Math.round(v.av * efA * aroA);
    const benefit = ale - aleA - v.cost;
    const files = {
      'asset_register.csv': 'asset,owner,asset_value_usd\n' + v.asset + ',' + ['CIO', 'COO', 'CFO', 'CTO'][i % 4] + ',' + v.av,
      'threat_intel.txt': 'Threat: ' + v.threat + '\nExpected frequency: ' + v.freq + '\nTypical impact when it occurs: ' + Math.round(v.ef * 100) + '% of asset value',
      'control_quote.txt': 'Proposed control: ' + v.control + '\nAnnualized cost: USD ' + money(v.cost) + '\nEffect: ' + (v.after.ef != null ? 'impact reduced to ' + Math.round(efA * 100) + '% of asset value' : 'frequency reduced to ' + aroA + ' per year') + (v.premium ? '\nAlternative: cyber/property insurance premium USD ' + money(v.premium) + '/yr covering this loss (deductible negligible)' : '') + (v.avoidNote ? '\nNote: ' + v.avoidNote : ''),
    };
    const objectives = [
      { id: 'o1', text: 'Review the asset register, threat intel and control quote.', check: { cmd: /^(cat|grep|head|less|more|type)\b.*(asset_register\.csv|threat_intel\.txt|control_quote\.txt)/ } },
      { id: 'o2', text: 'Submit the SLE in USD.', check: { submit: numRe(sle) } },
      { id: 'o3', text: 'Submit the ARO.', check: { submit: new RegExp('^0?' + K.esc(String(v.aro).replace(/^0/, '')) + '$') } },
      { id: 'o4', text: 'Submit the ALE in USD (before the control).', check: { submit: numRe(ale) } },
    ];
    const solution = ['cat asset_register.csv', 'cat threat_intel.txt', 'cat control_quote.txt', 'calc ' + v.av + '*' + v.ef, 'submit ' + sle, 'submit ' + v.aro, 'calc ' + sle + '*' + v.aro, 'submit ' + ale];
    if (i >= 3) {
      objectives.push({ id: 'o5', text: 'Submit the ALE in USD after the proposed control.', check: { submit: numRe(aleA) } });
      solution.push('calc ' + v.av + '*' + efA + '*' + aroA, 'submit ' + aleA);
    }
    const opts = {
      Mitigate: 'Mitigate: implement the ' + v.control,
      Accept: 'Accept: document the risk with the owner; the control costs more than it saves',
      Transfer: 'Transfer: buy the insurance policy',
      Avoid: 'Avoid: decommission the ' + v.asset + ' and move the partner to the API',
    };
    const order = ['Mitigate', 'Accept', 'Transfer', 'Avoid'];
    const r1 = { id: 'r1', prompt: 'ALE before = ' + money(ale) + ', after control = ' + money(aleA) + ', control cost = ' + money(v.cost) + '/yr (net value ' + (benefit >= 0 ? '+' : '') + money(benefit) + '). What is the best risk response?', options: order.map((k) => opts[k]), correct: order.indexOf(v.decision),
      explain: { Mitigate: 'Value of safeguard = ALE before − ALE after − annual cost = ' + money(benefit) + ' > 0, so the control is cost-justified.', Accept: 'Value of safeguard = ' + money(benefit) + ' < 0: the control costs more than the risk it removes. Accept (formally, with the risk owner) and revisit if conditions change.', Transfer: 'The control is not cost-justified (' + money(benefit) + '), but a low-frequency, high-impact loss is ideal for insurance: a ' + money(v.premium || 0) + ' premium transfers a ' + money(sle) + ' single-loss exposure.', Avoid: 'Neither mitigation (' + money(benefit) + ') nor acceptance is attractive when the risky activity can simply be stopped: decommissioning removes the exposure for a one-time cost.' }[v.decision] };
    const rems = [r1];
    objectives.push({ id: 'r1', text: 'Choose the risk response in the Remediation panel.', check: { choice: 'r1' } });
    solution.push('rem:r1:' + r1.correct);
    if (i >= 7) {
      const r2 = K.choice('r2', 'Where is the decision and any residual risk recorded, and by whom is it owned?', 'In the risk register, with a named risk owner who accepts residual risk within the documented risk appetite', ['In the firewall change log, owned by the network team', 'Nowhere: residual risk is zero after a decision', 'In the vendor contract, owned by the vendor'], 'The risk register tracks risks, responses, owners, residual risk and review dates. Residual risk is never zero; it is accepted by an accountable owner within appetite/tolerance.', 2);
      rems.push(r2);
      objectives.push({ id: 'r2', text: 'Answer the governance question in the Remediation panel.', check: { choice: 'r2' } });
      solution.push('rem:r2:' + r2.correct);
    }
    K.add({
      title: 'Risk Analysis: ' + v.threat.replace(/^\w/, (c) => c.toUpperCase()) + ' vs ' + v.asset,
      domain: 5, difficulty: K.diff(i), estMinutes: 10 + (i % 3) * 3,
      tags: ['SLE', 'ARO', 'ALE', 'risk response', 'calc'],
      scenario: v.org + '\'s risk committee needs a quantitative case before approving "' + v.control + '". Compute SLE, ARO and ALE from the evidence, evaluate the control\'s value, and recommend a response. Use the built-in calculator: calc <expression>.',
      topology: '  SLE = AV × EF      ALE = SLE × ARO\n  Value of safeguard = ALE(before) − ALE(after) − annual control cost',
      prompt: 'grc@risk-ws:~/assessment$',
      files,
      commands: [{ match: /^ls(\s+-\S+)*\s*$/, output: K.lsOut(files) }],
      objectives,
      remediation: rems,
      hints: ['AV = ' + money(v.av) + ', EF = ' + v.ef + ', frequency "' + v.freq + '" → ARO = ' + v.aro, 'SLE = ' + money(sle) + '; ALE = SLE × ARO.', 'ALE = ' + money(ale) + '; after control ' + money(aleA) + '; decision: ' + v.decision + '.'],
      solution,
      debrief: 'SLE ' + money(sle) + ' × ARO ' + v.aro + ' = ALE ' + money(ale) + '. Decision: ' + v.decision + '. Exam tie-ins: quantitative vs qualitative analysis, risk responses, risk register, appetite/tolerance, residual risk.',
    });
  });

  /* ----------------------------------------------------------------------
     B. BREACH RESPONSE & REGULATORY CLOCKS
     ---------------------------------------------------------------------- */
  const BREACH = [
    { org: 'Northwind Health (EU clinics)', reg: 'GDPR Art. 33', unit: 'hours', n: 72, key: 'EU', aud: 'the lead supervisory authority', match: true, q: ['Under GDPR, who notifies the supervisory authority?', 'The data controller (processors notify the controller without undue delay)', ['The data processor directly', 'The forensic contractor', 'The affected customers'], 'Art. 33 places the duty on the controller; processors must inform the controller without undue delay.'] },
    { org: 'Northwind Health (US hospitals)', reg: 'HIPAA Breach Notification Rule', unit: 'days', n: 60, key: 'NY', aud: 'affected individuals', match: true, q: ['A HIPAA breach affects more than 500 residents of one state. Who must be notified besides the individuals?', 'HHS (OCR) and prominent media outlets serving that state, without unreasonable delay and within 60 days', ['Only the hospital board', 'The FBI, within 24 hours', 'Nobody else; individual notice is sufficient'], 'Breaches of 500+ residents of a state/jurisdiction require individual, HHS and media notice; smaller breaches are logged and reported to HHS annually.'] },
    { org: 'Fabrikam Bank (US-listed)', reg: 'SEC Form 8-K Item 1.05', unit: 'business days', n: 4, key: 'US', aud: 'the SEC (after determining materiality)', match: true, q: ['When does the 8-K clock start?', 'When the company determines the incident is material (determination must be made without unreasonable delay)', ['When the first alert fires in the SIEM', 'When the attacker is arrested', 'At the end of the fiscal quarter'], 'Item 1.05 requires disclosure within four business days of the materiality determination.'] },
    { org: 'Tailspin Toys (NY-licensed lender arm)', reg: 'NYDFS 23 NYCRR 500.17', unit: 'hours', n: 72, key: 'NY', aud: 'the NY Department of Financial Services', match: false, q: ['Your image hash does not match the seizure hash. What does that mean for the evidence?', 'Integrity cannot be demonstrated: document the discrepancy, re-acquire from the original via write blocker if possible, and investigate the chain of custody', ['Nothing; hashes often differ', 'Change the recorded seizure hash to match', 'Delete the image and continue without evidence'], 'Matching hashes prove the copy is bit-identical to the original. A mismatch breaks defensibility; never alter records.'] },
    { org: 'Adatum Energy (India operations)', reg: 'CERT-In Directions (2022)', unit: 'hours', n: 6, key: 'IN', aud: 'CERT-In', match: true, q: ['Which log-retention obligation accompanies the CERT-In directions?', 'Maintain ICT system logs for 180 days within Indian jurisdiction', ['Logs may be deleted after 7 days', 'Only firewall logs must be kept, for 24 hours', 'No log retention is required'], 'The directions require 6-hour incident reporting and 180-day log retention in India.'] },
    { org: 'Litware Labs (Australia)', reg: 'Australian NDB scheme', unit: 'days', n: 30, key: 'AU', aud: 'the OAIC (assessment period for a suspected eligible breach)', match: true, q: ['What triggers notification under the NDB scheme?', 'An eligible data breach likely to result in serious harm that cannot be prevented by remedial action', ['Any failed login attempt', 'Only breaches involving more than 10,000 people', 'Breaches of public data only'], 'Entities have up to 30 days to assess a suspected breach; eligible breaches require notice to individuals and the OAIC.'] },
    { org: 'Proseware Insurance (UK)', reg: 'UK GDPR Art. 33', unit: 'hours', n: 72, key: 'UK', aud: 'the ICO', match: true, q: ['If full details are not yet known at 72 hours, what should the controller do?', 'Notify within 72 hours with what is known and provide further information in phases, documenting reasons for any delay', ['Wait until the investigation is complete', 'Skip notification if the data was encrypted with a key the attacker stole', 'Notify only the insurer'], 'Phased reporting is explicitly allowed; delay beyond 72 hours must be justified.'] },
    { org: 'Woodgrove Retail (Singapore)', reg: 'Singapore PDPA', unit: 'calendar days', n: 3, key: 'SG', aud: 'the PDPC (after assessing the breach is notifiable)', match: false, q: ['The hash mismatch was traced to an analyst imaging the wrong disk. What prevents a repeat?', 'Use a documented acquisition procedure with dual verification of device serial numbers and write blockers, and log every handoff on the chain-of-custody form', ['Allow analysts to skip hashing to save time', 'Store images on personal USB drives', 'Only hash images at the end of the case'], 'Procedures, verification and documentation (chain of custody) make evidence defensible.'] },
    { org: 'Wide World Importers (Brazil)', reg: 'LGPD (ANPD Resolution 15/2024)', unit: 'business days', n: 3, key: 'BR', aud: 'the ANPD and data subjects', match: true, q: ['What is a legal hold?', 'A directive to preserve all potentially relevant data (suspending normal deletion) once litigation or investigation is reasonably anticipated', ['A firewall rule blocking legal websites', 'The period before data can be sold', 'A requirement to encrypt all email'], 'Legal holds override retention schedules to preserve evidence for e-discovery.'] },
    { org: 'Trey Research (US research hospital)', reg: 'HIPAA Breach Notification Rule', unit: 'days', n: 60, key: 'CA', aud: 'affected individuals', match: true, q: ['Which artifact should have been collected FIRST from the still-running database server?', 'RAM (running processes, network connections, encryption keys)', ['Backup tapes from offsite storage', 'Printed copies of the policies', 'The disk image only'], 'Order of volatility (RFC 3227): CPU/cache, RAM, swap/temp, disk, remote logs, archives.'] },
  ];
  BREACH.forEach((v, i) => {
    const r = K.rng(1700 + i);
    const hash = K.hex(r, 64);
    const imgHash = v.match ? hash : K.hex(K.rng(1800 + i), 64);
    const regions = ['EU', 'US', 'UK', 'NY', 'CA', 'IN', 'AU', 'SG', 'BR', 'APAC'];
    const rows = [];
    let count = 0;
    for (let k = 0; k < 16; k++) {
      const reg = k % 3 === 0 || r() < 0.3 ? v.key : K.pick(r, regions.filter((x) => x !== v.key));
      if (reg === v.key) count++;
      rows.push('C-' + (20000 + i * 100 + k) + ',' + reg + ',' + K.pick(r, ['name;email', 'name;email;phone', 'name;dob;mrn', 'name;email;iban']));
    }
    const files = {
      'custody.txt': 'CHAIN OF CUSTODY - CASE IR-2026-' + (200 + i) + '\nItem #1  NVMe SSD  S/N ' + K.hex(r, 10).toUpperCase() + '\nSeizure hash (SHA-256): ' + hash + '\nSealed bag #B-' + (5000 + i) + '  handed to forensic lead 2026-12-02 13:30Z',
      'exfil_manifest.csv': 'customer_id,region,fields\n' + rows.join('\n'),
      'legal_memo.txt': 'Applicable regime: ' + v.reg + '\nQuestion from counsel: what is the notification deadline to ' + v.aud + ', expressed in ' + v.unit + '?',
    };
    const objectives = [
      { id: 'o1', text: 'Create a bit-for-bit image of /dev/sdb with dd (or dcfldd/dc3dd).', check: { cmd: /^(dd|dcfldd|dc3dd)\s+(?=.*if=\/dev\/sdb\b)(?=.*of=\S+)/ } },
      { id: 'o2', text: 'Hash the image with SHA-256.', check: { cmd: /^sha256sum\s+(\.\/)?\S*evidence\.img$/ } },
      { id: 'o3', text: 'Compare with custody.txt and submit "match" or "mismatch".', check: { submit: v.match ? /^match(es|ed)?$/i : /^mismatch(ed)?$/i } },
      { id: 'o4', text: 'Count the affected ' + v.key + ' records in exfil_manifest.csv and submit the number.', check: { submit: new RegExp('^' + count + '$') } },
      { id: 'o5', text: 'Submit the notification deadline under ' + v.reg + ' (number of ' + v.unit + ').', check: { submit: new RegExp('^' + v.n + '(\\s*' + v.unit.split(' ').map(K.esc).join('\\s*') + ')?$', 'i') } },
    ];
    const solution = ['lsblk', 'dd if=/dev/sdb of=evidence.img bs=4M conv=noerror,sync status=progress', 'sha256sum evidence.img', 'cat custody.txt', 'submit ' + (v.match ? 'match' : 'mismatch'), 'grep -c ",' + v.key + '," exfil_manifest.csv', 'submit ' + count, 'submit ' + v.n];
    const rem = K.choice('r1', v.q[0], v.q[1], v.q[2], v.q[3], (i + 1) % 4);
    objectives.push({ id: 'or', text: 'Answer the question in the Remediation panel.', check: { choice: 'r1' } });
    solution.push('rem:r1:' + rem.correct);
    K.add({
      title: 'Breach Response: ' + v.reg + ' clock at ' + v.org,
      domain: 5, difficulty: K.diff(i), estMinutes: 14 + (i % 3) * 3,
      tags: ['dd', 'sha256sum', 'chain of custody', 'breach notification', v.reg],
      scenario: v.org + ': a customer export was exfiltrated. Counsel needs (1) a defensible disk image whose integrity matches the seizure record, (2) the number of affected ' + v.key + ' data subjects, and (3) the statutory notification deadline under ' + v.reg + '. The suspect disk is attached read-only through a write blocker as /dev/sdb.',
      topology: '  suspect SSD ──> [ hardware write blocker ] ──> forensic-ws:/dev/sdb (RO)\n  Evidence store: /cases/IR-2026-' + (200 + i) + '/',
      prompt: 'forensics@ws02:/cases/IR-2026-' + (200 + i) + '$',
      files,
      commands: [
        { match: /^(lsblk|fdisk\s+-l|blockdev\s+--getro\s+\/dev\/sdb)/, output: 'NAME   MAJ:MIN RM   SIZE RO TYPE\nsda      8:0    0   1.8T  0 disk\nsdb      8:16   0 476.9G  1 disk   <- RO=1 (write blocker active)' },
        { match: /^(dd|dcfldd|dc3dd)\s+(?=.*if=\/dev\/sdb\b)(?=.*of=\S+)/, output: '122083+0 records in\n122083+0 records out\n512110190592 bytes (512 GB, 477 GiB) copied, 1290.2 s, 397 MB/s', sets: ['img'] },
        { match: /^sha256sum\s+(\.\/)?\S*evidence\.img$/, if: 'img', output: imgHash + '  evidence.img' },
        { match: /^sha256sum\s+\S+\.img$/, output: 'sha256sum: image not found. Create it first: dd if=/dev/sdb of=evidence.img bs=4M' },
        { match: /^(md5sum|sha1sum)\s+/, output: 'Lab policy requires SHA-256 for evidence hashing.' },
        { match: /^mount\b.*\/dev\/sdb/, output: 'Refused: never mount original evidence. Work from the image.' },
        { match: /^ls(\s+-\S+)*\s*$/, unless: 'img', output: K.lsOut(files) },
        { match: /^ls(\s+-\S+)*\s*$/, if: 'img', output: K.lsOut(files) + '  evidence.img' },
      ],
      objectives,
      remediation: [rem],
      hints: ['dd if=/dev/sdb of=evidence.img bs=4M conv=noerror,sync status=progress', 'sha256sum evidence.img and compare to custody.txt. Count rows: grep -c ",' + v.key + '," exfil_manifest.csv', 'Answers: ' + (v.match ? 'match' : 'mismatch') + ', ' + count + ', ' + v.n + ' ' + v.unit + '.'],
      solution,
      debrief: 'Regulatory clock: ' + v.reg + ' → ' + v.n + ' ' + v.unit + '. Exam tie-ins: digital forensics (acquisition, hashing, chain of custody, order of volatility), legal hold, and breach-notification obligations across jurisdictions.',
    });
  });

  /* ----------------------------------------------------------------------
     C. ACCESS RECERTIFICATION AUDIT
     ---------------------------------------------------------------------- */
  const FIRST = ['Ava', 'Ben', 'Chloe', 'Dev', 'Elif', 'Femi', 'Gina', 'Hugo', 'Ines', 'Jon', 'Kira', 'Liam', 'Maya', 'Nico', 'Omar', 'Pia', 'Quinn', 'Rosa', 'Sam', 'Tara'];
  const LAST = ['Adams', 'Brooks', 'Cruz', 'Diaz', 'Evans', 'Fox', 'Gray', 'Hill', 'Ito', 'James', 'Khan', 'Lopez', 'Moss', 'Ng', 'Ortiz', 'Price', 'Reid', 'Shaw', 'Tran', 'Vance'];
  const ORGS = ['Northwind Health', 'Contoso Logistics', 'Fabrikam Bank', 'Tailspin Toys', 'Adatum Energy', 'Litware Labs', 'Proseware Insurance', 'Woodgrove Retail', 'Wide World Importers', 'Trey Research'];
  ORGS.forEach((org, i) => {
    const r = K.rng(1900 + i);
    const people = [];
    const used = new Set();
    while (people.length < 9) {
      const f = K.pick(r, FIRST), l = K.pick(r, LAST);
      const sam = (f[0] + l).toLowerCase();
      if (used.has(sam)) continue;
      used.add(sam);
      people.push({ name: f + ' ' + l, sam, dept: K.pick(r, ['Finance', 'IT', 'Sales', 'Ops', 'HR']), role: 'Analyst', status: 'Active', groups: ['Domain Users'] });
    }
    const term = people[2 + (i % 5)];
    term.status = 'Terminated 2026-' + K.pad(9 + (i % 3)) + '-' + K.pad(5 + i);
    const intern = people[(i + 1) % 2 === 0 ? 0 : 1];
    intern.role = 'Intern';
    intern.dept = 'IT';
    intern.groups = ['Domain Users', 'Domain Admins'];
    people[8].dept = 'IT'; people[8].role = 'Sysadmin'; people[8].groups = ['Domain Users', 'Domain Admins'];
    const hr = 'employee,sam,department,role,status\n' + people.map((p) => [p.name, p.sam, p.dept, p.role, p.status].join(',')).join('\n');
    const ad = 'sam,enabled,last_logon,groups\n' + people.map((p) => [p.sam, 'True', p === term ? '2026-11-30' : '2026-12-0' + (1 + (people.indexOf(p) % 2)), p.groups.join(';')].join(',')).join('\n');
    const files = { 'hr_roster.csv': hr, 'ad_users.csv': ad, 'access_policy.txt': 'Domain Admins: Sysadmin role only.\nAccounts of leavers must be disabled on the termination date.\nQuarterly recertification by data/system owners is mandatory.' };
    const disRe = new RegExp('^(Disable-ADAccount\\s+(-Identity\\s+)?' + term.sam + '|net\\s+user\\s+' + term.sam + '\\s+\\/active:no|usermod\\s+-L\\s+' + term.sam + ')$', 'i');
    const remRe = new RegExp('^Remove-ADGroupMember\\s+(?=.*(-Identity\\s+)?"?Domain Admins"?)(?=.*-Members\\s+' + intern.sam + ')', 'i');
    const objectives = [
      { id: 'o1', text: 'Find terminated employees in hr_roster.csv.', check: { cmd: /^(grep|findstr|select-string|awk)\b.*(terminated|hr_roster\.csv)/i } },
      { id: 'o2', text: 'Submit the sAMAccountName of the leaver whose account is still enabled.', check: { submit: K.exact(term.sam) } },
      { id: 'o3', text: 'Disable that account.', check: { cmd: disRe } },
      { id: 'o4', text: 'Submit the account that holds Domain Admins without a Sysadmin role.', check: { submit: K.exact(intern.sam) } },
      { id: 'o5', text: 'Remove it from Domain Admins.', check: { cmd: remRe } },
    ];
    const solution = ['findstr /i terminated hr_roster.csv', 'findstr ' + term.sam + ' ad_users.csv', 'submit ' + term.sam, 'Disable-ADAccount -Identity ' + term.sam, 'findstr /c:"Domain Admins" ad_users.csv', 'submit ' + intern.sam, 'Remove-ADGroupMember -Identity "Domain Admins" -Members ' + intern.sam];
    if (i >= 7) {
      objectives.push({ id: 'o6', text: 'Submit the last logon date of the leaver\'s account (YYYY-MM-DD) for the incident ticket.', check: { submit: /^2026-11-30$/ } });
      solution.push('submit 2026-11-30');
    }
    const rem = K.choice('r1', 'Which process fix prevents both findings from recurring?', 'Automate joiner-mover-leaver provisioning from the HR system and run periodic access recertification by owners, with privileged group changes requiring approval', ['Ask HR to email IT whenever they remember', 'Give all IT staff Domain Admins so nobody is blocked', 'Review accounts only after a breach'], 'Account lifecycle automation removes leaver access on time; recertification (attestation) catches privilege creep; least privilege limits admin groups to roles that need them.', (i + 2) % 4);
    objectives.push({ id: 'or', text: 'Choose the process fix in the Remediation panel.', check: { choice: 'r1' } });
    solution.push('rem:r1:' + rem.correct);
    K.add({
      title: 'Access Recertification: Leavers & Privilege Creep at ' + org,
      domain: 5, difficulty: K.diff(i), estMinutes: 12 + (i % 3) * 3,
      tags: ['access review', 'attestation', 'least privilege', 'IAM', 'PowerShell'],
      scenario: org + '\'s internal auditor is running the quarterly access recertification. Compare the HR roster with the directory export, disable access that should have been removed, and fix privilege that violates policy. Document what you find.',
      topology: '  HR system ──(manual CSV)──> IT  ──> Active Directory\n  Evidence: hr_roster.csv, ad_users.csv, access_policy.txt',
      prompt: 'PS C:\\Audit\\Q4>',
      files,
      commands: [
        { match: disRe, output: '' },
        { match: remRe, output: '' },
        { match: /^(dir|ls)(\s+.*)?$/i, output: K.lsOut(files) },
      ],
      objectives,
      remediation: [rem],
      hints: ['findstr /i terminated hr_roster.csv  then look that person up in ad_users.csv', 'findstr /c:"Domain Admins" ad_users.csv and compare roles in hr_roster.csv / access_policy.txt.', 'Answers: ' + term.sam + ' (disable) and ' + intern.sam + ' (remove from Domain Admins).'],
      solution,
      debrief: 'Found a leaver with live access (' + term.sam + ') and privilege creep (' + intern.sam + '). Exam tie-ins: account lifecycle (provisioning/deprovisioning), attestation, least privilege, audits and separation of duties.',
    });
  });

  /* ----------------------------------------------------------------------
     D. BUSINESS CONTINUITY: RPO / RTO
     ---------------------------------------------------------------------- */
  const BCP = [
    { org: 'Northwind Health', sys: 'EHR database', rpo: 4, rto: 8, inc: '14:00', last: '10:00', size: 2000, tput: 400, site: 'warm' },
    { org: 'Contoso Logistics', sys: 'warehouse management', rpo: 1, rto: 4, inc: '09:30', last: '06:30', size: 600, tput: 300, site: 'hot' },
    { org: 'Fabrikam Bank', sys: 'core banking ledger', rpo: 0.25, rto: 2, inc: '11:15', last: '11:00', size: 900, tput: 900, site: 'hot' },
    { org: 'Tailspin Toys', sys: 'web store catalog', rpo: 24, rto: 24, inc: '16:00', last: '02:00', size: 300, tput: 100, site: 'cold' },
    { org: 'Adatum Energy', sys: 'SCADA historian', rpo: 2, rto: 6, inc: '13:45', last: '12:45', size: 1500, tput: 250, site: 'warm' },
    { org: 'Litware Labs', sys: 'Git + CI artifacts', rpo: 6, rto: 12, inc: '20:00', last: '12:00', size: 4000, tput: 500, site: 'warm' },
    { org: 'Proseware Insurance', sys: 'claims platform', rpo: 2, rto: 4, inc: '15:30', last: '14:30', size: 1800, tput: 600, site: 'hot' },
    { org: 'Woodgrove Retail', sys: 'POS back office', rpo: 12, rto: 48, inc: '18:00', last: '03:00', size: 800, tput: 50, site: 'cold' },
    { org: 'Wide World Importers', sys: 'EDI gateway', rpo: 1, rto: 3, inc: '08:20', last: '05:20', size: 1200, tput: 300, site: 'hot' },
    { org: 'Trey Research', sys: 'LIMS', rpo: 8, rto: 10, inc: '17:00', last: '09:00', size: 3000, tput: 250, site: 'warm' },
  ];
  const toMin = (s) => parseInt(s.slice(0, 2), 10) * 60 + parseInt(s.slice(3), 10);
  BCP.forEach((v, i) => {
    const lossH = (toMin(v.inc) - toMin(v.last)) / 60;
    const rpoMet = lossH <= v.rpo;
    const restoreH = v.size / v.tput;
    const rtoMet = restoreH <= v.rto;
    const lines = [];
    const lastMin = toMin(v.last);
    const step = Math.max(15, Math.round(v.rpo * 60));
    for (let m = lastMin - step * 3, k = 0; m <= toMin(v.inc) + 5; m += step, k++) {
      if (m < 0) continue;
      const hh = K.pad(Math.floor(m / 60)) + ':' + K.pad(m % 60);
      const status = m <= lastMin ? 'SUCCESS' : 'FAILED (target unreachable: backup-vault-02 storage full)';
      lines.push('2026-12-01 ' + hh + ' job=' + v.sys.replace(/\s+/g, '_') + ' type=' + (k === 0 ? 'full' : 'incremental') + ' status=' + status);
    }
    const files = {
      'backup.log': lines.join('\n'),
      'bia.txt': 'Business Impact Analysis - ' + v.sys + '\nRPO (max tolerable data loss): ' + v.rpo + ' hour(s)\nRTO (max tolerable downtime): ' + v.rto + ' hour(s)\nData set: ' + v.size + ' GB   Restore throughput: ' + v.tput + ' GB/hour',
      'incident.txt': 'Storage array failure took ' + v.sys + ' offline at 2026-12-01 ' + v.inc + ' UTC.',
    };
    const fmtH = (h) => (Math.round(h * 100) / 100).toString();
    const hRe = (h) => new RegExp('^' + K.esc(fmtH(h)).replace(/^0/, '0?') + '(\\.0+)?\\s*(h|hrs?|hours?)?$', 'i');
    const objectives = [
      { id: 'o1', text: 'Find the successful backup jobs in backup.log.', check: { cmd: /^(grep|findstr|egrep|cat|tail)\b.*(SUCCESS|backup\.log)/i } },
      { id: 'o2', text: 'Submit the time (HH:MM) of the last successful backup before the incident.', check: { submit: K.exact(v.last) } },
      { id: 'o3', text: 'Submit the data-loss window in hours (incident time − last good backup).', check: { submit: hRe(lossH) } },
      { id: 'o4', text: 'Was the RPO met? Submit yes or no.', check: { submit: rpoMet ? /^(yes|y|met)$/i : /^(no|n|not met)$/i } },
    ];
    const solution = ['cat bia.txt', 'cat incident.txt', 'grep SUCCESS backup.log | tail -n 1', 'submit ' + v.last, 'submit ' + fmtH(lossH), 'submit ' + (rpoMet ? 'yes' : 'no')];
    if (i >= 3) {
      objectives.push({ id: 'o5', text: 'Compute the restore duration in hours (size ÷ throughput) and submit it.', check: { submit: hRe(restoreH) } });
      objectives.push({ id: 'o6', text: 'Can the RTO be met from backup alone? Submit yes or no.', check: { submit: rtoMet ? /^(yes|y)$/i : /^(no|n)$/i } });
      solution.push('calc ' + v.size + '/' + v.tput, 'submit ' + fmtH(restoreH), 'submit ' + (rtoMet ? 'yes' : 'no'));
    }
    const siteGood = { hot: 'A hot site (or active-active replication): fully equipped with near-real-time data, ready within minutes to hours', warm: 'A warm site: hardware and connectivity in place, data restored from recent backups/replicas within hours', cold: 'A cold site: space and power only; acceptable because the BIA tolerates a recovery measured in days' }[v.site];
    const siteBad = { hot: ['A cold site with tape restores', 'No alternate site; rebuild on new hardware after purchase', 'A mobile site delivered next week'], warm: ['A cold site with empty racks', 'A hot active-active site for every system regardless of cost', 'No alternate site'], cold: ['A hot active-active site at triple the cost', 'Synchronous replication to a second region', 'Running the store catalog on staff laptops'] }[v.site];
    const rem = K.choice('r1', 'Given RPO ' + v.rpo + 'h / RTO ' + v.rto + 'h for the ' + v.sys + ', which recovery site strategy fits the BIA best?', siteGood, siteBad, 'Site choice follows the BIA: tighter RTO/RPO need hotter sites and more frequent replication, at higher cost. The backup failure also shows why backup jobs need monitoring and alerting, and why restore tests matter.', (i + 1) % 4);
    objectives.push({ id: 'or', text: 'Choose the recovery strategy in the Remediation panel.', check: { choice: 'r1' } });
    solution.push('rem:r1:' + rem.correct);
    K.add({
      title: 'Continuity Check: RPO/RTO for the ' + v.sys + ' (' + v.org + ')',
      domain: 5, difficulty: K.diff(i), estMinutes: 10 + (i % 3) * 3,
      tags: ['RPO', 'RTO', 'BIA', 'backups', 'DR sites'],
      scenario: v.org + ': the ' + v.sys + ' went down at ' + v.inc + ' UTC. Leadership asks how much data is lost, whether the BIA objectives were met, and whether the recovery strategy is right. Use the backup log, BIA and incident note.',
      topology: '  ' + v.sys + ' ──backups──> backup-vault-02 ──replica──> DR site (' + v.site + ' design under review)',
      prompt: 'bcp@dr-console:~/incident$',
      files,
      commands: [{ match: /^ls(\s+-\S+)*\s*$/, output: K.lsOut(files) }],
      objectives,
      remediation: [rem],
      hints: ['grep SUCCESS backup.log | tail -n 1   (last good backup)', 'Data loss = ' + v.inc + ' − last success. Restore time = size ÷ throughput (calc ' + v.size + '/' + v.tput + ').', 'Answers: ' + v.last + ', ' + fmtH(lossH) + ' h (RPO ' + (rpoMet ? 'met' : 'NOT met') + ')' + (i >= 3 ? ', restore ' + fmtH(restoreH) + ' h (RTO ' + (rtoMet ? 'achievable' : 'NOT achievable') + ')' : '') + '.'],
      solution,
      debrief: 'Data loss ' + fmtH(lossH) + ' h vs RPO ' + v.rpo + ' h; restore ' + fmtH(restoreH) + ' h vs RTO ' + v.rto + ' h. Exam tie-ins: BIA, RPO/RTO/MTTR, backup types and monitoring, hot/warm/cold sites, and DR testing.',
    });
  });
})();
