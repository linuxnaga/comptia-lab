# Labs: 5.0 Security Program Management and Oversight

42 labs. Back to the [Lab Guide](../LABS.md).

> **Spoiler warning:** each lab ends with a full solution walkthrough.

- [LAB-009](#lab-009) Risk Register: Quantify the Ransomware Exposure (Beginner)
- [LAB-010](#lab-010) Breach Response: Evidence Integrity & Regulatory Clock (Incident Responder)
- [LAB-161](#lab-161) Risk Analysis: Ransomware outage vs EHR platform (Beginner)
- [LAB-162](#lab-162) Risk Analysis: Laptop theft vs driver laptops (per device incl. data) (Beginner)
- [LAB-163](#lab-163) Risk Analysis: Card skimming vs ATM cash + card replacement exposure (Beginner)
- [LAB-164](#lab-164) Risk Analysis: DDoS vs web store revenue (per outage) (Intermediate)
- [LAB-165](#lab-165) Risk Analysis: Flood vs riverside substation (Intermediate)
- [LAB-166](#lab-166) Risk Analysis: Insider leak vs proprietary source code (Intermediate)
- [LAB-167](#lab-167) Risk Analysis: Fraudulent claims vs claims payout budget (per fraud wave) (Intermediate)
- [LAB-168](#lab-168) Risk Analysis: Payment card breach vs cardholder data environment (Incident Responder)
- [LAB-169](#lab-169) Risk Analysis: Exploitation of unsupported OS vs legacy EDI server (Incident Responder)
- [LAB-170](#lab-170) Risk Analysis: IoT sensor tampering vs biobank freezer samples (Incident Responder)
- [LAB-171](#lab-171) Breach Response: GDPR Art. 33 clock at Northwind Health (EU clinics) (Beginner)
- [LAB-172](#lab-172) Breach Response: HIPAA Breach Notification Rule clock at Northwind Health (US hospitals) (Beginner)
- [LAB-173](#lab-173) Breach Response: SEC Form 8-K Item 1.05 clock at Fabrikam Bank (US-listed) (Beginner)
- [LAB-174](#lab-174) Breach Response: NYDFS 23 NYCRR 500.17 clock at Tailspin Toys (NY-licensed lender arm) (Intermediate)
- [LAB-175](#lab-175) Breach Response: CERT-In Directions (2022) clock at Adatum Energy (India operations) (Intermediate)
- [LAB-176](#lab-176) Breach Response: Australian NDB scheme clock at Litware Labs (Australia) (Intermediate)
- [LAB-177](#lab-177) Breach Response: UK GDPR Art. 33 clock at Proseware Insurance (UK) (Intermediate)
- [LAB-178](#lab-178) Breach Response: Singapore PDPA clock at Woodgrove Retail (Singapore) (Incident Responder)
- [LAB-179](#lab-179) Breach Response: LGPD (ANPD Resolution 15/2024) clock at Wide World Importers (Brazil) (Incident Responder)
- [LAB-180](#lab-180) Breach Response: HIPAA Breach Notification Rule clock at Trey Research (US research hospital) (Incident Responder)
- [LAB-181](#lab-181) Access Recertification: Leavers & Privilege Creep at Northwind Health (Beginner)
- [LAB-182](#lab-182) Access Recertification: Leavers & Privilege Creep at Contoso Logistics (Beginner)
- [LAB-183](#lab-183) Access Recertification: Leavers & Privilege Creep at Fabrikam Bank (Beginner)
- [LAB-184](#lab-184) Access Recertification: Leavers & Privilege Creep at Tailspin Toys (Intermediate)
- [LAB-185](#lab-185) Access Recertification: Leavers & Privilege Creep at Adatum Energy (Intermediate)
- [LAB-186](#lab-186) Access Recertification: Leavers & Privilege Creep at Litware Labs (Intermediate)
- [LAB-187](#lab-187) Access Recertification: Leavers & Privilege Creep at Proseware Insurance (Intermediate)
- [LAB-188](#lab-188) Access Recertification: Leavers & Privilege Creep at Woodgrove Retail (Incident Responder)
- [LAB-189](#lab-189) Access Recertification: Leavers & Privilege Creep at Wide World Importers (Incident Responder)
- [LAB-190](#lab-190) Access Recertification: Leavers & Privilege Creep at Trey Research (Incident Responder)
- [LAB-191](#lab-191) Continuity Check: RPO/RTO for the EHR database (Northwind Health) (Beginner)
- [LAB-192](#lab-192) Continuity Check: RPO/RTO for the warehouse management (Contoso Logistics) (Beginner)
- [LAB-193](#lab-193) Continuity Check: RPO/RTO for the core banking ledger (Fabrikam Bank) (Beginner)
- [LAB-194](#lab-194) Continuity Check: RPO/RTO for the web store catalog (Tailspin Toys) (Intermediate)
- [LAB-195](#lab-195) Continuity Check: RPO/RTO for the SCADA historian (Adatum Energy) (Intermediate)
- [LAB-196](#lab-196) Continuity Check: RPO/RTO for the Git + CI artifacts (Litware Labs) (Intermediate)
- [LAB-197](#lab-197) Continuity Check: RPO/RTO for the claims platform (Proseware Insurance) (Intermediate)
- [LAB-198](#lab-198) Continuity Check: RPO/RTO for the POS back office (Woodgrove Retail) (Incident Responder)
- [LAB-199](#lab-199) Continuity Check: RPO/RTO for the EDI gateway (Wide World Importers) (Incident Responder)
- [LAB-200](#lab-200) Continuity Check: RPO/RTO for the LIMS (Trey Research) (Incident Responder)

---

## LAB-009

### Risk Register: Quantify the Ransomware Exposure

- **Domain:** 5.0 Security Program Management and Oversight
- **Difficulty:** Beginner · ~14 min
- **Skills/tools:** SLE, ARO, ALE, risk response, calc
- **Prompt:** `grc-analyst@risk-ws:~/erp-assessment$`

**Scenario.** The CFO wants a quantitative justification before approving an immutable-backup + EDR bundle for the ERP cluster. Use the asset register, threat intelligence, and vendor quote to compute Single Loss Expectancy (SLE), Annualized Rate of Occurrence (ARO), and Annualized Loss Expectancy (ALE), then recommend a risk response. A built-in calculator is available: calc <expression>.

**Topology**

```text
  Formulae
  SLE = Asset Value (AV) × Exposure Factor (EF)
  ALE = SLE × ARO
  Control is cost-justified when (ALE before − ALE after) > annual control cost
```

**Evidence files:** `asset_register.csv`, `threat_intel.txt`, `control_quote.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Review the asset register for the ERP cluster value. | Command |
| 2 | Submit the SLE in USD (number only). | Submit |
| 3 | Submit the ARO (as a decimal). | Submit |
| 4 | Submit the ALE in USD before the control. | Submit |
| 5 | Choose the cost-justified risk response in the Remediation panel. | Remediation |
| 6 | Choose how residual risk is formally handled. | Remediation |

**Hints (−15 XP each)**

1. cat asset_register.csv  → ERP asset value is 200,000. threat_intel.txt gives EF and frequency.
2. SLE = 200000 × 0.40 → calc 200000*0.4 . Once every 2 years means ARO = 1/2.
3. SLE 80000, ARO 0.5, ALE = 80000 × 0.5 = 40000.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `cat asset_register.csv` | ERP asset value 200,000. |
| 2 | `cat threat_intel.txt` | EF 40%, once every 2 years. |
| 3 | `calc 200000*0.4` | SLE = 80,000. |
| 4 | `submit 80000` |  |
| 5 | `submit 0.5` |  |
| 6 | `submit 40000` | ALE = 80,000 × 0.5. |
| 7 | `Remediation r1 → B` | Mitigate: 40,000 − 5,000 − 12,000 = 23,000 net benefit. |
| 8 | `Remediation r2 → B` | Register residual risk with an owner who accepts it. |

**Remediation r1:** With the control, ALE drops to 200,000 × 0.05 × 0.5 = 5,000. The control costs 12,000/yr. What is the correct recommendation?

Answer: **B. Mitigate: buy the control — it reduces ALE by 35,000/yr for 12,000/yr (net benefit 23,000)**

Value of the safeguard = ALE(before) − ALE(after) − annual cost = 40,000 − 5,000 − 12,000 = 23,000 > 0, so mitigation is cost-justified. Avoidance eliminates a business-critical process. Acceptance ignores a positive-ROI control. Transfer (insurance) can complement but does not automatically cost less and does not reduce likelihood.

**Remediation r2:** After mitigation, a residual ALE of 5,000 remains. How should it be handled?

Answer: **B. Document it in the risk register with an owner who formally accepts it within the organization's risk appetite/tolerance**

Residual risk is recorded in the risk register, assigned to a risk owner, and accepted if within risk appetite/tolerance (often via a formal risk acceptance/exception). Zero risk is unattainable; ownership cannot be dumped on a support team.

</details>

**Debrief.** Quantitative risk analysis converts threats into money so leadership can compare controls objectively. Exam tie-ins: SLE/ARO/ALE, EF, risk responses (accept, avoid, mitigate, transfer), risk register, risk owner, risk appetite vs tolerance, and residual vs inherent risk.

---

## LAB-010

### Breach Response: Evidence Integrity & Regulatory Clock

- **Domain:** 5.0 Security Program Management and Oversight
- **Difficulty:** Incident Responder · ~22 min
- **Skills/tools:** dd, sha256sum, chain of custody, GDPR, breach notification
- **Prompt:** `forensics@ws01:/cases/IR-2026-118$`

**Scenario.** An attacker exfiltrated a customer export from db-prod-03. Legal has engaged you as the forensic lead and asked two things: (1) produce a defensible disk image whose integrity can be proven in court, and (2) determine how many EU data subjects were affected and the regulatory notification deadline. The suspect disk is attached read-only via a write blocker as /dev/sdb.

**Topology**

```text
  db-prod-03 disk ──> [ hardware write blocker ] ──> forensic-ws:/dev/sdb (read-only)
  Evidence store: /cases/IR-2026-118/
  Breach discovered (awareness): 2026-12-01 16:00 UTC
```

**Artifact: Chain of custody form (excerpt)**

```text
Item #1: Seagate 960GB SSD S/N ZA21K9Q4, removed from db-prod-03 by T. Nguyen 2026-12-01 18:05 UTC
Acquisition hash recorded at seizure (SHA-256):
7d3f9b21c4e8a05f6b2d1c9e8a7f60b3d2c4e1f9a8b7c6d5e4f3a2b1c0d9e8f7
Transferred to: forensic lead (you) 2026-12-02 13:30 UTC
```

**Evidence files:** `exfil_manifest.csv`, `custody.txt`, `legal_memo.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Answer the acquisition-order question in the Remediation panel. | Remediation |
| 2 | Create a bit-for-bit image of /dev/sdb with dd (or dcfldd/dc3dd). | Command |
| 3 | Hash the image with SHA-256. | Command |
| 4 | Compare with the seizure hash in custody.txt and submit "match" or "mismatch". | Submit |
| 5 | Count the affected EU data subjects in exfil_manifest.csv and submit the number. | Submit |
| 6 | Submit the GDPR supervisory-authority notification deadline in hours. | Submit |
| 7 | Answer the accountability question in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. Image with: dd if=/dev/sdb of=sdb.img bs=4M conv=noerror,sync status=progress
2. sha256sum sdb.img and compare the digest with custody.txt. Count EU rows: grep -c ",EU," exfil_manifest.csv
3. Answers: match, 7, 72.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `Remediation r1 → B` | RAM first (order of volatility). |
| 2 | `dd if=/dev/sdb of=sdb.img bs=4M conv=noerror,sync status=progress` | Bit-for-bit image via write blocker. |
| 3 | `sha256sum sdb.img` | Same digest as custody.txt. |
| 4 | `submit match` |  |
| 5 | `grep -c ",EU," exfil_manifest.csv` | 7 EU rows. |
| 6 | `submit 7` |  |
| 7 | `submit 72` | GDPR Art. 33. |
| 8 | `Remediation r2 → B` | Controller notifies the authority; processor notifies controller. |

**Remediation r1:** The original server is still powered on in the DC (disk already removed is a copy-on-write replica). Following the order of volatility, which artifact should have been collected FIRST on the live server?

Answer: **B. RAM contents (running processes, network connections)**

RFC 3227 order of volatility: CPU cache/registers → routing/ARP/process tables and RAM → temporary file systems/swap → disk → remote logs → archival media. RAM disappears on power loss; disks, SIEM logs and backups persist.

**Remediation r2:** Under GDPR, who is responsible for notifying the supervisory authority, and who must the processor inform?

Answer: **B. The data controller notifies the supervisory authority (within 72h of awareness); processors must notify the controller without undue delay**

Art. 33: the controller notifies the supervisory authority within 72 hours of becoming aware, unless the breach is unlikely to result in a risk to individuals; processors notify the controller without undue delay. Art. 34 covers notifying data subjects when risk is high. Encryption in transit does not help once data was exfiltrated from the database at rest.

</details>

**Debrief.** Defensible forensics depends on write-blocked acquisition, cryptographic hashing that matches the seizure hash, and unbroken chain of custody. Compliance requires knowing the regulatory clock (GDPR Art. 33: 72 hours) and the roles of controller vs processor. Exam tie-ins: legal hold, e-discovery, order of volatility, data subject rights, and breach notification.

---

## LAB-161

### Risk Analysis: Ransomware outage vs EHR platform

- **Domain:** 5.0 Security Program Management and Oversight
- **Difficulty:** Beginner · ~10 min
- **Skills/tools:** SLE, ARO, ALE, risk response, calc
- **Prompt:** `grc@risk-ws:~/assessment$`

**Scenario.** Northwind Health's risk committee needs a quantitative case before approving "immutable backups + EDR". Compute SLE, ARO and ALE from the evidence, evaluate the control's value, and recommend a response. Use the built-in calculator: calc <expression>.

**Topology**

```text
  SLE = AV × EF      ALE = SLE × ARO
  Value of safeguard = ALE(before) − ALE(after) − annual control cost
```

**Evidence files:** `asset_register.csv`, `threat_intel.txt`, `control_quote.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Review the asset register, threat intel and control quote. | Command |
| 2 | Submit the SLE in USD. | Submit |
| 3 | Submit the ARO. | Submit |
| 4 | Submit the ALE in USD (before the control). | Submit |
| 5 | Choose the risk response in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. AV = 500,000, EF = 0.6, frequency "once every 4 years" → ARO = 0.25
2. SLE = 300,000; ALE = SLE × ARO.
3. ALE = 75,000; after control 12,500; decision: Mitigate.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `cat asset_register.csv` |  |
| 2 | `cat threat_intel.txt` |  |
| 3 | `cat control_quote.txt` |  |
| 4 | `calc 500000*0.6` |  |
| 5 | `submit 300000` |  |
| 6 | `submit 0.25` |  |
| 7 | `calc 300000*0.25` |  |
| 8 | `submit 75000` |  |
| 9 | `Remediation r1 → A` | Mitigate: implement the immutable backups + EDR |

**Remediation r1:** ALE before = 75,000, after control = 12,500, control cost = 20,000/yr (net value +42,500). What is the best risk response?

Answer: **A. Mitigate: implement the immutable backups + EDR**

Value of safeguard = ALE before − ALE after − annual cost = 42,500 > 0, so the control is cost-justified.

</details>

**Debrief.** SLE 300,000 × ARO 0.25 = ALE 75,000. Decision: Mitigate. Exam tie-ins: quantitative vs qualitative analysis, risk responses, risk register, appetite/tolerance, residual risk.

---

## LAB-162

### Risk Analysis: Laptop theft vs driver laptops (per device incl. data)

- **Domain:** 5.0 Security Program Management and Oversight
- **Difficulty:** Beginner · ~13 min
- **Skills/tools:** SLE, ARO, ALE, risk response, calc
- **Prompt:** `grc@risk-ws:~/assessment$`

**Scenario.** Contoso Logistics's risk committee needs a quantitative case before approving "full-disk encryption + remote wipe". Compute SLE, ARO and ALE from the evidence, evaluate the control's value, and recommend a response. Use the built-in calculator: calc <expression>.

**Topology**

```text
  SLE = AV × EF      ALE = SLE × ARO
  Value of safeguard = ALE(before) − ALE(after) − annual control cost
```

**Evidence files:** `asset_register.csv`, `threat_intel.txt`, `control_quote.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Review the asset register, threat intel and control quote. | Command |
| 2 | Submit the SLE in USD. | Submit |
| 3 | Submit the ARO. | Submit |
| 4 | Submit the ALE in USD (before the control). | Submit |
| 5 | Choose the risk response in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. AV = 3,000, EF = 1, frequency "12 times per year" → ARO = 12
2. SLE = 3,000; ALE = SLE × ARO.
3. ALE = 36,000; after control 10,800; decision: Mitigate.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `cat asset_register.csv` |  |
| 2 | `cat threat_intel.txt` |  |
| 3 | `cat control_quote.txt` |  |
| 4 | `calc 3000*1` |  |
| 5 | `submit 3000` |  |
| 6 | `submit 12` |  |
| 7 | `calc 3000*12` |  |
| 8 | `submit 36000` |  |
| 9 | `Remediation r1 → A` | Mitigate: implement the full-disk encryption + remote wipe |

**Remediation r1:** ALE before = 36,000, after control = 10,800, control cost = 9,000/yr (net value +16,200). What is the best risk response?

Answer: **A. Mitigate: implement the full-disk encryption + remote wipe**

Value of safeguard = ALE before − ALE after − annual cost = 16,200 > 0, so the control is cost-justified.

</details>

**Debrief.** SLE 3,000 × ARO 12 = ALE 36,000. Decision: Mitigate. Exam tie-ins: quantitative vs qualitative analysis, risk responses, risk register, appetite/tolerance, residual risk.

---

## LAB-163

### Risk Analysis: Card skimming vs ATM cash + card replacement exposure

- **Domain:** 5.0 Security Program Management and Oversight
- **Difficulty:** Beginner · ~16 min
- **Skills/tools:** SLE, ARO, ALE, risk response, calc
- **Prompt:** `grc@risk-ws:~/assessment$`

**Scenario.** Fabrikam Bank's risk committee needs a quantitative case before approving "anti-skimming kits on every ATM". Compute SLE, ARO and ALE from the evidence, evaluate the control's value, and recommend a response. Use the built-in calculator: calc <expression>.

**Topology**

```text
  SLE = AV × EF      ALE = SLE × ARO
  Value of safeguard = ALE(before) − ALE(after) − annual control cost
```

**Evidence files:** `asset_register.csv`, `threat_intel.txt`, `control_quote.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Review the asset register, threat intel and control quote. | Command |
| 2 | Submit the SLE in USD. | Submit |
| 3 | Submit the ARO. | Submit |
| 4 | Submit the ALE in USD (before the control). | Submit |
| 5 | Choose the risk response in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. AV = 80,000, EF = 0.25, frequency "twice per year" → ARO = 2
2. SLE = 20,000; ALE = SLE × ARO.
3. ALE = 40,000; after control 8,000; decision: Accept.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `cat asset_register.csv` |  |
| 2 | `cat threat_intel.txt` |  |
| 3 | `cat control_quote.txt` |  |
| 4 | `calc 80000*0.25` |  |
| 5 | `submit 20000` |  |
| 6 | `submit 2` |  |
| 7 | `calc 20000*2` |  |
| 8 | `submit 40000` |  |
| 9 | `Remediation r1 → B` | Accept: document the risk with the owner; the control costs more than it saves |

**Remediation r1:** ALE before = 40,000, after control = 8,000, control cost = 55,000/yr (net value -23,000). What is the best risk response?

Answer: **B. Accept: document the risk with the owner; the control costs more than it saves**

Value of safeguard = -23,000 < 0: the control costs more than the risk it removes. Accept (formally, with the risk owner) and revisit if conditions change.

</details>

**Debrief.** SLE 20,000 × ARO 2 = ALE 40,000. Decision: Accept. Exam tie-ins: quantitative vs qualitative analysis, risk responses, risk register, appetite/tolerance, residual risk.

---

## LAB-164

### Risk Analysis: DDoS vs web store revenue (per outage)

- **Domain:** 5.0 Security Program Management and Oversight
- **Difficulty:** Intermediate · ~10 min
- **Skills/tools:** SLE, ARO, ALE, risk response, calc
- **Prompt:** `grc@risk-ws:~/assessment$`

**Scenario.** Tailspin Toys's risk committee needs a quantitative case before approving "CDN-based DDoS protection". Compute SLE, ARO and ALE from the evidence, evaluate the control's value, and recommend a response. Use the built-in calculator: calc <expression>.

**Topology**

```text
  SLE = AV × EF      ALE = SLE × ARO
  Value of safeguard = ALE(before) − ALE(after) − annual control cost
```

**Evidence files:** `asset_register.csv`, `threat_intel.txt`, `control_quote.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Review the asset register, threat intel and control quote. | Command |
| 2 | Submit the SLE in USD. | Submit |
| 3 | Submit the ARO. | Submit |
| 4 | Submit the ALE in USD (before the control). | Submit |
| 5 | Submit the ALE in USD after the proposed control. | Submit |
| 6 | Choose the risk response in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. AV = 150,000, EF = 0.2, frequency "3 times per year" → ARO = 3
2. SLE = 30,000; ALE = SLE × ARO.
3. ALE = 90,000; after control 9,000; decision: Mitigate.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `cat asset_register.csv` |  |
| 2 | `cat threat_intel.txt` |  |
| 3 | `cat control_quote.txt` |  |
| 4 | `calc 150000*0.2` |  |
| 5 | `submit 30000` |  |
| 6 | `submit 3` |  |
| 7 | `calc 30000*3` |  |
| 8 | `submit 90000` |  |
| 9 | `calc 150000*0.02*3` |  |
| 10 | `submit 9000` |  |
| 11 | `Remediation r1 → A` | Mitigate: implement the CDN-based DDoS protection |

**Remediation r1:** ALE before = 90,000, after control = 9,000, control cost = 24,000/yr (net value +57,000). What is the best risk response?

Answer: **A. Mitigate: implement the CDN-based DDoS protection**

Value of safeguard = ALE before − ALE after − annual cost = 57,000 > 0, so the control is cost-justified.

</details>

**Debrief.** SLE 30,000 × ARO 3 = ALE 90,000. Decision: Mitigate. Exam tie-ins: quantitative vs qualitative analysis, risk responses, risk register, appetite/tolerance, residual risk.

---

## LAB-165

### Risk Analysis: Flood vs riverside substation

- **Domain:** 5.0 Security Program Management and Oversight
- **Difficulty:** Intermediate · ~13 min
- **Skills/tools:** SLE, ARO, ALE, risk response, calc
- **Prompt:** `grc@risk-ws:~/assessment$`

**Scenario.** Adatum Energy's risk committee needs a quantitative case before approving "flood wall (annualized)". Compute SLE, ARO and ALE from the evidence, evaluate the control's value, and recommend a response. Use the built-in calculator: calc <expression>.

**Topology**

```text
  SLE = AV × EF      ALE = SLE × ARO
  Value of safeguard = ALE(before) − ALE(after) − annual control cost
```

**Evidence files:** `asset_register.csv`, `threat_intel.txt`, `control_quote.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Review the asset register, threat intel and control quote. | Command |
| 2 | Submit the SLE in USD. | Submit |
| 3 | Submit the ARO. | Submit |
| 4 | Submit the ALE in USD (before the control). | Submit |
| 5 | Submit the ALE in USD after the proposed control. | Submit |
| 6 | Choose the risk response in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. AV = 2,000,000, EF = 0.5, frequency "once every 50 years" → ARO = 0.02
2. SLE = 1,000,000; ALE = SLE × ARO.
3. ALE = 20,000; after control 2,000; decision: Transfer.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `cat asset_register.csv` |  |
| 2 | `cat threat_intel.txt` |  |
| 3 | `cat control_quote.txt` |  |
| 4 | `calc 2000000*0.5` |  |
| 5 | `submit 1000000` |  |
| 6 | `submit 0.02` |  |
| 7 | `calc 1000000*0.02` |  |
| 8 | `submit 20000` |  |
| 9 | `calc 2000000*0.05*0.02` |  |
| 10 | `submit 2000` |  |
| 11 | `Remediation r1 → C` | Transfer: buy the insurance policy |

**Remediation r1:** ALE before = 20,000, after control = 2,000, control cost = 60,000/yr (net value -42,000). What is the best risk response?

Answer: **C. Transfer: buy the insurance policy**

The control is not cost-justified (-42,000), but a low-frequency, high-impact loss is ideal for insurance: a 8,000 premium transfers a 1,000,000 single-loss exposure.

</details>

**Debrief.** SLE 1,000,000 × ARO 0.02 = ALE 20,000. Decision: Transfer. Exam tie-ins: quantitative vs qualitative analysis, risk responses, risk register, appetite/tolerance, residual risk.

---

## LAB-166

### Risk Analysis: Insider leak vs proprietary source code

- **Domain:** 5.0 Security Program Management and Oversight
- **Difficulty:** Intermediate · ~16 min
- **Skills/tools:** SLE, ARO, ALE, risk response, calc
- **Prompt:** `grc@risk-ws:~/assessment$`

**Scenario.** Litware Labs's risk committee needs a quantitative case before approving "enterprise DLP suite". Compute SLE, ARO and ALE from the evidence, evaluate the control's value, and recommend a response. Use the built-in calculator: calc <expression>.

**Topology**

```text
  SLE = AV × EF      ALE = SLE × ARO
  Value of safeguard = ALE(before) − ALE(after) − annual control cost
```

**Evidence files:** `asset_register.csv`, `threat_intel.txt`, `control_quote.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Review the asset register, threat intel and control quote. | Command |
| 2 | Submit the SLE in USD. | Submit |
| 3 | Submit the ARO. | Submit |
| 4 | Submit the ALE in USD (before the control). | Submit |
| 5 | Submit the ALE in USD after the proposed control. | Submit |
| 6 | Choose the risk response in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. AV = 1,200,000, EF = 0.15, frequency "once every 10 years" → ARO = 0.1
2. SLE = 180,000; ALE = SLE × ARO.
3. ALE = 18,000; after control 3,600; decision: Accept.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `cat asset_register.csv` |  |
| 2 | `cat threat_intel.txt` |  |
| 3 | `cat control_quote.txt` |  |
| 4 | `calc 1200000*0.15` |  |
| 5 | `submit 180000` |  |
| 6 | `submit 0.1` |  |
| 7 | `calc 180000*0.1` |  |
| 8 | `submit 18000` |  |
| 9 | `calc 1200000*0.15*0.02` |  |
| 10 | `submit 3600` |  |
| 11 | `Remediation r1 → B` | Accept: document the risk with the owner; the control costs more than it saves |

**Remediation r1:** ALE before = 18,000, after control = 3,600, control cost = 30,000/yr (net value -15,600). What is the best risk response?

Answer: **B. Accept: document the risk with the owner; the control costs more than it saves**

Value of safeguard = -15,600 < 0: the control costs more than the risk it removes. Accept (formally, with the risk owner) and revisit if conditions change.

</details>

**Debrief.** SLE 180,000 × ARO 0.1 = ALE 18,000. Decision: Accept. Exam tie-ins: quantitative vs qualitative analysis, risk responses, risk register, appetite/tolerance, residual risk.

---

## LAB-167

### Risk Analysis: Fraudulent claims vs claims payout budget (per fraud wave)

- **Domain:** 5.0 Security Program Management and Oversight
- **Difficulty:** Intermediate · ~10 min
- **Skills/tools:** SLE, ARO, ALE, risk response, calc
- **Prompt:** `grc@risk-ws:~/assessment$`

**Scenario.** Proseware Insurance's risk committee needs a quantitative case before approving "ML fraud-scoring service". Compute SLE, ARO and ALE from the evidence, evaluate the control's value, and recommend a response. Use the built-in calculator: calc <expression>.

**Topology**

```text
  SLE = AV × EF      ALE = SLE × ARO
  Value of safeguard = ALE(before) − ALE(after) − annual control cost
```

**Evidence files:** `asset_register.csv`, `threat_intel.txt`, `control_quote.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Review the asset register, threat intel and control quote. | Command |
| 2 | Submit the SLE in USD. | Submit |
| 3 | Submit the ARO. | Submit |
| 4 | Submit the ALE in USD (before the control). | Submit |
| 5 | Submit the ALE in USD after the proposed control. | Submit |
| 6 | Choose the risk response in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. AV = 400,000, EF = 0.05, frequency "10 times per year" → ARO = 10
2. SLE = 20,000; ALE = SLE × ARO.
3. ALE = 200,000; after control 40,000; decision: Mitigate.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `cat asset_register.csv` |  |
| 2 | `cat threat_intel.txt` |  |
| 3 | `cat control_quote.txt` |  |
| 4 | `calc 400000*0.05` |  |
| 5 | `submit 20000` |  |
| 6 | `submit 10` |  |
| 7 | `calc 20000*10` |  |
| 8 | `submit 200000` |  |
| 9 | `calc 400000*0.05*2` |  |
| 10 | `submit 40000` |  |
| 11 | `Remediation r1 → A` | Mitigate: implement the ML fraud-scoring service |

**Remediation r1:** ALE before = 200,000, after control = 40,000, control cost = 70,000/yr (net value +90,000). What is the best risk response?

Answer: **A. Mitigate: implement the ML fraud-scoring service**

Value of safeguard = ALE before − ALE after − annual cost = 90,000 > 0, so the control is cost-justified.

</details>

**Debrief.** SLE 20,000 × ARO 10 = ALE 200,000. Decision: Mitigate. Exam tie-ins: quantitative vs qualitative analysis, risk responses, risk register, appetite/tolerance, residual risk.

---

## LAB-168

### Risk Analysis: Payment card breach vs cardholder data environment

- **Domain:** 5.0 Security Program Management and Oversight
- **Difficulty:** Incident Responder · ~13 min
- **Skills/tools:** SLE, ARO, ALE, risk response, calc
- **Prompt:** `grc@risk-ws:~/assessment$`

**Scenario.** Woodgrove Retail's risk committee needs a quantitative case before approving "P2PE + tokenization". Compute SLE, ARO and ALE from the evidence, evaluate the control's value, and recommend a response. Use the built-in calculator: calc <expression>.

**Topology**

```text
  SLE = AV × EF      ALE = SLE × ARO
  Value of safeguard = ALE(before) − ALE(after) − annual control cost
```

**Evidence files:** `asset_register.csv`, `threat_intel.txt`, `control_quote.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Review the asset register, threat intel and control quote. | Command |
| 2 | Submit the SLE in USD. | Submit |
| 3 | Submit the ARO. | Submit |
| 4 | Submit the ALE in USD (before the control). | Submit |
| 5 | Submit the ALE in USD after the proposed control. | Submit |
| 6 | Choose the risk response in the Remediation panel. | Remediation |
| 7 | Answer the governance question in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. AV = 3,000,000, EF = 0.3, frequency "once every 5 years" → ARO = 0.2
2. SLE = 900,000; ALE = SLE × ARO.
3. ALE = 180,000; after control 18,000; decision: Mitigate.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `cat asset_register.csv` |  |
| 2 | `cat threat_intel.txt` |  |
| 3 | `cat control_quote.txt` |  |
| 4 | `calc 3000000*0.3` |  |
| 5 | `submit 900000` |  |
| 6 | `submit 0.2` |  |
| 7 | `calc 900000*0.2` |  |
| 8 | `submit 180000` |  |
| 9 | `calc 3000000*0.3*0.02` |  |
| 10 | `submit 18000` |  |
| 11 | `Remediation r1 → A` | Mitigate: implement the P2PE + tokenization |
| 12 | `Remediation r2 → C` | In the risk register, with a named risk owner who accepts residual risk within the documented risk appetite |

**Remediation r1:** ALE before = 180,000, after control = 18,000, control cost = 50,000/yr (net value +112,000). What is the best risk response?

Answer: **A. Mitigate: implement the P2PE + tokenization**

Value of safeguard = ALE before − ALE after − annual cost = 112,000 > 0, so the control is cost-justified.

**Remediation r2:** Where is the decision and any residual risk recorded, and by whom is it owned?

Answer: **C. In the risk register, with a named risk owner who accepts residual risk within the documented risk appetite**

The risk register tracks risks, responses, owners, residual risk and review dates. Residual risk is never zero; it is accepted by an accountable owner within appetite/tolerance.

</details>

**Debrief.** SLE 900,000 × ARO 0.2 = ALE 180,000. Decision: Mitigate. Exam tie-ins: quantitative vs qualitative analysis, risk responses, risk register, appetite/tolerance, residual risk.

---

## LAB-169

### Risk Analysis: Exploitation of unsupported OS vs legacy EDI server

- **Domain:** 5.0 Security Program Management and Oversight
- **Difficulty:** Incident Responder · ~16 min
- **Skills/tools:** SLE, ARO, ALE, risk response, calc
- **Prompt:** `grc@risk-ws:~/assessment$`

**Scenario.** Wide World Importers's risk committee needs a quantitative case before approving "extended support + HIPS". Compute SLE, ARO and ALE from the evidence, evaluate the control's value, and recommend a response. Use the built-in calculator: calc <expression>.

**Topology**

```text
  SLE = AV × EF      ALE = SLE × ARO
  Value of safeguard = ALE(before) − ALE(after) − annual control cost
```

**Evidence files:** `asset_register.csv`, `threat_intel.txt`, `control_quote.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Review the asset register, threat intel and control quote. | Command |
| 2 | Submit the SLE in USD. | Submit |
| 3 | Submit the ARO. | Submit |
| 4 | Submit the ALE in USD (before the control). | Submit |
| 5 | Submit the ALE in USD after the proposed control. | Submit |
| 6 | Choose the risk response in the Remediation panel. | Remediation |
| 7 | Answer the governance question in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. AV = 100,000, EF = 0.8, frequency "once every 2 years" → ARO = 0.5
2. SLE = 80,000; ALE = SLE × ARO.
3. ALE = 40,000; after control 10,000; decision: Avoid.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `cat asset_register.csv` |  |
| 2 | `cat threat_intel.txt` |  |
| 3 | `cat control_quote.txt` |  |
| 4 | `calc 100000*0.8` |  |
| 5 | `submit 80000` |  |
| 6 | `submit 0.5` |  |
| 7 | `calc 80000*0.5` |  |
| 8 | `submit 40000` |  |
| 9 | `calc 100000*0.2*0.5` |  |
| 10 | `submit 10000` |  |
| 11 | `Remediation r1 → D` | Avoid: decommission the legacy EDI server and move the partner to the API |
| 12 | `Remediation r2 → C` | In the risk register, with a named risk owner who accepts residual risk within the documented risk appetite |

**Remediation r1:** ALE before = 40,000, after control = 10,000, control cost = 45,000/yr (net value -15,000). What is the best risk response?

Answer: **D. Avoid: decommission the legacy EDI server and move the partner to the API**

Neither mitigation (-15,000) nor acceptance is attractive when the risky activity can simply be stopped: decommissioning removes the exposure for a one-time cost.

**Remediation r2:** Where is the decision and any residual risk recorded, and by whom is it owned?

Answer: **C. In the risk register, with a named risk owner who accepts residual risk within the documented risk appetite**

The risk register tracks risks, responses, owners, residual risk and review dates. Residual risk is never zero; it is accepted by an accountable owner within appetite/tolerance.

</details>

**Debrief.** SLE 80,000 × ARO 0.5 = ALE 40,000. Decision: Avoid. Exam tie-ins: quantitative vs qualitative analysis, risk responses, risk register, appetite/tolerance, residual risk.

---

## LAB-170

### Risk Analysis: IoT sensor tampering vs biobank freezer samples

- **Domain:** 5.0 Security Program Management and Oversight
- **Difficulty:** Incident Responder · ~10 min
- **Skills/tools:** SLE, ARO, ALE, risk response, calc
- **Prompt:** `grc@risk-ws:~/assessment$`

**Scenario.** Trey Research's risk committee needs a quantitative case before approving "IoT network segmentation + monitoring". Compute SLE, ARO and ALE from the evidence, evaluate the control's value, and recommend a response. Use the built-in calculator: calc <expression>.

**Topology**

```text
  SLE = AV × EF      ALE = SLE × ARO
  Value of safeguard = ALE(before) − ALE(after) − annual control cost
```

**Evidence files:** `asset_register.csv`, `threat_intel.txt`, `control_quote.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Review the asset register, threat intel and control quote. | Command |
| 2 | Submit the SLE in USD. | Submit |
| 3 | Submit the ARO. | Submit |
| 4 | Submit the ALE in USD (before the control). | Submit |
| 5 | Submit the ALE in USD after the proposed control. | Submit |
| 6 | Choose the risk response in the Remediation panel. | Remediation |
| 7 | Answer the governance question in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. AV = 250,000, EF = 0.4, frequency "once every 4 years" → ARO = 0.25
2. SLE = 100,000; ALE = SLE × ARO.
3. ALE = 25,000; after control 5,000; decision: Mitigate.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `cat asset_register.csv` |  |
| 2 | `cat threat_intel.txt` |  |
| 3 | `cat control_quote.txt` |  |
| 4 | `calc 250000*0.4` |  |
| 5 | `submit 100000` |  |
| 6 | `submit 0.25` |  |
| 7 | `calc 100000*0.25` |  |
| 8 | `submit 25000` |  |
| 9 | `calc 250000*0.4*0.05` |  |
| 10 | `submit 5000` |  |
| 11 | `Remediation r1 → A` | Mitigate: implement the IoT network segmentation + monitoring |
| 12 | `Remediation r2 → C` | In the risk register, with a named risk owner who accepts residual risk within the documented risk appetite |

**Remediation r1:** ALE before = 25,000, after control = 5,000, control cost = 6,000/yr (net value +14,000). What is the best risk response?

Answer: **A. Mitigate: implement the IoT network segmentation + monitoring**

Value of safeguard = ALE before − ALE after − annual cost = 14,000 > 0, so the control is cost-justified.

**Remediation r2:** Where is the decision and any residual risk recorded, and by whom is it owned?

Answer: **C. In the risk register, with a named risk owner who accepts residual risk within the documented risk appetite**

The risk register tracks risks, responses, owners, residual risk and review dates. Residual risk is never zero; it is accepted by an accountable owner within appetite/tolerance.

</details>

**Debrief.** SLE 100,000 × ARO 0.25 = ALE 25,000. Decision: Mitigate. Exam tie-ins: quantitative vs qualitative analysis, risk responses, risk register, appetite/tolerance, residual risk.

---

## LAB-171

### Breach Response: GDPR Art. 33 clock at Northwind Health (EU clinics)

- **Domain:** 5.0 Security Program Management and Oversight
- **Difficulty:** Beginner · ~14 min
- **Skills/tools:** dd, sha256sum, chain of custody, breach notification, GDPR Art. 33
- **Prompt:** `forensics@ws02:/cases/IR-2026-200$`

**Scenario.** Northwind Health (EU clinics): a customer export was exfiltrated. Counsel needs (1) a defensible disk image whose integrity matches the seizure record, (2) the number of affected EU data subjects, and (3) the statutory notification deadline under GDPR Art. 33. The suspect disk is attached read-only through a write blocker as /dev/sdb.

**Topology**

```text
  suspect SSD ──> [ hardware write blocker ] ──> forensic-ws:/dev/sdb (RO)
  Evidence store: /cases/IR-2026-200/
```

**Evidence files:** `custody.txt`, `exfil_manifest.csv`, `legal_memo.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Create a bit-for-bit image of /dev/sdb with dd (or dcfldd/dc3dd). | Command |
| 2 | Hash the image with SHA-256. | Command |
| 3 | Compare with custody.txt and submit "match" or "mismatch". | Submit |
| 4 | Count the affected EU records in exfil_manifest.csv and submit the number. | Submit |
| 5 | Submit the notification deadline under GDPR Art. 33 (number of hours). | Submit |
| 6 | Answer the question in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. dd if=/dev/sdb of=evidence.img bs=4M conv=noerror,sync status=progress
2. sha256sum evidence.img and compare to custody.txt. Count rows: grep -c ",EU," exfil_manifest.csv
3. Answers: match, 8, 72 hours.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `lsblk` |  |
| 2 | `dd if=/dev/sdb of=evidence.img bs=4M conv=noerror,sync status=progress` |  |
| 3 | `sha256sum evidence.img` |  |
| 4 | `cat custody.txt` |  |
| 5 | `submit match` |  |
| 6 | `grep -c ",EU," exfil_manifest.csv` |  |
| 7 | `submit 8` |  |
| 8 | `submit 72` |  |
| 9 | `Remediation r1 → B` | The data controller (processors notify the controller without undue delay) |

**Remediation r1:** Under GDPR, who notifies the supervisory authority?

Answer: **B. The data controller (processors notify the controller without undue delay)**

Art. 33 places the duty on the controller; processors must inform the controller without undue delay.

</details>

**Debrief.** Regulatory clock: GDPR Art. 33 → 72 hours. Exam tie-ins: digital forensics (acquisition, hashing, chain of custody, order of volatility), legal hold, and breach-notification obligations across jurisdictions.

---

## LAB-172

### Breach Response: HIPAA Breach Notification Rule clock at Northwind Health (US hospitals)

- **Domain:** 5.0 Security Program Management and Oversight
- **Difficulty:** Beginner · ~17 min
- **Skills/tools:** dd, sha256sum, chain of custody, breach notification, HIPAA Breach Notification Rule
- **Prompt:** `forensics@ws02:/cases/IR-2026-201$`

**Scenario.** Northwind Health (US hospitals): a customer export was exfiltrated. Counsel needs (1) a defensible disk image whose integrity matches the seizure record, (2) the number of affected NY data subjects, and (3) the statutory notification deadline under HIPAA Breach Notification Rule. The suspect disk is attached read-only through a write blocker as /dev/sdb.

**Topology**

```text
  suspect SSD ──> [ hardware write blocker ] ──> forensic-ws:/dev/sdb (RO)
  Evidence store: /cases/IR-2026-201/
```

**Evidence files:** `custody.txt`, `exfil_manifest.csv`, `legal_memo.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Create a bit-for-bit image of /dev/sdb with dd (or dcfldd/dc3dd). | Command |
| 2 | Hash the image with SHA-256. | Command |
| 3 | Compare with custody.txt and submit "match" or "mismatch". | Submit |
| 4 | Count the affected NY records in exfil_manifest.csv and submit the number. | Submit |
| 5 | Submit the notification deadline under HIPAA Breach Notification Rule (number of days). | Submit |
| 6 | Answer the question in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. dd if=/dev/sdb of=evidence.img bs=4M conv=noerror,sync status=progress
2. sha256sum evidence.img and compare to custody.txt. Count rows: grep -c ",NY," exfil_manifest.csv
3. Answers: match, 12, 60 days.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `lsblk` |  |
| 2 | `dd if=/dev/sdb of=evidence.img bs=4M conv=noerror,sync status=progress` |  |
| 3 | `sha256sum evidence.img` |  |
| 4 | `cat custody.txt` |  |
| 5 | `submit match` |  |
| 6 | `grep -c ",NY," exfil_manifest.csv` |  |
| 7 | `submit 12` |  |
| 8 | `submit 60` |  |
| 9 | `Remediation r1 → C` | HHS (OCR) and prominent media outlets serving that state, without unreasonable delay and within 60 days |

**Remediation r1:** A HIPAA breach affects more than 500 residents of one state. Who must be notified besides the individuals?

Answer: **C. HHS (OCR) and prominent media outlets serving that state, without unreasonable delay and within 60 days**

Breaches of 500+ residents of a state/jurisdiction require individual, HHS and media notice; smaller breaches are logged and reported to HHS annually.

</details>

**Debrief.** Regulatory clock: HIPAA Breach Notification Rule → 60 days. Exam tie-ins: digital forensics (acquisition, hashing, chain of custody, order of volatility), legal hold, and breach-notification obligations across jurisdictions.

---

## LAB-173

### Breach Response: SEC Form 8-K Item 1.05 clock at Fabrikam Bank (US-listed)

- **Domain:** 5.0 Security Program Management and Oversight
- **Difficulty:** Beginner · ~20 min
- **Skills/tools:** dd, sha256sum, chain of custody, breach notification, SEC Form 8-K Item 1.05
- **Prompt:** `forensics@ws02:/cases/IR-2026-202$`

**Scenario.** Fabrikam Bank (US-listed): a customer export was exfiltrated. Counsel needs (1) a defensible disk image whose integrity matches the seizure record, (2) the number of affected US data subjects, and (3) the statutory notification deadline under SEC Form 8-K Item 1.05. The suspect disk is attached read-only through a write blocker as /dev/sdb.

**Topology**

```text
  suspect SSD ──> [ hardware write blocker ] ──> forensic-ws:/dev/sdb (RO)
  Evidence store: /cases/IR-2026-202/
```

**Evidence files:** `custody.txt`, `exfil_manifest.csv`, `legal_memo.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Create a bit-for-bit image of /dev/sdb with dd (or dcfldd/dc3dd). | Command |
| 2 | Hash the image with SHA-256. | Command |
| 3 | Compare with custody.txt and submit "match" or "mismatch". | Submit |
| 4 | Count the affected US records in exfil_manifest.csv and submit the number. | Submit |
| 5 | Submit the notification deadline under SEC Form 8-K Item 1.05 (number of business days). | Submit |
| 6 | Answer the question in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. dd if=/dev/sdb of=evidence.img bs=4M conv=noerror,sync status=progress
2. sha256sum evidence.img and compare to custody.txt. Count rows: grep -c ",US," exfil_manifest.csv
3. Answers: match, 8, 4 business days.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `lsblk` |  |
| 2 | `dd if=/dev/sdb of=evidence.img bs=4M conv=noerror,sync status=progress` |  |
| 3 | `sha256sum evidence.img` |  |
| 4 | `cat custody.txt` |  |
| 5 | `submit match` |  |
| 6 | `grep -c ",US," exfil_manifest.csv` |  |
| 7 | `submit 8` |  |
| 8 | `submit 4` |  |
| 9 | `Remediation r1 → D` | When the company determines the incident is material (determination must be made without unreasonable delay) |

**Remediation r1:** When does the 8-K clock start?

Answer: **D. When the company determines the incident is material (determination must be made without unreasonable delay)**

Item 1.05 requires disclosure within four business days of the materiality determination.

</details>

**Debrief.** Regulatory clock: SEC Form 8-K Item 1.05 → 4 business days. Exam tie-ins: digital forensics (acquisition, hashing, chain of custody, order of volatility), legal hold, and breach-notification obligations across jurisdictions.

---

## LAB-174

### Breach Response: NYDFS 23 NYCRR 500.17 clock at Tailspin Toys (NY-licensed lender arm)

- **Domain:** 5.0 Security Program Management and Oversight
- **Difficulty:** Intermediate · ~14 min
- **Skills/tools:** dd, sha256sum, chain of custody, breach notification, NYDFS 23 NYCRR 500.17
- **Prompt:** `forensics@ws02:/cases/IR-2026-203$`

**Scenario.** Tailspin Toys (NY-licensed lender arm): a customer export was exfiltrated. Counsel needs (1) a defensible disk image whose integrity matches the seizure record, (2) the number of affected NY data subjects, and (3) the statutory notification deadline under NYDFS 23 NYCRR 500.17. The suspect disk is attached read-only through a write blocker as /dev/sdb.

**Topology**

```text
  suspect SSD ──> [ hardware write blocker ] ──> forensic-ws:/dev/sdb (RO)
  Evidence store: /cases/IR-2026-203/
```

**Evidence files:** `custody.txt`, `exfil_manifest.csv`, `legal_memo.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Create a bit-for-bit image of /dev/sdb with dd (or dcfldd/dc3dd). | Command |
| 2 | Hash the image with SHA-256. | Command |
| 3 | Compare with custody.txt and submit "match" or "mismatch". | Submit |
| 4 | Count the affected NY records in exfil_manifest.csv and submit the number. | Submit |
| 5 | Submit the notification deadline under NYDFS 23 NYCRR 500.17 (number of hours). | Submit |
| 6 | Answer the question in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. dd if=/dev/sdb of=evidence.img bs=4M conv=noerror,sync status=progress
2. sha256sum evidence.img and compare to custody.txt. Count rows: grep -c ",NY," exfil_manifest.csv
3. Answers: mismatch, 11, 72 hours.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `lsblk` |  |
| 2 | `dd if=/dev/sdb of=evidence.img bs=4M conv=noerror,sync status=progress` |  |
| 3 | `sha256sum evidence.img` |  |
| 4 | `cat custody.txt` |  |
| 5 | `submit mismatch` |  |
| 6 | `grep -c ",NY," exfil_manifest.csv` |  |
| 7 | `submit 11` |  |
| 8 | `submit 72` |  |
| 9 | `Remediation r1 → A` | Integrity cannot be demonstrated: document the discrepancy, re-acquire from the original via write blocker if possible, and investigate the chain of custody |

**Remediation r1:** Your image hash does not match the seizure hash. What does that mean for the evidence?

Answer: **A. Integrity cannot be demonstrated: document the discrepancy, re-acquire from the original via write blocker if possible, and investigate the chain of custody**

Matching hashes prove the copy is bit-identical to the original. A mismatch breaks defensibility; never alter records.

</details>

**Debrief.** Regulatory clock: NYDFS 23 NYCRR 500.17 → 72 hours. Exam tie-ins: digital forensics (acquisition, hashing, chain of custody, order of volatility), legal hold, and breach-notification obligations across jurisdictions.

---

## LAB-175

### Breach Response: CERT-In Directions (2022) clock at Adatum Energy (India operations)

- **Domain:** 5.0 Security Program Management and Oversight
- **Difficulty:** Intermediate · ~17 min
- **Skills/tools:** dd, sha256sum, chain of custody, breach notification, CERT-In Directions (2022)
- **Prompt:** `forensics@ws02:/cases/IR-2026-204$`

**Scenario.** Adatum Energy (India operations): a customer export was exfiltrated. Counsel needs (1) a defensible disk image whose integrity matches the seizure record, (2) the number of affected IN data subjects, and (3) the statutory notification deadline under CERT-In Directions (2022). The suspect disk is attached read-only through a write blocker as /dev/sdb.

**Topology**

```text
  suspect SSD ──> [ hardware write blocker ] ──> forensic-ws:/dev/sdb (RO)
  Evidence store: /cases/IR-2026-204/
```

**Evidence files:** `custody.txt`, `exfil_manifest.csv`, `legal_memo.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Create a bit-for-bit image of /dev/sdb with dd (or dcfldd/dc3dd). | Command |
| 2 | Hash the image with SHA-256. | Command |
| 3 | Compare with custody.txt and submit "match" or "mismatch". | Submit |
| 4 | Count the affected IN records in exfil_manifest.csv and submit the number. | Submit |
| 5 | Submit the notification deadline under CERT-In Directions (2022) (number of hours). | Submit |
| 6 | Answer the question in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. dd if=/dev/sdb of=evidence.img bs=4M conv=noerror,sync status=progress
2. sha256sum evidence.img and compare to custody.txt. Count rows: grep -c ",IN," exfil_manifest.csv
3. Answers: match, 8, 6 hours.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `lsblk` |  |
| 2 | `dd if=/dev/sdb of=evidence.img bs=4M conv=noerror,sync status=progress` |  |
| 3 | `sha256sum evidence.img` |  |
| 4 | `cat custody.txt` |  |
| 5 | `submit match` |  |
| 6 | `grep -c ",IN," exfil_manifest.csv` |  |
| 7 | `submit 8` |  |
| 8 | `submit 6` |  |
| 9 | `Remediation r1 → B` | Maintain ICT system logs for 180 days within Indian jurisdiction |

**Remediation r1:** Which log-retention obligation accompanies the CERT-In directions?

Answer: **B. Maintain ICT system logs for 180 days within Indian jurisdiction**

The directions require 6-hour incident reporting and 180-day log retention in India.

</details>

**Debrief.** Regulatory clock: CERT-In Directions (2022) → 6 hours. Exam tie-ins: digital forensics (acquisition, hashing, chain of custody, order of volatility), legal hold, and breach-notification obligations across jurisdictions.

---

## LAB-176

### Breach Response: Australian NDB scheme clock at Litware Labs (Australia)

- **Domain:** 5.0 Security Program Management and Oversight
- **Difficulty:** Intermediate · ~20 min
- **Skills/tools:** dd, sha256sum, chain of custody, breach notification, Australian NDB scheme
- **Prompt:** `forensics@ws02:/cases/IR-2026-205$`

**Scenario.** Litware Labs (Australia): a customer export was exfiltrated. Counsel needs (1) a defensible disk image whose integrity matches the seizure record, (2) the number of affected AU data subjects, and (3) the statutory notification deadline under Australian NDB scheme. The suspect disk is attached read-only through a write blocker as /dev/sdb.

**Topology**

```text
  suspect SSD ──> [ hardware write blocker ] ──> forensic-ws:/dev/sdb (RO)
  Evidence store: /cases/IR-2026-205/
```

**Evidence files:** `custody.txt`, `exfil_manifest.csv`, `legal_memo.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Create a bit-for-bit image of /dev/sdb with dd (or dcfldd/dc3dd). | Command |
| 2 | Hash the image with SHA-256. | Command |
| 3 | Compare with custody.txt and submit "match" or "mismatch". | Submit |
| 4 | Count the affected AU records in exfil_manifest.csv and submit the number. | Submit |
| 5 | Submit the notification deadline under Australian NDB scheme (number of days). | Submit |
| 6 | Answer the question in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. dd if=/dev/sdb of=evidence.img bs=4M conv=noerror,sync status=progress
2. sha256sum evidence.img and compare to custody.txt. Count rows: grep -c ",AU," exfil_manifest.csv
3. Answers: match, 9, 30 days.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `lsblk` |  |
| 2 | `dd if=/dev/sdb of=evidence.img bs=4M conv=noerror,sync status=progress` |  |
| 3 | `sha256sum evidence.img` |  |
| 4 | `cat custody.txt` |  |
| 5 | `submit match` |  |
| 6 | `grep -c ",AU," exfil_manifest.csv` |  |
| 7 | `submit 9` |  |
| 8 | `submit 30` |  |
| 9 | `Remediation r1 → C` | An eligible data breach likely to result in serious harm that cannot be prevented by remedial action |

**Remediation r1:** What triggers notification under the NDB scheme?

Answer: **C. An eligible data breach likely to result in serious harm that cannot be prevented by remedial action**

Entities have up to 30 days to assess a suspected breach; eligible breaches require notice to individuals and the OAIC.

</details>

**Debrief.** Regulatory clock: Australian NDB scheme → 30 days. Exam tie-ins: digital forensics (acquisition, hashing, chain of custody, order of volatility), legal hold, and breach-notification obligations across jurisdictions.

---

## LAB-177

### Breach Response: UK GDPR Art. 33 clock at Proseware Insurance (UK)

- **Domain:** 5.0 Security Program Management and Oversight
- **Difficulty:** Intermediate · ~14 min
- **Skills/tools:** dd, sha256sum, chain of custody, breach notification, UK GDPR Art. 33
- **Prompt:** `forensics@ws02:/cases/IR-2026-206$`

**Scenario.** Proseware Insurance (UK): a customer export was exfiltrated. Counsel needs (1) a defensible disk image whose integrity matches the seizure record, (2) the number of affected UK data subjects, and (3) the statutory notification deadline under UK GDPR Art. 33. The suspect disk is attached read-only through a write blocker as /dev/sdb.

**Topology**

```text
  suspect SSD ──> [ hardware write blocker ] ──> forensic-ws:/dev/sdb (RO)
  Evidence store: /cases/IR-2026-206/
```

**Evidence files:** `custody.txt`, `exfil_manifest.csv`, `legal_memo.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Create a bit-for-bit image of /dev/sdb with dd (or dcfldd/dc3dd). | Command |
| 2 | Hash the image with SHA-256. | Command |
| 3 | Compare with custody.txt and submit "match" or "mismatch". | Submit |
| 4 | Count the affected UK records in exfil_manifest.csv and submit the number. | Submit |
| 5 | Submit the notification deadline under UK GDPR Art. 33 (number of hours). | Submit |
| 6 | Answer the question in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. dd if=/dev/sdb of=evidence.img bs=4M conv=noerror,sync status=progress
2. sha256sum evidence.img and compare to custody.txt. Count rows: grep -c ",UK," exfil_manifest.csv
3. Answers: match, 9, 72 hours.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `lsblk` |  |
| 2 | `dd if=/dev/sdb of=evidence.img bs=4M conv=noerror,sync status=progress` |  |
| 3 | `sha256sum evidence.img` |  |
| 4 | `cat custody.txt` |  |
| 5 | `submit match` |  |
| 6 | `grep -c ",UK," exfil_manifest.csv` |  |
| 7 | `submit 9` |  |
| 8 | `submit 72` |  |
| 9 | `Remediation r1 → D` | Notify within 72 hours with what is known and provide further information in phases, documenting reasons for any delay |

**Remediation r1:** If full details are not yet known at 72 hours, what should the controller do?

Answer: **D. Notify within 72 hours with what is known and provide further information in phases, documenting reasons for any delay**

Phased reporting is explicitly allowed; delay beyond 72 hours must be justified.

</details>

**Debrief.** Regulatory clock: UK GDPR Art. 33 → 72 hours. Exam tie-ins: digital forensics (acquisition, hashing, chain of custody, order of volatility), legal hold, and breach-notification obligations across jurisdictions.

---

## LAB-178

### Breach Response: Singapore PDPA clock at Woodgrove Retail (Singapore)

- **Domain:** 5.0 Security Program Management and Oversight
- **Difficulty:** Incident Responder · ~17 min
- **Skills/tools:** dd, sha256sum, chain of custody, breach notification, Singapore PDPA
- **Prompt:** `forensics@ws02:/cases/IR-2026-207$`

**Scenario.** Woodgrove Retail (Singapore): a customer export was exfiltrated. Counsel needs (1) a defensible disk image whose integrity matches the seizure record, (2) the number of affected SG data subjects, and (3) the statutory notification deadline under Singapore PDPA. The suspect disk is attached read-only through a write blocker as /dev/sdb.

**Topology**

```text
  suspect SSD ──> [ hardware write blocker ] ──> forensic-ws:/dev/sdb (RO)
  Evidence store: /cases/IR-2026-207/
```

**Evidence files:** `custody.txt`, `exfil_manifest.csv`, `legal_memo.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Create a bit-for-bit image of /dev/sdb with dd (or dcfldd/dc3dd). | Command |
| 2 | Hash the image with SHA-256. | Command |
| 3 | Compare with custody.txt and submit "match" or "mismatch". | Submit |
| 4 | Count the affected SG records in exfil_manifest.csv and submit the number. | Submit |
| 5 | Submit the notification deadline under Singapore PDPA (number of calendar days). | Submit |
| 6 | Answer the question in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. dd if=/dev/sdb of=evidence.img bs=4M conv=noerror,sync status=progress
2. sha256sum evidence.img and compare to custody.txt. Count rows: grep -c ",SG," exfil_manifest.csv
3. Answers: mismatch, 13, 3 calendar days.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `lsblk` |  |
| 2 | `dd if=/dev/sdb of=evidence.img bs=4M conv=noerror,sync status=progress` |  |
| 3 | `sha256sum evidence.img` |  |
| 4 | `cat custody.txt` |  |
| 5 | `submit mismatch` |  |
| 6 | `grep -c ",SG," exfil_manifest.csv` |  |
| 7 | `submit 13` |  |
| 8 | `submit 3` |  |
| 9 | `Remediation r1 → A` | Use a documented acquisition procedure with dual verification of device serial numbers and write blockers, and log every handoff on the chain-of-custody form |

**Remediation r1:** The hash mismatch was traced to an analyst imaging the wrong disk. What prevents a repeat?

Answer: **A. Use a documented acquisition procedure with dual verification of device serial numbers and write blockers, and log every handoff on the chain-of-custody form**

Procedures, verification and documentation (chain of custody) make evidence defensible.

</details>

**Debrief.** Regulatory clock: Singapore PDPA → 3 calendar days. Exam tie-ins: digital forensics (acquisition, hashing, chain of custody, order of volatility), legal hold, and breach-notification obligations across jurisdictions.

---

## LAB-179

### Breach Response: LGPD (ANPD Resolution 15/2024) clock at Wide World Importers (Brazil)

- **Domain:** 5.0 Security Program Management and Oversight
- **Difficulty:** Incident Responder · ~20 min
- **Skills/tools:** dd, sha256sum, chain of custody, breach notification, LGPD (ANPD Resolution 15/2024)
- **Prompt:** `forensics@ws02:/cases/IR-2026-208$`

**Scenario.** Wide World Importers (Brazil): a customer export was exfiltrated. Counsel needs (1) a defensible disk image whose integrity matches the seizure record, (2) the number of affected BR data subjects, and (3) the statutory notification deadline under LGPD (ANPD Resolution 15/2024). The suspect disk is attached read-only through a write blocker as /dev/sdb.

**Topology**

```text
  suspect SSD ──> [ hardware write blocker ] ──> forensic-ws:/dev/sdb (RO)
  Evidence store: /cases/IR-2026-208/
```

**Evidence files:** `custody.txt`, `exfil_manifest.csv`, `legal_memo.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Create a bit-for-bit image of /dev/sdb with dd (or dcfldd/dc3dd). | Command |
| 2 | Hash the image with SHA-256. | Command |
| 3 | Compare with custody.txt and submit "match" or "mismatch". | Submit |
| 4 | Count the affected BR records in exfil_manifest.csv and submit the number. | Submit |
| 5 | Submit the notification deadline under LGPD (ANPD Resolution 15/2024) (number of business days). | Submit |
| 6 | Answer the question in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. dd if=/dev/sdb of=evidence.img bs=4M conv=noerror,sync status=progress
2. sha256sum evidence.img and compare to custody.txt. Count rows: grep -c ",BR," exfil_manifest.csv
3. Answers: match, 10, 3 business days.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `lsblk` |  |
| 2 | `dd if=/dev/sdb of=evidence.img bs=4M conv=noerror,sync status=progress` |  |
| 3 | `sha256sum evidence.img` |  |
| 4 | `cat custody.txt` |  |
| 5 | `submit match` |  |
| 6 | `grep -c ",BR," exfil_manifest.csv` |  |
| 7 | `submit 10` |  |
| 8 | `submit 3` |  |
| 9 | `Remediation r1 → B` | A directive to preserve all potentially relevant data (suspending normal deletion) once litigation or investigation is reasonably anticipated |

**Remediation r1:** What is a legal hold?

Answer: **B. A directive to preserve all potentially relevant data (suspending normal deletion) once litigation or investigation is reasonably anticipated**

Legal holds override retention schedules to preserve evidence for e-discovery.

</details>

**Debrief.** Regulatory clock: LGPD (ANPD Resolution 15/2024) → 3 business days. Exam tie-ins: digital forensics (acquisition, hashing, chain of custody, order of volatility), legal hold, and breach-notification obligations across jurisdictions.

---

## LAB-180

### Breach Response: HIPAA Breach Notification Rule clock at Trey Research (US research hospital)

- **Domain:** 5.0 Security Program Management and Oversight
- **Difficulty:** Incident Responder · ~14 min
- **Skills/tools:** dd, sha256sum, chain of custody, breach notification, HIPAA Breach Notification Rule
- **Prompt:** `forensics@ws02:/cases/IR-2026-209$`

**Scenario.** Trey Research (US research hospital): a customer export was exfiltrated. Counsel needs (1) a defensible disk image whose integrity matches the seizure record, (2) the number of affected CA data subjects, and (3) the statutory notification deadline under HIPAA Breach Notification Rule. The suspect disk is attached read-only through a write blocker as /dev/sdb.

**Topology**

```text
  suspect SSD ──> [ hardware write blocker ] ──> forensic-ws:/dev/sdb (RO)
  Evidence store: /cases/IR-2026-209/
```

**Evidence files:** `custody.txt`, `exfil_manifest.csv`, `legal_memo.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Create a bit-for-bit image of /dev/sdb with dd (or dcfldd/dc3dd). | Command |
| 2 | Hash the image with SHA-256. | Command |
| 3 | Compare with custody.txt and submit "match" or "mismatch". | Submit |
| 4 | Count the affected CA records in exfil_manifest.csv and submit the number. | Submit |
| 5 | Submit the notification deadline under HIPAA Breach Notification Rule (number of days). | Submit |
| 6 | Answer the question in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. dd if=/dev/sdb of=evidence.img bs=4M conv=noerror,sync status=progress
2. sha256sum evidence.img and compare to custody.txt. Count rows: grep -c ",CA," exfil_manifest.csv
3. Answers: match, 8, 60 days.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `lsblk` |  |
| 2 | `dd if=/dev/sdb of=evidence.img bs=4M conv=noerror,sync status=progress` |  |
| 3 | `sha256sum evidence.img` |  |
| 4 | `cat custody.txt` |  |
| 5 | `submit match` |  |
| 6 | `grep -c ",CA," exfil_manifest.csv` |  |
| 7 | `submit 8` |  |
| 8 | `submit 60` |  |
| 9 | `Remediation r1 → C` | RAM (running processes, network connections, encryption keys) |

**Remediation r1:** Which artifact should have been collected FIRST from the still-running database server?

Answer: **C. RAM (running processes, network connections, encryption keys)**

Order of volatility (RFC 3227): CPU/cache, RAM, swap/temp, disk, remote logs, archives.

</details>

**Debrief.** Regulatory clock: HIPAA Breach Notification Rule → 60 days. Exam tie-ins: digital forensics (acquisition, hashing, chain of custody, order of volatility), legal hold, and breach-notification obligations across jurisdictions.

---

## LAB-181

### Access Recertification: Leavers & Privilege Creep at Northwind Health

- **Domain:** 5.0 Security Program Management and Oversight
- **Difficulty:** Beginner · ~12 min
- **Skills/tools:** access review, attestation, least privilege, IAM, PowerShell
- **Prompt:** `PS C:\Audit\Q4>`

**Scenario.** Northwind Health's internal auditor is running the quarterly access recertification. Compare the HR roster with the directory export, disable access that should have been removed, and fix privilege that violates policy. Document what you find.

**Topology**

```text
  HR system ──(manual CSV)──> IT  ──> Active Directory
  Evidence: hr_roster.csv, ad_users.csv, access_policy.txt
```

**Evidence files:** `hr_roster.csv`, `ad_users.csv`, `access_policy.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Find terminated employees in hr_roster.csv. | Command |
| 2 | Submit the sAMAccountName of the leaver whose account is still enabled. | Submit |
| 3 | Disable that account. | Command |
| 4 | Submit the account that holds Domain Admins without a Sysadmin role. | Submit |
| 5 | Remove it from Domain Admins. | Command |
| 6 | Choose the process fix in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. findstr /i terminated hr_roster.csv  then look that person up in ad_users.csv
2. findstr /c:"Domain Admins" ad_users.csv and compare roles in hr_roster.csv / access_policy.txt.
3. Answers: gprice (disable) and ovance (remove from Domain Admins).

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `findstr /i terminated hr_roster.csv` |  |
| 2 | `findstr gprice ad_users.csv` |  |
| 3 | `submit gprice` |  |
| 4 | `Disable-ADAccount -Identity gprice` |  |
| 5 | `findstr /c:"Domain Admins" ad_users.csv` |  |
| 6 | `submit ovance` |  |
| 7 | `Remove-ADGroupMember -Identity "Domain Admins" -Members ovance` |  |
| 8 | `Remediation r1 → C` | Automate joiner-mover-leaver provisioning from the HR system and run periodic access recertification by owners, with privileged group changes requiring approval |

**Remediation r1:** Which process fix prevents both findings from recurring?

Answer: **C. Automate joiner-mover-leaver provisioning from the HR system and run periodic access recertification by owners, with privileged group changes requiring approval**

Account lifecycle automation removes leaver access on time; recertification (attestation) catches privilege creep; least privilege limits admin groups to roles that need them.

</details>

**Debrief.** Found a leaver with live access (gprice) and privilege creep (ovance). Exam tie-ins: account lifecycle (provisioning/deprovisioning), attestation, least privilege, audits and separation of duties.

---

## LAB-182

### Access Recertification: Leavers & Privilege Creep at Contoso Logistics

- **Domain:** 5.0 Security Program Management and Oversight
- **Difficulty:** Beginner · ~15 min
- **Skills/tools:** access review, attestation, least privilege, IAM, PowerShell
- **Prompt:** `PS C:\Audit\Q4>`

**Scenario.** Contoso Logistics's internal auditor is running the quarterly access recertification. Compare the HR roster with the directory export, disable access that should have been removed, and fix privilege that violates policy. Document what you find.

**Topology**

```text
  HR system ──(manual CSV)──> IT  ──> Active Directory
  Evidence: hr_roster.csv, ad_users.csv, access_policy.txt
```

**Evidence files:** `hr_roster.csv`, `ad_users.csv`, `access_policy.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Find terminated employees in hr_roster.csv. | Command |
| 2 | Submit the sAMAccountName of the leaver whose account is still enabled. | Submit |
| 3 | Disable that account. | Command |
| 4 | Submit the account that holds Domain Admins without a Sysadmin role. | Submit |
| 5 | Remove it from Domain Admins. | Command |
| 6 | Choose the process fix in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. findstr /i terminated hr_roster.csv  then look that person up in ad_users.csv
2. findstr /c:"Domain Admins" ad_users.csv and compare roles in hr_roster.csv / access_policy.txt.
3. Answers: ejames (disable) and nortiz (remove from Domain Admins).

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `findstr /i terminated hr_roster.csv` |  |
| 2 | `findstr ejames ad_users.csv` |  |
| 3 | `submit ejames` |  |
| 4 | `Disable-ADAccount -Identity ejames` |  |
| 5 | `findstr /c:"Domain Admins" ad_users.csv` |  |
| 6 | `submit nortiz` |  |
| 7 | `Remove-ADGroupMember -Identity "Domain Admins" -Members nortiz` |  |
| 8 | `Remediation r1 → D` | Automate joiner-mover-leaver provisioning from the HR system and run periodic access recertification by owners, with privileged group changes requiring approval |

**Remediation r1:** Which process fix prevents both findings from recurring?

Answer: **D. Automate joiner-mover-leaver provisioning from the HR system and run periodic access recertification by owners, with privileged group changes requiring approval**

Account lifecycle automation removes leaver access on time; recertification (attestation) catches privilege creep; least privilege limits admin groups to roles that need them.

</details>

**Debrief.** Found a leaver with live access (ejames) and privilege creep (nortiz). Exam tie-ins: account lifecycle (provisioning/deprovisioning), attestation, least privilege, audits and separation of duties.

---

## LAB-183

### Access Recertification: Leavers & Privilege Creep at Fabrikam Bank

- **Domain:** 5.0 Security Program Management and Oversight
- **Difficulty:** Beginner · ~18 min
- **Skills/tools:** access review, attestation, least privilege, IAM, PowerShell
- **Prompt:** `PS C:\Audit\Q4>`

**Scenario.** Fabrikam Bank's internal auditor is running the quarterly access recertification. Compare the HR roster with the directory export, disable access that should have been removed, and fix privilege that violates policy. Document what you find.

**Topology**

```text
  HR system ──(manual CSV)──> IT  ──> Active Directory
  Evidence: hr_roster.csv, ad_users.csv, access_policy.txt
```

**Evidence files:** `hr_roster.csv`, `ad_users.csv`, `access_policy.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Find terminated employees in hr_roster.csv. | Command |
| 2 | Submit the sAMAccountName of the leaver whose account is still enabled. | Submit |
| 3 | Disable that account. | Command |
| 4 | Submit the account that holds Domain Admins without a Sysadmin role. | Submit |
| 5 | Remove it from Domain Admins. | Command |
| 6 | Choose the process fix in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. findstr /i terminated hr_roster.csv  then look that person up in ad_users.csv
2. findstr /c:"Domain Admins" ad_users.csv and compare roles in hr_roster.csv / access_policy.txt.
3. Answers: pprice (disable) and revans (remove from Domain Admins).

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `findstr /i terminated hr_roster.csv` |  |
| 2 | `findstr pprice ad_users.csv` |  |
| 3 | `submit pprice` |  |
| 4 | `Disable-ADAccount -Identity pprice` |  |
| 5 | `findstr /c:"Domain Admins" ad_users.csv` |  |
| 6 | `submit revans` |  |
| 7 | `Remove-ADGroupMember -Identity "Domain Admins" -Members revans` |  |
| 8 | `Remediation r1 → A` | Automate joiner-mover-leaver provisioning from the HR system and run periodic access recertification by owners, with privileged group changes requiring approval |

**Remediation r1:** Which process fix prevents both findings from recurring?

Answer: **A. Automate joiner-mover-leaver provisioning from the HR system and run periodic access recertification by owners, with privileged group changes requiring approval**

Account lifecycle automation removes leaver access on time; recertification (attestation) catches privilege creep; least privilege limits admin groups to roles that need them.

</details>

**Debrief.** Found a leaver with live access (pprice) and privilege creep (revans). Exam tie-ins: account lifecycle (provisioning/deprovisioning), attestation, least privilege, audits and separation of duties.

---

## LAB-184

### Access Recertification: Leavers & Privilege Creep at Tailspin Toys

- **Domain:** 5.0 Security Program Management and Oversight
- **Difficulty:** Intermediate · ~12 min
- **Skills/tools:** access review, attestation, least privilege, IAM, PowerShell
- **Prompt:** `PS C:\Audit\Q4>`

**Scenario.** Tailspin Toys's internal auditor is running the quarterly access recertification. Compare the HR roster with the directory export, disable access that should have been removed, and fix privilege that violates policy. Document what you find.

**Topology**

```text
  HR system ──(manual CSV)──> IT  ──> Active Directory
  Evidence: hr_roster.csv, ad_users.csv, access_policy.txt
```

**Evidence files:** `hr_roster.csv`, `ad_users.csv`, `access_policy.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Find terminated employees in hr_roster.csv. | Command |
| 2 | Submit the sAMAccountName of the leaver whose account is still enabled. | Submit |
| 3 | Disable that account. | Command |
| 4 | Submit the account that holds Domain Admins without a Sysadmin role. | Submit |
| 5 | Remove it from Domain Admins. | Command |
| 6 | Choose the process fix in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. findstr /i terminated hr_roster.csv  then look that person up in ad_users.csv
2. findstr /c:"Domain Admins" ad_users.csv and compare roles in hr_roster.csv / access_policy.txt.
3. Answers: gito (disable) and ihill (remove from Domain Admins).

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `findstr /i terminated hr_roster.csv` |  |
| 2 | `findstr gito ad_users.csv` |  |
| 3 | `submit gito` |  |
| 4 | `Disable-ADAccount -Identity gito` |  |
| 5 | `findstr /c:"Domain Admins" ad_users.csv` |  |
| 6 | `submit ihill` |  |
| 7 | `Remove-ADGroupMember -Identity "Domain Admins" -Members ihill` |  |
| 8 | `Remediation r1 → B` | Automate joiner-mover-leaver provisioning from the HR system and run periodic access recertification by owners, with privileged group changes requiring approval |

**Remediation r1:** Which process fix prevents both findings from recurring?

Answer: **B. Automate joiner-mover-leaver provisioning from the HR system and run periodic access recertification by owners, with privileged group changes requiring approval**

Account lifecycle automation removes leaver access on time; recertification (attestation) catches privilege creep; least privilege limits admin groups to roles that need them.

</details>

**Debrief.** Found a leaver with live access (gito) and privilege creep (ihill). Exam tie-ins: account lifecycle (provisioning/deprovisioning), attestation, least privilege, audits and separation of duties.

---

## LAB-185

### Access Recertification: Leavers & Privilege Creep at Adatum Energy

- **Domain:** 5.0 Security Program Management and Oversight
- **Difficulty:** Intermediate · ~15 min
- **Skills/tools:** access review, attestation, least privilege, IAM, PowerShell
- **Prompt:** `PS C:\Audit\Q4>`

**Scenario.** Adatum Energy's internal auditor is running the quarterly access recertification. Compare the HR roster with the directory export, disable access that should have been removed, and fix privilege that violates policy. Document what you find.

**Topology**

```text
  HR system ──(manual CSV)──> IT  ──> Active Directory
  Evidence: hr_roster.csv, ad_users.csv, access_policy.txt
```

**Evidence files:** `hr_roster.csv`, `ad_users.csv`, `access_policy.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Find terminated employees in hr_roster.csv. | Command |
| 2 | Submit the sAMAccountName of the leaver whose account is still enabled. | Submit |
| 3 | Disable that account. | Command |
| 4 | Submit the account that holds Domain Admins without a Sysadmin role. | Submit |
| 5 | Remove it from Domain Admins. | Command |
| 6 | Choose the process fix in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. findstr /i terminated hr_roster.csv  then look that person up in ad_users.csv
2. findstr /c:"Domain Admins" ad_users.csv and compare roles in hr_roster.csv / access_policy.txt.
3. Answers: klopez (disable) and mevans (remove from Domain Admins).

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `findstr /i terminated hr_roster.csv` |  |
| 2 | `findstr klopez ad_users.csv` |  |
| 3 | `submit klopez` |  |
| 4 | `Disable-ADAccount -Identity klopez` |  |
| 5 | `findstr /c:"Domain Admins" ad_users.csv` |  |
| 6 | `submit mevans` |  |
| 7 | `Remove-ADGroupMember -Identity "Domain Admins" -Members mevans` |  |
| 8 | `Remediation r1 → C` | Automate joiner-mover-leaver provisioning from the HR system and run periodic access recertification by owners, with privileged group changes requiring approval |

**Remediation r1:** Which process fix prevents both findings from recurring?

Answer: **C. Automate joiner-mover-leaver provisioning from the HR system and run periodic access recertification by owners, with privileged group changes requiring approval**

Account lifecycle automation removes leaver access on time; recertification (attestation) catches privilege creep; least privilege limits admin groups to roles that need them.

</details>

**Debrief.** Found a leaver with live access (klopez) and privilege creep (mevans). Exam tie-ins: account lifecycle (provisioning/deprovisioning), attestation, least privilege, audits and separation of duties.

---

## LAB-186

### Access Recertification: Leavers & Privilege Creep at Litware Labs

- **Domain:** 5.0 Security Program Management and Oversight
- **Difficulty:** Intermediate · ~18 min
- **Skills/tools:** access review, attestation, least privilege, IAM, PowerShell
- **Prompt:** `PS C:\Audit\Q4>`

**Scenario.** Litware Labs's internal auditor is running the quarterly access recertification. Compare the HR roster with the directory export, disable access that should have been removed, and fix privilege that violates policy. Document what you find.

**Topology**

```text
  HR system ──(manual CSV)──> IT  ──> Active Directory
  Evidence: hr_roster.csv, ad_users.csv, access_policy.txt
```

**Evidence files:** `hr_roster.csv`, `ad_users.csv`, `access_policy.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Find terminated employees in hr_roster.csv. | Command |
| 2 | Submit the sAMAccountName of the leaver whose account is still enabled. | Submit |
| 3 | Disable that account. | Command |
| 4 | Submit the account that holds Domain Admins without a Sysadmin role. | Submit |
| 5 | Remove it from Domain Admins. | Command |
| 6 | Choose the process fix in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. findstr /i terminated hr_roster.csv  then look that person up in ad_users.csv
2. findstr /c:"Domain Admins" ad_users.csv and compare roles in hr_roster.csv / access_policy.txt.
3. Answers: ngray (disable) and hdiaz (remove from Domain Admins).

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `findstr /i terminated hr_roster.csv` |  |
| 2 | `findstr ngray ad_users.csv` |  |
| 3 | `submit ngray` |  |
| 4 | `Disable-ADAccount -Identity ngray` |  |
| 5 | `findstr /c:"Domain Admins" ad_users.csv` |  |
| 6 | `submit hdiaz` |  |
| 7 | `Remove-ADGroupMember -Identity "Domain Admins" -Members hdiaz` |  |
| 8 | `Remediation r1 → D` | Automate joiner-mover-leaver provisioning from the HR system and run periodic access recertification by owners, with privileged group changes requiring approval |

**Remediation r1:** Which process fix prevents both findings from recurring?

Answer: **D. Automate joiner-mover-leaver provisioning from the HR system and run periodic access recertification by owners, with privileged group changes requiring approval**

Account lifecycle automation removes leaver access on time; recertification (attestation) catches privilege creep; least privilege limits admin groups to roles that need them.

</details>

**Debrief.** Found a leaver with live access (ngray) and privilege creep (hdiaz). Exam tie-ins: account lifecycle (provisioning/deprovisioning), attestation, least privilege, audits and separation of duties.

---

## LAB-187

### Access Recertification: Leavers & Privilege Creep at Proseware Insurance

- **Domain:** 5.0 Security Program Management and Oversight
- **Difficulty:** Intermediate · ~12 min
- **Skills/tools:** access review, attestation, least privilege, IAM, PowerShell
- **Prompt:** `PS C:\Audit\Q4>`

**Scenario.** Proseware Insurance's internal auditor is running the quarterly access recertification. Compare the HR roster with the directory export, disable access that should have been removed, and fix privilege that violates policy. Document what you find.

**Topology**

```text
  HR system ──(manual CSV)──> IT  ──> Active Directory
  Evidence: hr_roster.csv, ad_users.csv, access_policy.txt
```

**Evidence files:** `hr_roster.csv`, `ad_users.csv`, `access_policy.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Find terminated employees in hr_roster.csv. | Command |
| 2 | Submit the sAMAccountName of the leaver whose account is still enabled. | Submit |
| 3 | Disable that account. | Command |
| 4 | Submit the account that holds Domain Admins without a Sysadmin role. | Submit |
| 5 | Remove it from Domain Admins. | Command |
| 6 | Choose the process fix in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. findstr /i terminated hr_roster.csv  then look that person up in ad_users.csv
2. findstr /c:"Domain Admins" ad_users.csv and compare roles in hr_roster.csv / access_policy.txt.
3. Answers: qkhan (disable) and kdiaz (remove from Domain Admins).

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `findstr /i terminated hr_roster.csv` |  |
| 2 | `findstr qkhan ad_users.csv` |  |
| 3 | `submit qkhan` |  |
| 4 | `Disable-ADAccount -Identity qkhan` |  |
| 5 | `findstr /c:"Domain Admins" ad_users.csv` |  |
| 6 | `submit kdiaz` |  |
| 7 | `Remove-ADGroupMember -Identity "Domain Admins" -Members kdiaz` |  |
| 8 | `Remediation r1 → A` | Automate joiner-mover-leaver provisioning from the HR system and run periodic access recertification by owners, with privileged group changes requiring approval |

**Remediation r1:** Which process fix prevents both findings from recurring?

Answer: **A. Automate joiner-mover-leaver provisioning from the HR system and run periodic access recertification by owners, with privileged group changes requiring approval**

Account lifecycle automation removes leaver access on time; recertification (attestation) catches privilege creep; least privilege limits admin groups to roles that need them.

</details>

**Debrief.** Found a leaver with live access (qkhan) and privilege creep (kdiaz). Exam tie-ins: account lifecycle (provisioning/deprovisioning), attestation, least privilege, audits and separation of duties.

---

## LAB-188

### Access Recertification: Leavers & Privilege Creep at Woodgrove Retail

- **Domain:** 5.0 Security Program Management and Oversight
- **Difficulty:** Incident Responder · ~15 min
- **Skills/tools:** access review, attestation, least privilege, IAM, PowerShell
- **Prompt:** `PS C:\Audit\Q4>`

**Scenario.** Woodgrove Retail's internal auditor is running the quarterly access recertification. Compare the HR roster with the directory export, disable access that should have been removed, and fix privilege that violates policy. Document what you find.

**Topology**

```text
  HR system ──(manual CSV)──> IT  ──> Active Directory
  Evidence: hr_roster.csv, ad_users.csv, access_policy.txt
```

**Evidence files:** `hr_roster.csv`, `ad_users.csv`, `access_policy.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Find terminated employees in hr_roster.csv. | Command |
| 2 | Submit the sAMAccountName of the leaver whose account is still enabled. | Submit |
| 3 | Disable that account. | Command |
| 4 | Submit the account that holds Domain Admins without a Sysadmin role. | Submit |
| 5 | Remove it from Domain Admins. | Command |
| 6 | Submit the last logon date of the leaver's account (YYYY-MM-DD) for the incident ticket. | Submit |
| 7 | Choose the process fix in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. findstr /i terminated hr_roster.csv  then look that person up in ad_users.csv
2. findstr /c:"Domain Admins" ad_users.csv and compare roles in hr_roster.csv / access_policy.txt.
3. Answers: eito (disable) and ecruz (remove from Domain Admins).

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `findstr /i terminated hr_roster.csv` |  |
| 2 | `findstr eito ad_users.csv` |  |
| 3 | `submit eito` |  |
| 4 | `Disable-ADAccount -Identity eito` |  |
| 5 | `findstr /c:"Domain Admins" ad_users.csv` |  |
| 6 | `submit ecruz` |  |
| 7 | `Remove-ADGroupMember -Identity "Domain Admins" -Members ecruz` |  |
| 8 | `submit 2026-11-30` |  |
| 9 | `Remediation r1 → B` | Automate joiner-mover-leaver provisioning from the HR system and run periodic access recertification by owners, with privileged group changes requiring approval |

**Remediation r1:** Which process fix prevents both findings from recurring?

Answer: **B. Automate joiner-mover-leaver provisioning from the HR system and run periodic access recertification by owners, with privileged group changes requiring approval**

Account lifecycle automation removes leaver access on time; recertification (attestation) catches privilege creep; least privilege limits admin groups to roles that need them.

</details>

**Debrief.** Found a leaver with live access (eito) and privilege creep (ecruz). Exam tie-ins: account lifecycle (provisioning/deprovisioning), attestation, least privilege, audits and separation of duties.

---

## LAB-189

### Access Recertification: Leavers & Privilege Creep at Wide World Importers

- **Domain:** 5.0 Security Program Management and Oversight
- **Difficulty:** Incident Responder · ~18 min
- **Skills/tools:** access review, attestation, least privilege, IAM, PowerShell
- **Prompt:** `PS C:\Audit\Q4>`

**Scenario.** Wide World Importers's internal auditor is running the quarterly access recertification. Compare the HR roster with the directory export, disable access that should have been removed, and fix privilege that violates policy. Document what you find.

**Topology**

```text
  HR system ──(manual CSV)──> IT  ──> Active Directory
  Evidence: hr_roster.csv, ad_users.csv, access_policy.txt
```

**Evidence files:** `hr_roster.csv`, `ad_users.csv`, `access_policy.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Find terminated employees in hr_roster.csv. | Command |
| 2 | Submit the sAMAccountName of the leaver whose account is still enabled. | Submit |
| 3 | Disable that account. | Command |
| 4 | Submit the account that holds Domain Admins without a Sysadmin role. | Submit |
| 5 | Remove it from Domain Admins. | Command |
| 6 | Submit the last logon date of the leaver's account (YYYY-MM-DD) for the incident ticket. | Submit |
| 7 | Choose the process fix in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. findstr /i terminated hr_roster.csv  then look that person up in ad_users.csv
2. findstr /c:"Domain Admins" ad_users.csv and compare roles in hr_roster.csv / access_policy.txt.
3. Answers: portiz (disable) and njames (remove from Domain Admins).

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `findstr /i terminated hr_roster.csv` |  |
| 2 | `findstr portiz ad_users.csv` |  |
| 3 | `submit portiz` |  |
| 4 | `Disable-ADAccount -Identity portiz` |  |
| 5 | `findstr /c:"Domain Admins" ad_users.csv` |  |
| 6 | `submit njames` |  |
| 7 | `Remove-ADGroupMember -Identity "Domain Admins" -Members njames` |  |
| 8 | `submit 2026-11-30` |  |
| 9 | `Remediation r1 → C` | Automate joiner-mover-leaver provisioning from the HR system and run periodic access recertification by owners, with privileged group changes requiring approval |

**Remediation r1:** Which process fix prevents both findings from recurring?

Answer: **C. Automate joiner-mover-leaver provisioning from the HR system and run periodic access recertification by owners, with privileged group changes requiring approval**

Account lifecycle automation removes leaver access on time; recertification (attestation) catches privilege creep; least privilege limits admin groups to roles that need them.

</details>

**Debrief.** Found a leaver with live access (portiz) and privilege creep (njames). Exam tie-ins: account lifecycle (provisioning/deprovisioning), attestation, least privilege, audits and separation of duties.

---

## LAB-190

### Access Recertification: Leavers & Privilege Creep at Trey Research

- **Domain:** 5.0 Security Program Management and Oversight
- **Difficulty:** Incident Responder · ~12 min
- **Skills/tools:** access review, attestation, least privilege, IAM, PowerShell
- **Prompt:** `PS C:\Audit\Q4>`

**Scenario.** Trey Research's internal auditor is running the quarterly access recertification. Compare the HR roster with the directory export, disable access that should have been removed, and fix privilege that violates policy. Document what you find.

**Topology**

```text
  HR system ──(manual CSV)──> IT  ──> Active Directory
  Evidence: hr_roster.csv, ad_users.csv, access_policy.txt
```

**Evidence files:** `hr_roster.csv`, `ad_users.csv`, `access_policy.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Find terminated employees in hr_roster.csv. | Command |
| 2 | Submit the sAMAccountName of the leaver whose account is still enabled. | Submit |
| 3 | Disable that account. | Command |
| 4 | Submit the account that holds Domain Admins without a Sysadmin role. | Submit |
| 5 | Remove it from Domain Admins. | Command |
| 6 | Submit the last logon date of the leaver's account (YYYY-MM-DD) for the incident ticket. | Submit |
| 7 | Choose the process fix in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. findstr /i terminated hr_roster.csv  then look that person up in ad_users.csv
2. findstr /c:"Domain Admins" ad_users.csv and compare roles in hr_roster.csv / access_policy.txt.
3. Answers: ddiaz (disable) and ing (remove from Domain Admins).

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `findstr /i terminated hr_roster.csv` |  |
| 2 | `findstr ddiaz ad_users.csv` |  |
| 3 | `submit ddiaz` |  |
| 4 | `Disable-ADAccount -Identity ddiaz` |  |
| 5 | `findstr /c:"Domain Admins" ad_users.csv` |  |
| 6 | `submit ing` |  |
| 7 | `Remove-ADGroupMember -Identity "Domain Admins" -Members ing` |  |
| 8 | `submit 2026-11-30` |  |
| 9 | `Remediation r1 → D` | Automate joiner-mover-leaver provisioning from the HR system and run periodic access recertification by owners, with privileged group changes requiring approval |

**Remediation r1:** Which process fix prevents both findings from recurring?

Answer: **D. Automate joiner-mover-leaver provisioning from the HR system and run periodic access recertification by owners, with privileged group changes requiring approval**

Account lifecycle automation removes leaver access on time; recertification (attestation) catches privilege creep; least privilege limits admin groups to roles that need them.

</details>

**Debrief.** Found a leaver with live access (ddiaz) and privilege creep (ing). Exam tie-ins: account lifecycle (provisioning/deprovisioning), attestation, least privilege, audits and separation of duties.

---

## LAB-191

### Continuity Check: RPO/RTO for the EHR database (Northwind Health)

- **Domain:** 5.0 Security Program Management and Oversight
- **Difficulty:** Beginner · ~10 min
- **Skills/tools:** RPO, RTO, BIA, backups, DR sites
- **Prompt:** `bcp@dr-console:~/incident$`

**Scenario.** Northwind Health: the EHR database went down at 14:00 UTC. Leadership asks how much data is lost, whether the BIA objectives were met, and whether the recovery strategy is right. Use the backup log, BIA and incident note.

**Topology**

```text
  EHR database ──backups──> backup-vault-02 ──replica──> DR site (warm design under review)
```

**Evidence files:** `backup.log`, `bia.txt`, `incident.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Find the successful backup jobs in backup.log. | Command |
| 2 | Submit the time (HH:MM) of the last successful backup before the incident. | Submit |
| 3 | Submit the data-loss window in hours (incident time − last good backup). | Submit |
| 4 | Was the RPO met? Submit yes or no. | Submit |
| 5 | Choose the recovery strategy in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. grep SUCCESS backup.log | tail -n 1   (last good backup)
2. Data loss = 14:00 − last success. Restore time = size ÷ throughput (calc 2000/400).
3. Answers: 10:00, 4 h (RPO met).

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `cat bia.txt` |  |
| 2 | `cat incident.txt` |  |
| 3 | `grep SUCCESS backup.log \| tail -n 1` |  |
| 4 | `submit 10:00` |  |
| 5 | `submit 4` |  |
| 6 | `submit yes` |  |
| 7 | `Remediation r1 → B` | A warm site: hardware and connectivity in place, data restored from recent backups/replicas within hours |

**Remediation r1:** Given RPO 4h / RTO 8h for the EHR database, which recovery site strategy fits the BIA best?

Answer: **B. A warm site: hardware and connectivity in place, data restored from recent backups/replicas within hours**

Site choice follows the BIA: tighter RTO/RPO need hotter sites and more frequent replication, at higher cost. The backup failure also shows why backup jobs need monitoring and alerting, and why restore tests matter.

</details>

**Debrief.** Data loss 4 h vs RPO 4 h; restore 5 h vs RTO 8 h. Exam tie-ins: BIA, RPO/RTO/MTTR, backup types and monitoring, hot/warm/cold sites, and DR testing.

---

## LAB-192

### Continuity Check: RPO/RTO for the warehouse management (Contoso Logistics)

- **Domain:** 5.0 Security Program Management and Oversight
- **Difficulty:** Beginner · ~13 min
- **Skills/tools:** RPO, RTO, BIA, backups, DR sites
- **Prompt:** `bcp@dr-console:~/incident$`

**Scenario.** Contoso Logistics: the warehouse management went down at 09:30 UTC. Leadership asks how much data is lost, whether the BIA objectives were met, and whether the recovery strategy is right. Use the backup log, BIA and incident note.

**Topology**

```text
  warehouse management ──backups──> backup-vault-02 ──replica──> DR site (hot design under review)
```

**Evidence files:** `backup.log`, `bia.txt`, `incident.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Find the successful backup jobs in backup.log. | Command |
| 2 | Submit the time (HH:MM) of the last successful backup before the incident. | Submit |
| 3 | Submit the data-loss window in hours (incident time − last good backup). | Submit |
| 4 | Was the RPO met? Submit yes or no. | Submit |
| 5 | Choose the recovery strategy in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. grep SUCCESS backup.log | tail -n 1   (last good backup)
2. Data loss = 09:30 − last success. Restore time = size ÷ throughput (calc 600/300).
3. Answers: 06:30, 3 h (RPO NOT met).

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `cat bia.txt` |  |
| 2 | `cat incident.txt` |  |
| 3 | `grep SUCCESS backup.log \| tail -n 1` |  |
| 4 | `submit 06:30` |  |
| 5 | `submit 3` |  |
| 6 | `submit no` |  |
| 7 | `Remediation r1 → C` | A hot site (or active-active replication): fully equipped with near-real-time data, ready within minutes to hours |

**Remediation r1:** Given RPO 1h / RTO 4h for the warehouse management, which recovery site strategy fits the BIA best?

Answer: **C. A hot site (or active-active replication): fully equipped with near-real-time data, ready within minutes to hours**

Site choice follows the BIA: tighter RTO/RPO need hotter sites and more frequent replication, at higher cost. The backup failure also shows why backup jobs need monitoring and alerting, and why restore tests matter.

</details>

**Debrief.** Data loss 3 h vs RPO 1 h; restore 2 h vs RTO 4 h. Exam tie-ins: BIA, RPO/RTO/MTTR, backup types and monitoring, hot/warm/cold sites, and DR testing.

---

## LAB-193

### Continuity Check: RPO/RTO for the core banking ledger (Fabrikam Bank)

- **Domain:** 5.0 Security Program Management and Oversight
- **Difficulty:** Beginner · ~16 min
- **Skills/tools:** RPO, RTO, BIA, backups, DR sites
- **Prompt:** `bcp@dr-console:~/incident$`

**Scenario.** Fabrikam Bank: the core banking ledger went down at 11:15 UTC. Leadership asks how much data is lost, whether the BIA objectives were met, and whether the recovery strategy is right. Use the backup log, BIA and incident note.

**Topology**

```text
  core banking ledger ──backups──> backup-vault-02 ──replica──> DR site (hot design under review)
```

**Evidence files:** `backup.log`, `bia.txt`, `incident.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Find the successful backup jobs in backup.log. | Command |
| 2 | Submit the time (HH:MM) of the last successful backup before the incident. | Submit |
| 3 | Submit the data-loss window in hours (incident time − last good backup). | Submit |
| 4 | Was the RPO met? Submit yes or no. | Submit |
| 5 | Choose the recovery strategy in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. grep SUCCESS backup.log | tail -n 1   (last good backup)
2. Data loss = 11:15 − last success. Restore time = size ÷ throughput (calc 900/900).
3. Answers: 11:00, 0.25 h (RPO met).

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `cat bia.txt` |  |
| 2 | `cat incident.txt` |  |
| 3 | `grep SUCCESS backup.log \| tail -n 1` |  |
| 4 | `submit 11:00` |  |
| 5 | `submit 0.25` |  |
| 6 | `submit yes` |  |
| 7 | `Remediation r1 → D` | A hot site (or active-active replication): fully equipped with near-real-time data, ready within minutes to hours |

**Remediation r1:** Given RPO 0.25h / RTO 2h for the core banking ledger, which recovery site strategy fits the BIA best?

Answer: **D. A hot site (or active-active replication): fully equipped with near-real-time data, ready within minutes to hours**

Site choice follows the BIA: tighter RTO/RPO need hotter sites and more frequent replication, at higher cost. The backup failure also shows why backup jobs need monitoring and alerting, and why restore tests matter.

</details>

**Debrief.** Data loss 0.25 h vs RPO 0.25 h; restore 1 h vs RTO 2 h. Exam tie-ins: BIA, RPO/RTO/MTTR, backup types and monitoring, hot/warm/cold sites, and DR testing.

---

## LAB-194

### Continuity Check: RPO/RTO for the web store catalog (Tailspin Toys)

- **Domain:** 5.0 Security Program Management and Oversight
- **Difficulty:** Intermediate · ~10 min
- **Skills/tools:** RPO, RTO, BIA, backups, DR sites
- **Prompt:** `bcp@dr-console:~/incident$`

**Scenario.** Tailspin Toys: the web store catalog went down at 16:00 UTC. Leadership asks how much data is lost, whether the BIA objectives were met, and whether the recovery strategy is right. Use the backup log, BIA and incident note.

**Topology**

```text
  web store catalog ──backups──> backup-vault-02 ──replica──> DR site (cold design under review)
```

**Evidence files:** `backup.log`, `bia.txt`, `incident.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Find the successful backup jobs in backup.log. | Command |
| 2 | Submit the time (HH:MM) of the last successful backup before the incident. | Submit |
| 3 | Submit the data-loss window in hours (incident time − last good backup). | Submit |
| 4 | Was the RPO met? Submit yes or no. | Submit |
| 5 | Compute the restore duration in hours (size ÷ throughput) and submit it. | Submit |
| 6 | Can the RTO be met from backup alone? Submit yes or no. | Submit |
| 7 | Choose the recovery strategy in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. grep SUCCESS backup.log | tail -n 1   (last good backup)
2. Data loss = 16:00 − last success. Restore time = size ÷ throughput (calc 300/100).
3. Answers: 02:00, 14 h (RPO met), restore 3 h (RTO achievable).

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `cat bia.txt` |  |
| 2 | `cat incident.txt` |  |
| 3 | `grep SUCCESS backup.log \| tail -n 1` |  |
| 4 | `submit 02:00` |  |
| 5 | `submit 14` |  |
| 6 | `submit yes` |  |
| 7 | `calc 300/100` |  |
| 8 | `submit 3` |  |
| 9 | `submit yes` |  |
| 10 | `Remediation r1 → A` | A cold site: space and power only; acceptable because the BIA tolerates a recovery measured in days |

**Remediation r1:** Given RPO 24h / RTO 24h for the web store catalog, which recovery site strategy fits the BIA best?

Answer: **A. A cold site: space and power only; acceptable because the BIA tolerates a recovery measured in days**

Site choice follows the BIA: tighter RTO/RPO need hotter sites and more frequent replication, at higher cost. The backup failure also shows why backup jobs need monitoring and alerting, and why restore tests matter.

</details>

**Debrief.** Data loss 14 h vs RPO 24 h; restore 3 h vs RTO 24 h. Exam tie-ins: BIA, RPO/RTO/MTTR, backup types and monitoring, hot/warm/cold sites, and DR testing.

---

## LAB-195

### Continuity Check: RPO/RTO for the SCADA historian (Adatum Energy)

- **Domain:** 5.0 Security Program Management and Oversight
- **Difficulty:** Intermediate · ~13 min
- **Skills/tools:** RPO, RTO, BIA, backups, DR sites
- **Prompt:** `bcp@dr-console:~/incident$`

**Scenario.** Adatum Energy: the SCADA historian went down at 13:45 UTC. Leadership asks how much data is lost, whether the BIA objectives were met, and whether the recovery strategy is right. Use the backup log, BIA and incident note.

**Topology**

```text
  SCADA historian ──backups──> backup-vault-02 ──replica──> DR site (warm design under review)
```

**Evidence files:** `backup.log`, `bia.txt`, `incident.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Find the successful backup jobs in backup.log. | Command |
| 2 | Submit the time (HH:MM) of the last successful backup before the incident. | Submit |
| 3 | Submit the data-loss window in hours (incident time − last good backup). | Submit |
| 4 | Was the RPO met? Submit yes or no. | Submit |
| 5 | Compute the restore duration in hours (size ÷ throughput) and submit it. | Submit |
| 6 | Can the RTO be met from backup alone? Submit yes or no. | Submit |
| 7 | Choose the recovery strategy in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. grep SUCCESS backup.log | tail -n 1   (last good backup)
2. Data loss = 13:45 − last success. Restore time = size ÷ throughput (calc 1500/250).
3. Answers: 12:45, 1 h (RPO met), restore 6 h (RTO achievable).

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `cat bia.txt` |  |
| 2 | `cat incident.txt` |  |
| 3 | `grep SUCCESS backup.log \| tail -n 1` |  |
| 4 | `submit 12:45` |  |
| 5 | `submit 1` |  |
| 6 | `submit yes` |  |
| 7 | `calc 1500/250` |  |
| 8 | `submit 6` |  |
| 9 | `submit yes` |  |
| 10 | `Remediation r1 → B` | A warm site: hardware and connectivity in place, data restored from recent backups/replicas within hours |

**Remediation r1:** Given RPO 2h / RTO 6h for the SCADA historian, which recovery site strategy fits the BIA best?

Answer: **B. A warm site: hardware and connectivity in place, data restored from recent backups/replicas within hours**

Site choice follows the BIA: tighter RTO/RPO need hotter sites and more frequent replication, at higher cost. The backup failure also shows why backup jobs need monitoring and alerting, and why restore tests matter.

</details>

**Debrief.** Data loss 1 h vs RPO 2 h; restore 6 h vs RTO 6 h. Exam tie-ins: BIA, RPO/RTO/MTTR, backup types and monitoring, hot/warm/cold sites, and DR testing.

---

## LAB-196

### Continuity Check: RPO/RTO for the Git + CI artifacts (Litware Labs)

- **Domain:** 5.0 Security Program Management and Oversight
- **Difficulty:** Intermediate · ~16 min
- **Skills/tools:** RPO, RTO, BIA, backups, DR sites
- **Prompt:** `bcp@dr-console:~/incident$`

**Scenario.** Litware Labs: the Git + CI artifacts went down at 20:00 UTC. Leadership asks how much data is lost, whether the BIA objectives were met, and whether the recovery strategy is right. Use the backup log, BIA and incident note.

**Topology**

```text
  Git + CI artifacts ──backups──> backup-vault-02 ──replica──> DR site (warm design under review)
```

**Evidence files:** `backup.log`, `bia.txt`, `incident.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Find the successful backup jobs in backup.log. | Command |
| 2 | Submit the time (HH:MM) of the last successful backup before the incident. | Submit |
| 3 | Submit the data-loss window in hours (incident time − last good backup). | Submit |
| 4 | Was the RPO met? Submit yes or no. | Submit |
| 5 | Compute the restore duration in hours (size ÷ throughput) and submit it. | Submit |
| 6 | Can the RTO be met from backup alone? Submit yes or no. | Submit |
| 7 | Choose the recovery strategy in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. grep SUCCESS backup.log | tail -n 1   (last good backup)
2. Data loss = 20:00 − last success. Restore time = size ÷ throughput (calc 4000/500).
3. Answers: 12:00, 8 h (RPO NOT met), restore 8 h (RTO achievable).

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `cat bia.txt` |  |
| 2 | `cat incident.txt` |  |
| 3 | `grep SUCCESS backup.log \| tail -n 1` |  |
| 4 | `submit 12:00` |  |
| 5 | `submit 8` |  |
| 6 | `submit no` |  |
| 7 | `calc 4000/500` |  |
| 8 | `submit 8` |  |
| 9 | `submit yes` |  |
| 10 | `Remediation r1 → C` | A warm site: hardware and connectivity in place, data restored from recent backups/replicas within hours |

**Remediation r1:** Given RPO 6h / RTO 12h for the Git + CI artifacts, which recovery site strategy fits the BIA best?

Answer: **C. A warm site: hardware and connectivity in place, data restored from recent backups/replicas within hours**

Site choice follows the BIA: tighter RTO/RPO need hotter sites and more frequent replication, at higher cost. The backup failure also shows why backup jobs need monitoring and alerting, and why restore tests matter.

</details>

**Debrief.** Data loss 8 h vs RPO 6 h; restore 8 h vs RTO 12 h. Exam tie-ins: BIA, RPO/RTO/MTTR, backup types and monitoring, hot/warm/cold sites, and DR testing.

---

## LAB-197

### Continuity Check: RPO/RTO for the claims platform (Proseware Insurance)

- **Domain:** 5.0 Security Program Management and Oversight
- **Difficulty:** Intermediate · ~10 min
- **Skills/tools:** RPO, RTO, BIA, backups, DR sites
- **Prompt:** `bcp@dr-console:~/incident$`

**Scenario.** Proseware Insurance: the claims platform went down at 15:30 UTC. Leadership asks how much data is lost, whether the BIA objectives were met, and whether the recovery strategy is right. Use the backup log, BIA and incident note.

**Topology**

```text
  claims platform ──backups──> backup-vault-02 ──replica──> DR site (hot design under review)
```

**Evidence files:** `backup.log`, `bia.txt`, `incident.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Find the successful backup jobs in backup.log. | Command |
| 2 | Submit the time (HH:MM) of the last successful backup before the incident. | Submit |
| 3 | Submit the data-loss window in hours (incident time − last good backup). | Submit |
| 4 | Was the RPO met? Submit yes or no. | Submit |
| 5 | Compute the restore duration in hours (size ÷ throughput) and submit it. | Submit |
| 6 | Can the RTO be met from backup alone? Submit yes or no. | Submit |
| 7 | Choose the recovery strategy in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. grep SUCCESS backup.log | tail -n 1   (last good backup)
2. Data loss = 15:30 − last success. Restore time = size ÷ throughput (calc 1800/600).
3. Answers: 14:30, 1 h (RPO met), restore 3 h (RTO achievable).

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `cat bia.txt` |  |
| 2 | `cat incident.txt` |  |
| 3 | `grep SUCCESS backup.log \| tail -n 1` |  |
| 4 | `submit 14:30` |  |
| 5 | `submit 1` |  |
| 6 | `submit yes` |  |
| 7 | `calc 1800/600` |  |
| 8 | `submit 3` |  |
| 9 | `submit yes` |  |
| 10 | `Remediation r1 → D` | A hot site (or active-active replication): fully equipped with near-real-time data, ready within minutes to hours |

**Remediation r1:** Given RPO 2h / RTO 4h for the claims platform, which recovery site strategy fits the BIA best?

Answer: **D. A hot site (or active-active replication): fully equipped with near-real-time data, ready within minutes to hours**

Site choice follows the BIA: tighter RTO/RPO need hotter sites and more frequent replication, at higher cost. The backup failure also shows why backup jobs need monitoring and alerting, and why restore tests matter.

</details>

**Debrief.** Data loss 1 h vs RPO 2 h; restore 3 h vs RTO 4 h. Exam tie-ins: BIA, RPO/RTO/MTTR, backup types and monitoring, hot/warm/cold sites, and DR testing.

---

## LAB-198

### Continuity Check: RPO/RTO for the POS back office (Woodgrove Retail)

- **Domain:** 5.0 Security Program Management and Oversight
- **Difficulty:** Incident Responder · ~13 min
- **Skills/tools:** RPO, RTO, BIA, backups, DR sites
- **Prompt:** `bcp@dr-console:~/incident$`

**Scenario.** Woodgrove Retail: the POS back office went down at 18:00 UTC. Leadership asks how much data is lost, whether the BIA objectives were met, and whether the recovery strategy is right. Use the backup log, BIA and incident note.

**Topology**

```text
  POS back office ──backups──> backup-vault-02 ──replica──> DR site (cold design under review)
```

**Evidence files:** `backup.log`, `bia.txt`, `incident.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Find the successful backup jobs in backup.log. | Command |
| 2 | Submit the time (HH:MM) of the last successful backup before the incident. | Submit |
| 3 | Submit the data-loss window in hours (incident time − last good backup). | Submit |
| 4 | Was the RPO met? Submit yes or no. | Submit |
| 5 | Compute the restore duration in hours (size ÷ throughput) and submit it. | Submit |
| 6 | Can the RTO be met from backup alone? Submit yes or no. | Submit |
| 7 | Choose the recovery strategy in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. grep SUCCESS backup.log | tail -n 1   (last good backup)
2. Data loss = 18:00 − last success. Restore time = size ÷ throughput (calc 800/50).
3. Answers: 03:00, 15 h (RPO NOT met), restore 16 h (RTO achievable).

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `cat bia.txt` |  |
| 2 | `cat incident.txt` |  |
| 3 | `grep SUCCESS backup.log \| tail -n 1` |  |
| 4 | `submit 03:00` |  |
| 5 | `submit 15` |  |
| 6 | `submit no` |  |
| 7 | `calc 800/50` |  |
| 8 | `submit 16` |  |
| 9 | `submit yes` |  |
| 10 | `Remediation r1 → A` | A cold site: space and power only; acceptable because the BIA tolerates a recovery measured in days |

**Remediation r1:** Given RPO 12h / RTO 48h for the POS back office, which recovery site strategy fits the BIA best?

Answer: **A. A cold site: space and power only; acceptable because the BIA tolerates a recovery measured in days**

Site choice follows the BIA: tighter RTO/RPO need hotter sites and more frequent replication, at higher cost. The backup failure also shows why backup jobs need monitoring and alerting, and why restore tests matter.

</details>

**Debrief.** Data loss 15 h vs RPO 12 h; restore 16 h vs RTO 48 h. Exam tie-ins: BIA, RPO/RTO/MTTR, backup types and monitoring, hot/warm/cold sites, and DR testing.

---

## LAB-199

### Continuity Check: RPO/RTO for the EDI gateway (Wide World Importers)

- **Domain:** 5.0 Security Program Management and Oversight
- **Difficulty:** Incident Responder · ~16 min
- **Skills/tools:** RPO, RTO, BIA, backups, DR sites
- **Prompt:** `bcp@dr-console:~/incident$`

**Scenario.** Wide World Importers: the EDI gateway went down at 08:20 UTC. Leadership asks how much data is lost, whether the BIA objectives were met, and whether the recovery strategy is right. Use the backup log, BIA and incident note.

**Topology**

```text
  EDI gateway ──backups──> backup-vault-02 ──replica──> DR site (hot design under review)
```

**Evidence files:** `backup.log`, `bia.txt`, `incident.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Find the successful backup jobs in backup.log. | Command |
| 2 | Submit the time (HH:MM) of the last successful backup before the incident. | Submit |
| 3 | Submit the data-loss window in hours (incident time − last good backup). | Submit |
| 4 | Was the RPO met? Submit yes or no. | Submit |
| 5 | Compute the restore duration in hours (size ÷ throughput) and submit it. | Submit |
| 6 | Can the RTO be met from backup alone? Submit yes or no. | Submit |
| 7 | Choose the recovery strategy in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. grep SUCCESS backup.log | tail -n 1   (last good backup)
2. Data loss = 08:20 − last success. Restore time = size ÷ throughput (calc 1200/300).
3. Answers: 05:20, 3 h (RPO NOT met), restore 4 h (RTO NOT achievable).

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `cat bia.txt` |  |
| 2 | `cat incident.txt` |  |
| 3 | `grep SUCCESS backup.log \| tail -n 1` |  |
| 4 | `submit 05:20` |  |
| 5 | `submit 3` |  |
| 6 | `submit no` |  |
| 7 | `calc 1200/300` |  |
| 8 | `submit 4` |  |
| 9 | `submit no` |  |
| 10 | `Remediation r1 → B` | A hot site (or active-active replication): fully equipped with near-real-time data, ready within minutes to hours |

**Remediation r1:** Given RPO 1h / RTO 3h for the EDI gateway, which recovery site strategy fits the BIA best?

Answer: **B. A hot site (or active-active replication): fully equipped with near-real-time data, ready within minutes to hours**

Site choice follows the BIA: tighter RTO/RPO need hotter sites and more frequent replication, at higher cost. The backup failure also shows why backup jobs need monitoring and alerting, and why restore tests matter.

</details>

**Debrief.** Data loss 3 h vs RPO 1 h; restore 4 h vs RTO 3 h. Exam tie-ins: BIA, RPO/RTO/MTTR, backup types and monitoring, hot/warm/cold sites, and DR testing.

---

## LAB-200

### Continuity Check: RPO/RTO for the LIMS (Trey Research)

- **Domain:** 5.0 Security Program Management and Oversight
- **Difficulty:** Incident Responder · ~10 min
- **Skills/tools:** RPO, RTO, BIA, backups, DR sites
- **Prompt:** `bcp@dr-console:~/incident$`

**Scenario.** Trey Research: the LIMS went down at 17:00 UTC. Leadership asks how much data is lost, whether the BIA objectives were met, and whether the recovery strategy is right. Use the backup log, BIA and incident note.

**Topology**

```text
  LIMS ──backups──> backup-vault-02 ──replica──> DR site (warm design under review)
```

**Evidence files:** `backup.log`, `bia.txt`, `incident.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Find the successful backup jobs in backup.log. | Command |
| 2 | Submit the time (HH:MM) of the last successful backup before the incident. | Submit |
| 3 | Submit the data-loss window in hours (incident time − last good backup). | Submit |
| 4 | Was the RPO met? Submit yes or no. | Submit |
| 5 | Compute the restore duration in hours (size ÷ throughput) and submit it. | Submit |
| 6 | Can the RTO be met from backup alone? Submit yes or no. | Submit |
| 7 | Choose the recovery strategy in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. grep SUCCESS backup.log | tail -n 1   (last good backup)
2. Data loss = 17:00 − last success. Restore time = size ÷ throughput (calc 3000/250).
3. Answers: 09:00, 8 h (RPO met), restore 12 h (RTO NOT achievable).

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `cat bia.txt` |  |
| 2 | `cat incident.txt` |  |
| 3 | `grep SUCCESS backup.log \| tail -n 1` |  |
| 4 | `submit 09:00` |  |
| 5 | `submit 8` |  |
| 6 | `submit yes` |  |
| 7 | `calc 3000/250` |  |
| 8 | `submit 12` |  |
| 9 | `submit no` |  |
| 10 | `Remediation r1 → C` | A warm site: hardware and connectivity in place, data restored from recent backups/replicas within hours |

**Remediation r1:** Given RPO 8h / RTO 10h for the LIMS, which recovery site strategy fits the BIA best?

Answer: **C. A warm site: hardware and connectivity in place, data restored from recent backups/replicas within hours**

Site choice follows the BIA: tighter RTO/RPO need hotter sites and more frequent replication, at higher cost. The backup failure also shows why backup jobs need monitoring and alerting, and why restore tests matter.

</details>

**Debrief.** Data loss 8 h vs RPO 8 h; restore 12 h vs RTO 10 h. Exam tie-ins: BIA, RPO/RTO/MTTR, backup types and monitoring, hot/warm/cold sites, and DR testing.
