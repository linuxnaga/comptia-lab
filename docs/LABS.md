# Lab Guide

SecOps Academy ships with **200 hands-on labs**. This page explains how labs work and lists every lab. Full write-ups (scenario, topology, evidence, objectives, hints and a spoiler-tagged solution walkthrough) live in one file per exam domain:

- [1.0 General Security Concepts](labs/domain-1-general-concepts.md): 21 labs
- [2.0 Threats, Vulnerabilities, and Mitigations](labs/domain-2-threats.md): 42 labs
- [3.0 Security Architecture](labs/domain-3-architecture.md): 32 labs
- [4.0 Security Operations](labs/domain-4-operations.md): 63 labs
- [5.0 Security Program Management and Oversight](labs/domain-5-program-management.md): 42 labs

Difficulty mix: Beginner 60 · Intermediate 81 · Incident Responder 59

> **Spoiler warning:** the walkthroughs give every answer. Try each lab with the in-app hints first (each hint costs 15 XP).

To write your own labs, see [ADDING_CONTENT.md](ADDING_CONTENT.md).

## How labs work

- **Left pane:** scenario brief, network topology, artifacts, evidence files (click one to `cat` it), objectives and progressive hints.
- **Right pane:** a simulated terminal plus a **Remediation actions** tab for decision objectives.
- Objectives complete in any order. There are three kinds:
  - **Command:** validated when you run a matching command (for example any `nmap -sV` against the right host).
  - **Submit:** type `submit <answer>` in the terminal.
  - **Remediation:** pick the best option in the Remediation tab.
- Finishing every objective awards **+100 XP**, marks the lab completed and shows a debrief.
- **Reset lab** clears the terminal state and objectives. You keep the completion status and any XP already earned.
- Use the filters on the Labs tab (domain, difficulty, status, search) to find labs quickly.

### Built-in terminal commands (every lab)

| Command | Purpose |
|---|---|
| `help`, `objectives`, `hint`, `history`, `clear` | Session helpers |
| `submit <answer>` | Answer a submit objective |
| `ls` / `dir`, `cat` / `type`, `head`, `tail` | Read evidence files |
| `grep [-i -v -c -n -o -w -E]`, `egrep`, `findstr [/i /v /n /c:]` | Search |
| `wc`, `sort [-n -r -u -k N -t C]`, `uniq [-c -d -u]`, `awk '{print $N}'`, `cut -d -f` | Text processing, chained with `\|` |
| `iptables -L/-S/-A/-I/-D/-P/-F` | Stateful host-firewall simulator, kept per lab |
| `calc <expr>` | Calculator (risk maths) |

Each lab also simulates its own scenario tools (nmap, openssl, tcpdump, netstat, certutil, dig, aws, dd and so on) with realistic output. Only the first command in a pipeline is matched against the lab's tools; the rest go through the built-in filters, so `grep ... | sort | uniq -c` works everywhere.

## Scenario families

Labs 001–010 are individually authored flagship scenarios. Labs 011–200 are built from scenario families; each family has ten hand-written variants with different hosts, evidence and answers:

| Labs | Family | Domain |
|---|---|---|
| 011–020 | Certificate triage (expired, weak signature/key, SAN, chain, revocation, EKU) | 1 |
| 021–030 | Hashing and integrity (password hashes, checksums, signatures, HMAC, key stretching, cipher suites) | 1 |
| 031–040 | Insecure service reconnaissance | 2 |
| 041–050 | Web server log attack analysis | 2 |
| 051–060 | Phishing header analysis (SPF/DKIM/DMARC) | 2 |
| 061–070 | Wireless attacks | 2 |
| 071–080 | Host hardening findings | 3 |
| 081–090 | Host firewall builds for server roles | 3 |
| 091–100 | Cloud misconfiguration (simulated AWS CLI) | 3 |
| 101–110 | Brute force and password spraying | 4 |
| 111–120 | C2 beacon hunting | 4 |
| 121–130 | Living-off-the-land binaries (LOLBins) | 4 |
| 131–140 | DNS tunneling and sinkholing | 4 |
| 141–150 | Lateral movement in Windows event logs | 4 |
| 151–160 | Vulnerability scan triage | 4 |
| 161–170 | Quantitative risk analysis (SLE/ARO/ALE) | 5 |
| 171–180 | Breach evidence and notification deadlines | 5 |
| 181–190 | Access recertification | 5 |
| 191–200 | Business continuity (RPO/RTO) | 5 |

## Lab index

| ID | Title | Domain | Difficulty | Est. |
|---|---|---|---|---|
| [LAB-001](labs/domain-2-threats.md#lab-001) | Recon: The Unregistered HMI on the Factory Floor | 2 | Beginner | 12 min |
| [LAB-002](labs/domain-4-operations.md#lab-002) | SSH Brute Force: Who Got In? | 4 | Intermediate | 15 min |
| [LAB-003](labs/domain-1-general-concepts.md#lab-003) | PKI Triage: The Certificate That Fails the Audit | 1 | Beginner | 12 min |
| [LAB-004](labs/domain-3-architecture.md#lab-004) | Hardening a Linux Jump Box | 3 | Intermediate | 18 min |
| [LAB-005](labs/domain-4-operations.md#lab-005) | Beacon Hunt: C2 Traffic from a Finance Server | 4 | Incident Responder | 22 min |
| [LAB-006](labs/domain-2-threats.md#lab-006) | Web Log Forensics: Injection on the Storefront | 2 | Intermediate | 16 min |
| [LAB-007](labs/domain-4-operations.md#lab-007) | LOLBin Alert: certutil Pulled a Payload | 4 | Intermediate | 15 min |
| [LAB-008](labs/domain-3-architecture.md#lab-008) | Perimeter Policy: Build a Default-Deny Host Firewall | 3 | Intermediate | 18 min |
| [LAB-009](labs/domain-5-program-management.md#lab-009) | Risk Register: Quantify the Ransomware Exposure | 5 | Beginner | 14 min |
| [LAB-010](labs/domain-5-program-management.md#lab-010) | Breach Response: Evidence Integrity & Regulatory Clock | 5 | Incident Responder | 22 min |
| [LAB-011](labs/domain-1-general-concepts.md#lab-011) | PKI Triage: The Certificate That Expired Overnight | 1 | Beginner | 10 min |
| [LAB-012](labs/domain-1-general-concepts.md#lab-012) | PKI Triage: Legacy SHA-1 Signature | 1 | Beginner | 13 min |
| [LAB-013](labs/domain-1-general-concepts.md#lab-013) | PKI Triage: A Key Too Short for PCI | 1 | Beginner | 16 min |
| [LAB-014](labs/domain-1-general-concepts.md#lab-014) | PKI Triage: The MD5-Signed Storefront | 1 | Intermediate | 19 min |
| [LAB-015](labs/domain-1-general-concepts.md#lab-015) | PKI Triage: Hostname Mismatch After Migration | 1 | Intermediate | 10 min |
| [LAB-016](labs/domain-1-general-concepts.md#lab-016) | PKI Triage: Self-Signed Git Server | 1 | Intermediate | 13 min |
| [LAB-017](labs/domain-1-general-concepts.md#lab-017) | PKI Triage: The Missing Intermediate | 1 | Intermediate | 16 min |
| [LAB-018](labs/domain-1-general-concepts.md#lab-018) | PKI Triage: Deprecated Protocol on Checkout | 1 | Incident Responder | 19 min |
| [LAB-019](labs/domain-1-general-concepts.md#lab-019) | PKI Triage: Revoked for Key Compromise | 1 | Incident Responder | 10 min |
| [LAB-020](labs/domain-1-general-concepts.md#lab-020) | PKI Triage: Wrong Certificate Purpose | 1 | Incident Responder | 13 min |
| [LAB-021](labs/domain-1-general-concepts.md#lab-021) | Password Storage Audit: The MD5-crypt Holdout | 1 | Beginner | 10 min |
| [LAB-022](labs/domain-1-general-concepts.md#lab-022) | Unsalted Hashes in the Customer Database | 1 | Beginner | 14 min |
| [LAB-023](labs/domain-1-general-concepts.md#lab-023) | Integrity Check: Tampered Installer on the Mirror | 1 | Beginner | 18 min |
| [LAB-024](labs/domain-1-general-concepts.md#lab-024) | Identify the Hash Types from a Mixed Dump | 1 | Intermediate | 10 min |
| [LAB-025](labs/domain-1-general-concepts.md#lab-025) | Release Signing: Which Tarball Is Authentic? | 1 | Intermediate | 14 min |
| [LAB-026](labs/domain-1-general-concepts.md#lab-026) | Forged Webhook: Validate the HMAC | 1 | Intermediate | 18 min |
| [LAB-027](labs/domain-1-general-concepts.md#lab-027) | Key Stretching Review: PBKDF2 Iterations | 1 | Intermediate | 10 min |
| [LAB-028](labs/domain-1-general-concepts.md#lab-028) | NTDS Dump: Legacy LM Hashes Still Stored | 1 | Incident Responder | 14 min |
| [LAB-029](labs/domain-1-general-concepts.md#lab-029) | Code Signing: The Update That Was Re-Signed | 1 | Incident Responder | 18 min |
| [LAB-030](labs/domain-1-general-concepts.md#lab-030) | Cipher Suite Audit: Weak Crypto on the Mail Gateway | 1 | Incident Responder | 10 min |
| [LAB-031](labs/domain-2-threats.md#lab-031) | Recon: Unregistered TELNET Service at Northwind Health | 2 | Beginner | 10 min |
| [LAB-032](labs/domain-2-threats.md#lab-032) | Recon: Unregistered FTP Service at Contoso Logistics | 2 | Beginner | 13 min |
| [LAB-033](labs/domain-2-threats.md#lab-033) | Recon: Unregistered HTTP Service at Fabrikam Bank | 2 | Beginner | 16 min |
| [LAB-034](labs/domain-2-threats.md#lab-034) | Recon: Unregistered MICROSOFT-DS Service at Tailspin Toys | 2 | Intermediate | 10 min |
| [LAB-035](labs/domain-2-threats.md#lab-035) | Recon: Unregistered LDAP Service at Adatum Energy | 2 | Intermediate | 13 min |
| [LAB-036](labs/domain-2-threats.md#lab-036) | Recon: Unregistered MS-WBT-SERVER Service at Litware Labs | 2 | Intermediate | 16 min |
| [LAB-037](labs/domain-2-threats.md#lab-037) | Recon: Unregistered VNC Service at Proseware Insurance | 2 | Intermediate | 10 min |
| [LAB-038](labs/domain-2-threats.md#lab-038) | Recon: Unregistered MYSQL Service at Woodgrove Retail | 2 | Incident Responder | 13 min |
| [LAB-039](labs/domain-2-threats.md#lab-039) | Recon: Unregistered REDIS Service at Wide World Importers | 2 | Incident Responder | 16 min |
| [LAB-040](labs/domain-2-threats.md#lab-040) | Recon: Unregistered HTTP Service at Trey Research | 2 | Incident Responder | 10 min |
| [LAB-041](labs/domain-2-threats.md#lab-041) | Web Forensics: SQL injection at Tailspin Toys | 2 | Beginner | 12 min |
| [LAB-042](labs/domain-2-threats.md#lab-042) | Web Forensics: SQL injection at Woodgrove Retail | 2 | Beginner | 15 min |
| [LAB-043](labs/domain-2-threats.md#lab-043) | Web Forensics: Reflected XSS at Litware Labs | 2 | Beginner | 18 min |
| [LAB-044](labs/domain-2-threats.md#lab-044) | Web Forensics: Directory traversal at Contoso Logistics | 2 | Intermediate | 12 min |
| [LAB-045](labs/domain-2-threats.md#lab-045) | Web Forensics: Command injection at Adatum Energy | 2 | Intermediate | 15 min |
| [LAB-046](labs/domain-2-threats.md#lab-046) | Web Forensics: SSRF at Wide World Importers | 2 | Intermediate | 18 min |
| [LAB-047](labs/domain-2-threats.md#lab-047) | Web Forensics: Web shell at Proseware Insurance | 2 | Intermediate | 12 min |
| [LAB-048](labs/domain-2-threats.md#lab-048) | Web Forensics: Directory enumeration at Fabrikam Bank | 2 | Incident Responder | 15 min |
| [LAB-049](labs/domain-2-threats.md#lab-049) | Web Forensics: LFI at Trey Research | 2 | Incident Responder | 18 min |
| [LAB-050](labs/domain-2-threats.md#lab-050) | Web Forensics: Stored XSS at Northwind Health | 2 | Incident Responder | 12 min |
| [LAB-051](labs/domain-2-threats.md#lab-051) | Phishing Triage: BEC wire-transfer request at Fabrikam Bank | 2 | Beginner | 10 min |
| [LAB-052](labs/domain-2-threats.md#lab-052) | Phishing Triage: Vendor invoice redirection at Contoso Logistics | 2 | Beginner | 13 min |
| [LAB-053](labs/domain-2-threats.md#lab-053) | Phishing Triage: Credential harvesting at Northwind Health | 2 | Beginner | 16 min |
| [LAB-054](labs/domain-2-threats.md#lab-054) | Phishing Triage: Payroll diversion at Woodgrove Retail | 2 | Intermediate | 10 min |
| [LAB-055](labs/domain-2-threats.md#lab-055) | Phishing Triage: Fake file-share notification at Litware Labs | 2 | Intermediate | 13 min |
| [LAB-056](labs/domain-2-threats.md#lab-056) | Phishing Triage: MFA fatigue / credential harvesting at Adatum Energy | 2 | Intermediate | 16 min |
| [LAB-057](labs/domain-2-threats.md#lab-057) | Phishing Triage: Gift-card BEC with spoofed From at Tailspin Toys | 2 | Intermediate | 10 min |
| [LAB-058](labs/domain-2-threats.md#lab-058) | Phishing Triage: Malicious attachment (HTML smuggling) at Proseware Insurance | 2 | Incident Responder | 13 min |
| [LAB-059](labs/domain-2-threats.md#lab-059) | Phishing Triage: Thread hijack from compromised vendor at Wide World Importers | 2 | Incident Responder | 16 min |
| [LAB-060](labs/domain-2-threats.md#lab-060) | Phishing Triage: DocuSign-style e-signature lure at Trey Research | 2 | Incident Responder | 10 min |
| [LAB-061](labs/domain-2-threats.md#lab-061) | Wireless Assessment: Evil twin (open) at Northwind Health | 2 | Beginner | 10 min |
| [LAB-062](labs/domain-2-threats.md#lab-062) | Wireless Assessment: Legacy WEP at Contoso Logistics | 2 | Beginner | 13 min |
| [LAB-063](labs/domain-2-threats.md#lab-063) | Wireless Assessment: WPS enabled at Fabrikam Bank | 2 | Beginner | 16 min |
| [LAB-064](labs/domain-2-threats.md#lab-064) | Wireless Assessment: Deauthentication flood at Tailspin Toys | 2 | Intermediate | 10 min |
| [LAB-065](labs/domain-2-threats.md#lab-065) | Wireless Assessment: Rogue AP on the LAN at Adatum Energy | 2 | Intermediate | 13 min |
| [LAB-066](labs/domain-2-threats.md#lab-066) | Wireless Assessment: WPA/TKIP downgrade at Litware Labs | 2 | Intermediate | 16 min |
| [LAB-067](labs/domain-2-threats.md#lab-067) | Wireless Assessment: Evil twin with captive portal at Proseware Insurance | 2 | Intermediate | 10 min |
| [LAB-068](labs/domain-2-threats.md#lab-068) | Wireless Assessment: Default-configured consumer AP at Woodgrove Retail | 2 | Incident Responder | 13 min |
| [LAB-069](labs/domain-2-threats.md#lab-069) | Wireless Assessment: KARMA / probe-response attack at Wide World Importers | 2 | Incident Responder | 16 min |
| [LAB-070](labs/domain-2-threats.md#lab-070) | Wireless Assessment: PMKID / weak PSK exposure at Trey Research | 2 | Incident Responder | 10 min |
| [LAB-071](labs/domain-3-architecture.md#lab-071) | Hardening: ehr-jump01 vs CIS Ubuntu 22.04 L1 | 3 | Beginner | 20 min |
| [LAB-072](labs/domain-3-architecture.md#lab-072) | Hardening: wms-app02 vs Internal Linux Baseline v4 | 3 | Beginner | 20 min |
| [LAB-073](labs/domain-3-architecture.md#lab-073) | Hardening: atm-gw01 vs PCI Hardening Standard | 3 | Beginner | 16 min |
| [LAB-074](labs/domain-3-architecture.md#lab-074) | Hardening: shop-web03 vs Web Tier Baseline | 3 | Intermediate | 20 min |
| [LAB-075](labs/domain-3-architecture.md#lab-075) | Hardening: hist-gw vs OT Linux Baseline | 3 | Intermediate | 20 min |
| [LAB-076](labs/domain-3-architecture.md#lab-076) | Hardening: ci-runner07 vs Build Infrastructure Standard | 3 | Intermediate | 20 min |
| [LAB-077](labs/domain-3-architecture.md#lab-077) | Hardening: claims-db02 vs Database Server Baseline | 3 | Intermediate | 20 min |
| [LAB-078](labs/domain-3-architecture.md#lab-078) | Hardening: pos-hub01 vs PCI DSS 4.0 Req. 2 | 3 | Incident Responder | 20 min |
| [LAB-079](labs/domain-3-architecture.md#lab-079) | Hardening: edi-gw vs Internet-Facing Host Standard | 3 | Incident Responder | 24 min |
| [LAB-080](labs/domain-3-architecture.md#lab-080) | Hardening: lims-web vs NIST 800-53 CM-7 Least Functionality | 3 | Incident Responder | 20 min |
| [LAB-081](labs/domain-3-architecture.md#lab-081) | Firewall Build: Default-Deny for the Mail relay | 3 | Beginner | 20 min |
| [LAB-082](labs/domain-3-architecture.md#lab-082) | Firewall Build: Default-Deny for the Internal DNS resolver | 3 | Beginner | 18 min |
| [LAB-083](labs/domain-3-architecture.md#lab-083) | Firewall Build: Default-Deny for the PostgreSQL database | 3 | Beginner | 16 min |
| [LAB-084](labs/domain-3-architecture.md#lab-084) | Firewall Build: Default-Deny for the Public web server | 3 | Intermediate | 18 min |
| [LAB-085](labs/domain-3-architecture.md#lab-085) | Firewall Build: Default-Deny for the WireGuard VPN gateway | 3 | Intermediate | 16 min |
| [LAB-086](labs/domain-3-architecture.md#lab-086) | Firewall Build: Default-Deny for the Domain controller | 3 | Intermediate | 20 min |
| [LAB-087](labs/domain-3-architecture.md#lab-087) | Firewall Build: Default-Deny for the Central log collector | 3 | Intermediate | 18 min |
| [LAB-088](labs/domain-3-architecture.md#lab-088) | Firewall Build: Default-Deny for the Internal NTP server | 3 | Incident Responder | 16 min |
| [LAB-089](labs/domain-3-architecture.md#lab-089) | Firewall Build: Default-Deny for the SMB file server | 3 | Incident Responder | 16 min |
| [LAB-090](labs/domain-3-architecture.md#lab-090) | Firewall Build: Default-Deny for the Monitored appliance (SNMPv3) | 3 | Incident Responder | 16 min |
| [LAB-091](labs/domain-3-architecture.md#lab-091) | Cloud Review: Public S3 Bucket with Patient Exports | 3 | Beginner | 12 min |
| [LAB-092](labs/domain-3-architecture.md#lab-092) | Cloud Review: SSH Open to the Internet in a Security Group | 3 | Beginner | 15 min |
| [LAB-093](labs/domain-3-architecture.md#lab-093) | Cloud Review: Root Account Without MFA | 3 | Beginner | 18 min |
| [LAB-094](labs/domain-3-architecture.md#lab-094) | Cloud Review: Over-Privileged CI User | 3 | Intermediate | 12 min |
| [LAB-095](labs/domain-3-architecture.md#lab-095) | Cloud Review: CloudTrail Logging Stopped | 3 | Intermediate | 15 min |
| [LAB-096](labs/domain-3-architecture.md#lab-096) | Cloud Review: Unencrypted EBS Volumes | 3 | Intermediate | 18 min |
| [LAB-097](labs/domain-3-architecture.md#lab-097) | Cloud Review: IMDSv1 Allowed on Web Instances | 3 | Intermediate | 12 min |
| [LAB-098](labs/domain-3-architecture.md#lab-098) | Cloud Review: Stale Access Keys | 3 | Incident Responder | 15 min |
| [LAB-099](labs/domain-3-architecture.md#lab-099) | Cloud Review: KMS Key Policy Allows Any Account | 3 | Incident Responder | 18 min |
| [LAB-100](labs/domain-3-architecture.md#lab-100) | Cloud Review: RDS Snapshot Shared Publicly | 3 | Incident Responder | 12 min |
| [LAB-101](labs/domain-4-operations.md#lab-101) | Brute Force against sftp01 (SSH) | 4 | Beginner | 12 min |
| [LAB-102](labs/domain-4-operations.md#lab-102) | Brute Force against portal01 (WEB) | 4 | Beginner | 15 min |
| [LAB-103](labs/domain-4-operations.md#lab-103) | Brute Force against TS-BRANCH03 (RDP) | 4 | Beginner | 18 min |
| [LAB-104](labs/domain-4-operations.md#lab-104) | Password Spray against git01 (SSH) | 4 | Intermediate | 12 min |
| [LAB-105](labs/domain-4-operations.md#lab-105) | Password Spray against owa (WEB) | 4 | Intermediate | 15 min |
| [LAB-106](labs/domain-4-operations.md#lab-106) | Brute Force against jump02 (SSH) | 4 | Intermediate | 18 min |
| [LAB-107](labs/domain-4-operations.md#lab-107) | Password Spray against RDS-CLAIMS (RDP) | 4 | Intermediate | 12 min |
| [LAB-108](labs/domain-4-operations.md#lab-108) | Brute Force against vpn-portal (WEB) | 4 | Incident Responder | 15 min |
| [LAB-109](labs/domain-4-operations.md#lab-109) | Password Spray against edi-sftp (SSH) | 4 | Incident Responder | 18 min |
| [LAB-110](labs/domain-4-operations.md#lab-110) | Brute Force against TS-LAB (RDP) | 4 | Incident Responder | 12 min |
| [LAB-111](labs/domain-4-operations.md#lab-111) | Beacon Hunt: dbus-daemon-x on pacs-02 | 4 | Beginner | 14 min |
| [LAB-112](labs/domain-4-operations.md#lab-112) | Beacon Hunt: kthreadd2 on wms-01 | 4 | Beginner | 18 min |
| [LAB-113](labs/domain-4-operations.md#lab-113) | Beacon Hunt: systemd-resolve on swift-gw | 4 | Beginner | 22 min |
| [LAB-114](labs/domain-4-operations.md#lab-114) | Beacon Hunt: php-fpm7 on shop-web02 | 4 | Intermediate | 14 min |
| [LAB-115](labs/domain-4-operations.md#lab-115) | Beacon Hunt: crond-update on hist-01 | 4 | Intermediate | 18 min |
| [LAB-116](labs/domain-4-operations.md#lab-116) | Beacon Hunt: node-agent on build-02 | 4 | Intermediate | 22 min |
| [LAB-117](labs/domain-4-operations.md#lab-117) | Beacon Hunt: java-update on claims-app | 4 | Intermediate | 14 min |
| [LAB-118](labs/domain-4-operations.md#lab-118) | Beacon Hunt: mysqld_helper on pos-db | 4 | Incident Responder | 18 min |
| [LAB-119](labs/domain-4-operations.md#lab-119) | Beacon Hunt: sshd-keygen on edi-gw | 4 | Incident Responder | 22 min |
| [LAB-120](labs/domain-4-operations.md#lab-120) | Beacon Hunt: python3.11-ext on lims-app | 4 | Incident Responder | 14 min |
| [LAB-121](labs/domain-4-operations.md#lab-121) | LOLBin Alert: bitsadmin on NW-RN-042 | 4 | Beginner | 12 min |
| [LAB-122](labs/domain-4-operations.md#lab-122) | LOLBin Alert: mshta on CL-DISP-07 | 4 | Beginner | 15 min |
| [LAB-123](labs/domain-4-operations.md#lab-123) | LOLBin Alert: regsvr32 on FB-TELLER-11 | 4 | Beginner | 18 min |
| [LAB-124](labs/domain-4-operations.md#lab-124) | LOLBin Alert: rundll32 on TT-MKT-03 | 4 | Intermediate | 12 min |
| [LAB-125](labs/domain-4-operations.md#lab-125) | LOLBin Alert: powershell on AE-ENG-21 | 4 | Intermediate | 15 min |
| [LAB-126](labs/domain-4-operations.md#lab-126) | LOLBin Alert: msiexec on LW-DEV-88 | 4 | Intermediate | 18 min |
| [LAB-127](labs/domain-4-operations.md#lab-127) | LOLBin Alert: wmic on PI-ADJ-15 | 4 | Intermediate | 12 min |
| [LAB-128](labs/domain-4-operations.md#lab-128) | LOLBin Alert: certutil on WG-MGR-02 | 4 | Incident Responder | 15 min |
| [LAB-129](labs/domain-4-operations.md#lab-129) | LOLBin Alert: installutil on WWI-FIN-04 | 4 | Incident Responder | 18 min |
| [LAB-130](labs/domain-4-operations.md#lab-130) | LOLBin Alert: schtasks on TR-SCI-33 | 4 | Incident Responder | 12 min |
| [LAB-131](labs/domain-4-operations.md#lab-131) | DNS Tunneling: Exfil via cdn-telemetry.net | 4 | Beginner | 12 min |
| [LAB-132](labs/domain-4-operations.md#lab-132) | DNS Tunneling: Exfil via updates-ms.org | 4 | Beginner | 15 min |
| [LAB-133](labs/domain-4-operations.md#lab-133) | DNS Tunneling: Exfil via fbk-analytics.com | 4 | Beginner | 18 min |
| [LAB-134](labs/domain-4-operations.md#lab-134) | DNS Tunneling: Exfil via img-cache.io | 4 | Intermediate | 12 min |
| [LAB-135](labs/domain-4-operations.md#lab-135) | DNS Tunneling: Exfil via grid-status.info | 4 | Intermediate | 15 min |
| [LAB-136](labs/domain-4-operations.md#lab-136) | DNS Tunneling: Exfil via pkg-mirror.dev | 4 | Intermediate | 18 min |
| [LAB-137](labs/domain-4-operations.md#lab-137) | DNS Tunneling: Exfil via claimscheck.net | 4 | Intermediate | 12 min |
| [LAB-138](labs/domain-4-operations.md#lab-138) | DNS Tunneling: Exfil via pos-metrics.xyz | 4 | Incident Responder | 15 min |
| [LAB-139](labs/domain-4-operations.md#lab-139) | DNS Tunneling: Exfil via ship-track.top | 4 | Incident Responder | 18 min |
| [LAB-140](labs/domain-4-operations.md#lab-140) | DNS Tunneling: Exfil via genome-sync.org | 4 | Incident Responder | 12 min |
| [LAB-141](labs/domain-4-operations.md#lab-141) | Event Log Hunt: Pass-the-hash at Northwind Health | 4 | Beginner | 12 min |
| [LAB-142](labs/domain-4-operations.md#lab-142) | Event Log Hunt: PsExec remote service execution at Contoso Logistics | 4 | Beginner | 16 min |
| [LAB-143](labs/domain-4-operations.md#lab-143) | Event Log Hunt: RDP lateral movement at Fabrikam Bank | 4 | Beginner | 20 min |
| [LAB-144](labs/domain-4-operations.md#lab-144) | Event Log Hunt: WMI remote execution at Tailspin Toys | 4 | Intermediate | 12 min |
| [LAB-145](labs/domain-4-operations.md#lab-145) | Event Log Hunt: Kerberoasting at Adatum Energy | 4 | Intermediate | 16 min |
| [LAB-146](labs/domain-4-operations.md#lab-146) | Event Log Hunt: AS-REP roasting at Litware Labs | 4 | Intermediate | 20 min |
| [LAB-147](labs/domain-4-operations.md#lab-147) | Event Log Hunt: DCSync at Proseware Insurance | 4 | Intermediate | 12 min |
| [LAB-148](labs/domain-4-operations.md#lab-148) | Event Log Hunt: Remote scheduled task at Woodgrove Retail | 4 | Incident Responder | 16 min |
| [LAB-149](labs/domain-4-operations.md#lab-149) | Event Log Hunt: Password spraying against the DC at Wide World Importers | 4 | Incident Responder | 20 min |
| [LAB-150](labs/domain-4-operations.md#lab-150) | Event Log Hunt: Golden ticket at Trey Research | 4 | Incident Responder | 12 min |
| [LAB-151](labs/domain-4-operations.md#lab-151) | Vuln Triage: Prioritize Northwind Health's Critical Findings | 4 | Beginner | 12 min |
| [LAB-152](labs/domain-4-operations.md#lab-152) | Vuln Triage: Prioritize Contoso Logistics's Critical Findings | 4 | Beginner | 15 min |
| [LAB-153](labs/domain-4-operations.md#lab-153) | Vuln Triage: Prioritize Fabrikam Bank's Critical Findings | 4 | Beginner | 18 min |
| [LAB-154](labs/domain-4-operations.md#lab-154) | Vuln Triage: Prioritize Tailspin Toys's Critical Findings | 4 | Intermediate | 12 min |
| [LAB-155](labs/domain-4-operations.md#lab-155) | Vuln Triage: Prioritize Adatum Energy's Critical Findings | 4 | Intermediate | 15 min |
| [LAB-156](labs/domain-4-operations.md#lab-156) | Vuln Triage: Prioritize Litware Labs's Critical Findings | 4 | Intermediate | 18 min |
| [LAB-157](labs/domain-4-operations.md#lab-157) | Vuln Triage: Prioritize Proseware Insurance's Critical Findings | 4 | Intermediate | 12 min |
| [LAB-158](labs/domain-4-operations.md#lab-158) | Vuln Triage: Prioritize Woodgrove Retail's Critical Findings | 4 | Incident Responder | 15 min |
| [LAB-159](labs/domain-4-operations.md#lab-159) | Vuln Triage: Prioritize Wide World Importers's Critical Findings | 4 | Incident Responder | 18 min |
| [LAB-160](labs/domain-4-operations.md#lab-160) | Vuln Triage: Prioritize Trey Research's Critical Findings | 4 | Incident Responder | 12 min |
| [LAB-161](labs/domain-5-program-management.md#lab-161) | Risk Analysis: Ransomware outage vs EHR platform | 5 | Beginner | 10 min |
| [LAB-162](labs/domain-5-program-management.md#lab-162) | Risk Analysis: Laptop theft vs driver laptops (per device incl. data) | 5 | Beginner | 13 min |
| [LAB-163](labs/domain-5-program-management.md#lab-163) | Risk Analysis: Card skimming vs ATM cash + card replacement exposure | 5 | Beginner | 16 min |
| [LAB-164](labs/domain-5-program-management.md#lab-164) | Risk Analysis: DDoS vs web store revenue (per outage) | 5 | Intermediate | 10 min |
| [LAB-165](labs/domain-5-program-management.md#lab-165) | Risk Analysis: Flood vs riverside substation | 5 | Intermediate | 13 min |
| [LAB-166](labs/domain-5-program-management.md#lab-166) | Risk Analysis: Insider leak vs proprietary source code | 5 | Intermediate | 16 min |
| [LAB-167](labs/domain-5-program-management.md#lab-167) | Risk Analysis: Fraudulent claims vs claims payout budget (per fraud wave) | 5 | Intermediate | 10 min |
| [LAB-168](labs/domain-5-program-management.md#lab-168) | Risk Analysis: Payment card breach vs cardholder data environment | 5 | Incident Responder | 13 min |
| [LAB-169](labs/domain-5-program-management.md#lab-169) | Risk Analysis: Exploitation of unsupported OS vs legacy EDI server | 5 | Incident Responder | 16 min |
| [LAB-170](labs/domain-5-program-management.md#lab-170) | Risk Analysis: IoT sensor tampering vs biobank freezer samples | 5 | Incident Responder | 10 min |
| [LAB-171](labs/domain-5-program-management.md#lab-171) | Breach Response: GDPR Art. 33 clock at Northwind Health (EU clinics) | 5 | Beginner | 14 min |
| [LAB-172](labs/domain-5-program-management.md#lab-172) | Breach Response: HIPAA Breach Notification Rule clock at Northwind Health (US hospitals) | 5 | Beginner | 17 min |
| [LAB-173](labs/domain-5-program-management.md#lab-173) | Breach Response: SEC Form 8-K Item 1.05 clock at Fabrikam Bank (US-listed) | 5 | Beginner | 20 min |
| [LAB-174](labs/domain-5-program-management.md#lab-174) | Breach Response: NYDFS 23 NYCRR 500.17 clock at Tailspin Toys (NY-licensed lender arm) | 5 | Intermediate | 14 min |
| [LAB-175](labs/domain-5-program-management.md#lab-175) | Breach Response: CERT-In Directions (2022) clock at Adatum Energy (India operations) | 5 | Intermediate | 17 min |
| [LAB-176](labs/domain-5-program-management.md#lab-176) | Breach Response: Australian NDB scheme clock at Litware Labs (Australia) | 5 | Intermediate | 20 min |
| [LAB-177](labs/domain-5-program-management.md#lab-177) | Breach Response: UK GDPR Art. 33 clock at Proseware Insurance (UK) | 5 | Intermediate | 14 min |
| [LAB-178](labs/domain-5-program-management.md#lab-178) | Breach Response: Singapore PDPA clock at Woodgrove Retail (Singapore) | 5 | Incident Responder | 17 min |
| [LAB-179](labs/domain-5-program-management.md#lab-179) | Breach Response: LGPD (ANPD Resolution 15/2024) clock at Wide World Importers (Brazil) | 5 | Incident Responder | 20 min |
| [LAB-180](labs/domain-5-program-management.md#lab-180) | Breach Response: HIPAA Breach Notification Rule clock at Trey Research (US research hospital) | 5 | Incident Responder | 14 min |
| [LAB-181](labs/domain-5-program-management.md#lab-181) | Access Recertification: Leavers & Privilege Creep at Northwind Health | 5 | Beginner | 12 min |
| [LAB-182](labs/domain-5-program-management.md#lab-182) | Access Recertification: Leavers & Privilege Creep at Contoso Logistics | 5 | Beginner | 15 min |
| [LAB-183](labs/domain-5-program-management.md#lab-183) | Access Recertification: Leavers & Privilege Creep at Fabrikam Bank | 5 | Beginner | 18 min |
| [LAB-184](labs/domain-5-program-management.md#lab-184) | Access Recertification: Leavers & Privilege Creep at Tailspin Toys | 5 | Intermediate | 12 min |
| [LAB-185](labs/domain-5-program-management.md#lab-185) | Access Recertification: Leavers & Privilege Creep at Adatum Energy | 5 | Intermediate | 15 min |
| [LAB-186](labs/domain-5-program-management.md#lab-186) | Access Recertification: Leavers & Privilege Creep at Litware Labs | 5 | Intermediate | 18 min |
| [LAB-187](labs/domain-5-program-management.md#lab-187) | Access Recertification: Leavers & Privilege Creep at Proseware Insurance | 5 | Intermediate | 12 min |
| [LAB-188](labs/domain-5-program-management.md#lab-188) | Access Recertification: Leavers & Privilege Creep at Woodgrove Retail | 5 | Incident Responder | 15 min |
| [LAB-189](labs/domain-5-program-management.md#lab-189) | Access Recertification: Leavers & Privilege Creep at Wide World Importers | 5 | Incident Responder | 18 min |
| [LAB-190](labs/domain-5-program-management.md#lab-190) | Access Recertification: Leavers & Privilege Creep at Trey Research | 5 | Incident Responder | 12 min |
| [LAB-191](labs/domain-5-program-management.md#lab-191) | Continuity Check: RPO/RTO for the EHR database (Northwind Health) | 5 | Beginner | 10 min |
| [LAB-192](labs/domain-5-program-management.md#lab-192) | Continuity Check: RPO/RTO for the warehouse management (Contoso Logistics) | 5 | Beginner | 13 min |
| [LAB-193](labs/domain-5-program-management.md#lab-193) | Continuity Check: RPO/RTO for the core banking ledger (Fabrikam Bank) | 5 | Beginner | 16 min |
| [LAB-194](labs/domain-5-program-management.md#lab-194) | Continuity Check: RPO/RTO for the web store catalog (Tailspin Toys) | 5 | Intermediate | 10 min |
| [LAB-195](labs/domain-5-program-management.md#lab-195) | Continuity Check: RPO/RTO for the SCADA historian (Adatum Energy) | 5 | Intermediate | 13 min |
| [LAB-196](labs/domain-5-program-management.md#lab-196) | Continuity Check: RPO/RTO for the Git + CI artifacts (Litware Labs) | 5 | Intermediate | 16 min |
| [LAB-197](labs/domain-5-program-management.md#lab-197) | Continuity Check: RPO/RTO for the claims platform (Proseware Insurance) | 5 | Intermediate | 10 min |
| [LAB-198](labs/domain-5-program-management.md#lab-198) | Continuity Check: RPO/RTO for the POS back office (Woodgrove Retail) | 5 | Incident Responder | 13 min |
| [LAB-199](labs/domain-5-program-management.md#lab-199) | Continuity Check: RPO/RTO for the EDI gateway (Wide World Importers) | 5 | Incident Responder | 16 min |
| [LAB-200](labs/domain-5-program-management.md#lab-200) | Continuity Check: RPO/RTO for the LIMS (Trey Research) | 5 | Incident Responder | 10 min |
