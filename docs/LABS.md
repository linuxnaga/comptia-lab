# Lab Guide

This guide documents the 10 labs that ship with SecOps Academy. Each lab entry covers the scenario, the SY0-701 domain it maps to, the objectives, the evidence files, the tools it simulates and a full solution walkthrough.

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

### Built-in terminal commands (every lab)

| Command | Purpose |
|---|---|
| `help`, `objectives`, `hint`, `history`, `clear` | Session helpers |
| `submit <answer>` | Answer a submit objective |
| `ls` / `dir`, `cat` / `type`, `head`, `tail` | Read evidence files |
| `grep [-i -v -c -n -o -w -E]`, `egrep`, `findstr [/i /v /n /c:]` | Search |
| `wc`, `sort [-n -r -u]`, `uniq [-c -d -u]`, `awk '{print $N}'`, `cut -d -f` | Text processing, chained with `|` |
| `iptables -L/-S/-A/-I/-D/-P/-F` | Stateful host-firewall simulator, kept per lab |
| `calc <expr>` | Calculator (risk maths) |

Each lab also simulates its own scenario tools (nmap, openssl, tcpdump, netstat, certutil, dd and so on) with realistic output.

## Lab index

| ID | Title | Domain | Difficulty | Est. |
|---|---|---|---|---|
| [LAB-001](#lab-001) | Recon: The Unregistered HMI on the Factory Floor | 2.0 Threats, Vulnerabilities, and Mitigations | Beginner | 12 min |
| [LAB-002](#lab-002) | SSH Brute Force: Who Got In? | 4.0 Security Operations | Intermediate | 15 min |
| [LAB-003](#lab-003) | PKI Triage: The Certificate That Fails the Audit | 1.0 General Security Concepts | Beginner | 12 min |
| [LAB-004](#lab-004) | Hardening a Linux Jump Box | 3.0 Security Architecture | Intermediate | 18 min |
| [LAB-005](#lab-005) | Beacon Hunt: C2 Traffic from a Finance Server | 4.0 Security Operations | Incident Responder | 22 min |
| [LAB-006](#lab-006) | Web Log Forensics: Injection on the Storefront | 2.0 Threats, Vulnerabilities, and Mitigations | Intermediate | 16 min |
| [LAB-007](#lab-007) | LOLBin Alert: certutil Pulled a Payload | 4.0 Security Operations | Intermediate | 15 min |
| [LAB-008](#lab-008) | Perimeter Policy: Build a Default-Deny Host Firewall | 3.0 Security Architecture | Intermediate | 18 min |
| [LAB-009](#lab-009) | Risk Register: Quantify the Ransomware Exposure | 5.0 Security Program Management and Oversight | Beginner | 14 min |
| [LAB-010](#lab-010) | Breach Response: Evidence Integrity & Regulatory Clock | 5.0 Security Program Management and Oversight | Incident Responder | 22 min |

Coverage: D1: 1 · D2: 2 · D3: 2 · D4: 3 · D5: 2

---

## LAB-001

### Recon: The Unregistered HMI on the Factory Floor

- **Domain:** 2.0 Threats, Vulnerabilities, and Mitigations
- **Difficulty:** Beginner · ~12 min
- **Skills/tools:** nmap, discovery, insecure protocols, OT/ICS
- **Prompt:** `analyst@kali:~$`

**Scenario.** Change Advisory Board minutes mention a new Human-Machine Interface (HMI) was installed on the OT segment 10.10.20.0/24 last weekend, but nobody filed an asset record. You hold a signed Rules of Engagement for an authorized discovery scan. Find the unregistered device, fingerprint its services, and identify the cleartext remote administration protocol it exposes so engineering can harden it before the next audit.

**Topology**

```text
              [ Corp LAN 10.10.0.0/16 ]
                        |
                 +--------------+
                 |  fw-ot-01    |  (allows your scanner VLAN)
                 +------+-------+
                        |
      ===========  OT VLAN 10.10.20.0/24  ===========
        |           |          |          |          |
     .1 gw      .10 PLC-A  .11 PLC-B  .12 SCADA   .30 historian
                                                      |
                                    ??? new HMI (not in assets.txt)
```

**Artifact: RoE excerpt**

```text
Scope: 10.10.20.0/24 only. Permitted: ICMP/ARP discovery, TCP connect & version scans, banner grabbing.
Prohibited: exploitation, credential attacks, write operations to PLC registers.
Window: 2026-12-02 13:00-17:00 UTC. Contact: ot-eng@corp.local
```

**Evidence files:** `assets.txt`, `roe.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Perform host discovery (ping sweep) across 10.10.20.0/24. | Command |
| 2 | Compare against assets.txt and run a service/version scan on the unregistered host. | Command |
| 3 | Submit the TCP port of the cleartext remote-administration shell (submit <port>). | Submit |
| 4 | Banner-grab that service to confirm the device identity without logging in. | Command |
| 5 | Choose the correct remediation in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. Host discovery without port scanning is nmap -sn <subnet>.
2. The host that is up but missing from assets.txt is 10.10.20.47. Try: nmap -sV 10.10.20.47
3. Telnet sends credentials in cleartext. Its well-known port is 23 → submit 23. Banner grab with: nc 10.10.20.47 23

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | What it shows |
|---|---|---|
| 1 | `nmap -sn 10.10.20.0/24` | Ping sweep: six hosts are up. |
| 2 | `cat assets.txt` | Five are registered; 10.10.20.47 is not. |
| 3 | `nmap -sV 10.10.20.47` | FTP 21, Telnet 23, HTTP 80, Modbus 502, unauthenticated VNC 5900. |
| 4 | `submit 23` | Telnet is the cleartext remote-admin shell. |
| 5 | `nc 10.10.20.47 23` | Banner confirms a Siemens HMI with factory-default credentials. |
| 6 | `Remediation r1 → B` | Disable Telnet/FTP/VNC, use SSH/SFTP, change creds, register asset, ACL. |

**Remediation r1:** The HMI exposes Telnet (default creds), FTP, and unauthenticated VNC. What is the BEST first remediation that engineering can apply today?

Answer: **B. Disable Telnet/FTP/VNC, enforce SSH/SFTP with changed credentials, register the asset and restrict access with an OT firewall ACL**

Cleartext protocols (Telnet 23, FTP 21) and unauthenticated VNC are attack surface on an embedded device. Disable unnecessary services, replace them with encrypted alternatives (SSH 22/SFTP), change default credentials, add it to the asset inventory, and enforce segmentation with ACLs. Moving OT onto the corporate LAN breaks segmentation; obscurity (renaming) is not a control; AV is often unsupported on embedded HMIs.

</details>

**Debrief.** You performed scoped discovery (nmap -sn), detected asset drift against the inventory, fingerprinted services (nmap -sV), and verified a cleartext admin channel by banner grabbing. Security+ ties this to: secure protocols (SSH over Telnet, SFTP over FTP), default credentials, unnecessary open ports, asset management, and OT/ICS segmentation.

---

## LAB-002

### SSH Brute Force: Who Got In?

- **Domain:** 4.0 Security Operations
- **Difficulty:** Intermediate · ~15 min
- **Skills/tools:** grep, auth.log, iptables, brute force
- **Prompt:** `root@bastion01:/var/log#`

**Scenario.** The SIEM raised "Excessive SSH authentication failures" for the internet-facing bastion host bastion01 at 02:15 UTC. You are on shift. Determine the volume of failures, identify the source, decide whether any login succeeded, and contain the source at the host firewall while the change request for the perimeter is approved.

**Topology**

```text
   Internet ---> [ edge-fw ] --- tcp/22 NAT ---> bastion01 (10.0.5.10)
                                                   |
                                       internal admin VLAN 10.0.5.0/24
                                       (opsadmin works from 10.0.5.20)
```

**Artifact: SIEM alert #44817**

```text
Rule: SSH_BRUTE_FORCE (>20 failures / 5 min / src)
Host: bastion01  Severity: High
First seen: 2026-12-01 02:14:41 UTC
Evidence file staged: /var/log/auth.log
```

**Evidence files:** `auth.log`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Count failed password attempts in auth.log (grep -c or grep | wc -l). | Command |
| 2 | Submit the source IP responsible for the brute-force campaign. | Submit |
| 3 | Determine whether a login succeeded and submit the compromised username. | Submit |
| 4 | Contain: block the attacker at the host firewall with iptables, then list the rules. | Command |
| 5 | Pick the best long-term control in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. Built-in tools work on staged files: grep -c "Failed password" auth.log
2. Find the noisy source: grep "Failed password" auth.log \| awk '{print $(NF-3)}' \| sort \| uniq -c   — or just read the lines.
3. grep Accepted auth.log reveals deploy logged in from 203.0.113.77. Contain with: iptables -I INPUT -s 203.0.113.77 -j DROP

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | What it shows |
|---|---|---|
| 1 | `grep -c "Failed password" auth.log` | Counts failed attempts. |
| 2 | `grep "Failed password" auth.log \| awk '{print $(NF-3)}' \| sort \| uniq -c` | Groups failures by source IP: 203.0.113.77 dominates. |
| 3 | `submit 203.0.113.77` |  |
| 4 | `grep Accepted auth.log` | deploy logged in from 203.0.113.77 at 02:15:09. |
| 5 | `submit deploy` |  |
| 6 | `iptables -I INPUT -s 203.0.113.77 -j DROP` | Host-level containment. |
| 7 | `iptables -L -n` | Verify the rule. |
| 8 | `Remediation r1 → B` | Keys + MFA, fail2ban, least-privilege sudo, rotate creds. |

**Remediation r1:** The deploy account was compromised by password guessing and immediately read /etc/shadow. Which long-term control set BEST prevents a repeat?

Answer: **B. Disable password authentication (key-based + MFA), rate-limit with fail2ban, restrict sudo, and rotate all credentials exposed in /etc/shadow**

Root cause is password-based auth on an internet-facing host. Key-based auth with MFA removes the guessable secret; fail2ban adds rate limiting; least-privilege sudo limits blast radius; and because /etc/shadow was read, every hash on the host must be treated as compromised and rotated. Port changes are obscurity, raising thresholds reduces detection, and huge geo/range blocks are brittle and do not address the root cause.

</details>

**Debrief.** Brute force → successful authentication → privilege use (sudo cat /etc/shadow) is a classic credential attack chain. You quantified it with grep/wc, attributed it, confirmed impact (Accepted password + last), and contained at the host firewall. Exam tie-ins: account lockout & rate limiting, MFA, password spraying vs brute force, indicators in authentication logs, containment phase of IR.

---

## LAB-003

### PKI Triage: The Certificate That Fails the Audit

- **Domain:** 1.0 General Security Concepts
- **Difficulty:** Beginner · ~12 min
- **Skills/tools:** openssl, PKI, X.509, hashing
- **Prompt:** `analyst@pki-ws:~/certs$`

**Scenario.** An external PCI ASV scan flagged portal.corp.local with "Weak certificate signature / insufficient key length". The web team copied the deployed certificate (web01.crt) and the CA bundle (chain.pem) to your workstation. Inspect the certificate, document every weakness, and generate a compliant replacement key and CSR for the internal CA.

**Topology**

```text
  Browser ──TLS──> [ LB vip portal.corp.local:443 ] ──> web01 (nginx)
                           presents: web01.crt
  Internal CA hierarchy:  CorpRootCA (offline) ─> CorpIssuingCA-02 (online)
```

**Evidence files:** `web01.crt`, `chain.pem`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Decode web01.crt in human-readable form with openssl. | Command |
| 2 | Submit the hashing algorithm used in the signature that makes it non-compliant. | Submit |
| 3 | Submit the RSA public key length in bits. | Submit |
| 4 | Generate a replacement private key and CSR (RSA >= 2048 or EC) with openssl req. | Command |
| 5 | Answer the revocation question in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. openssl x509 -in web01.crt -noout -text prints every field.
2. Look at "Signature Algorithm" and "Public-Key". SHA-1 is deprecated for signatures; RSA keys must be at least 2048 bits.
3. openssl req -new -newkey rsa:3072 -nodes -keyout portal.key -out portal.csr -sha256

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | What it shows |
|---|---|---|
| 1 | `openssl x509 -in web01.crt -noout -text` | Shows sha1WithRSAEncryption and a 1024-bit key. |
| 2 | `submit sha1` |  |
| 3 | `submit 1024` |  |
| 4 | `openssl req -new -newkey rsa:3072 -nodes -keyout portal.key -out portal.csr -sha256` | Compliant key + CSR. |
| 5 | `Remediation r1 → B` | OCSP with stapling. |

**Remediation r1:** Once the new certificate is installed, the old one must be revoked. Clients should learn its status in near real time without downloading a large list. Which mechanism do you configure?

Answer: **B. OCSP with OCSP stapling on the web server**

OCSP returns the status of a single certificate on demand, and OCSP stapling lets the server attach a signed, time-stamped OCSP response to the TLS handshake, improving privacy and performance. CRLs are periodically published lists (latency + size). Pinning restricts which certs are accepted but is not a revocation mechanism. Key escrow stores keys with a third party for recovery.

</details>

**Debrief.** You decoded an X.509 certificate, spotted a SHA-1 signature and 1024-bit RSA key (both below current baselines), produced a compliant CSR, and chose OCSP stapling for timely revocation. Exam tie-ins: PKI components (CA, RA, CSR, CRL, OCSP), key lengths, hashing collisions, certificate types (SAN, wildcard), and chain of trust.

---

## LAB-004

### Hardening a Linux Jump Box

- **Domain:** 3.0 Security Architecture
- **Difficulty:** Intermediate · ~18 min
- **Skills/tools:** chmod, find, SUID, sshd_config, hardening
- **Prompt:** `root@jump01:~#`

**Scenario.** jump01 is being onboarded to the new CIS Level 1 baseline. A pre-audit script returned three failures: sensitive file permissions, an unexpected SUID binary, and an insecure SSH daemon setting. Investigate each finding, fix it in place, and verify. Changes are pre-approved under CHG-20931.

**Topology**

```text
  Admins (10.0.99.0/24) ──ssh──> jump01 (10.0.1.5) ──ssh──> prod servers
  Baseline: CIS Ubuntu 22.04 L1   Change: CHG-20931 (approved)
```

**Artifact: Pre-audit output**

```text
[FAIL] 6.1.3 Ensure permissions on /etc/shadow are configured
[FAIL] 6.1.13 Audit SUID executables (unexpected entry)
[FAIL] 5.2.10 Ensure SSH root login is disabled
```

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Inspect the current permissions of /etc/shadow. | Command |
| 2 | Remove "other" read access from /etc/shadow (640 or 600). | Command |
| 3 | Enumerate all SUID executables on the filesystem. | Command |
| 4 | Submit the full path of the SUID binary that is not part of the OS baseline. | Submit |
| 5 | Strip the SUID bit from that binary (preserve the file as evidence). | Command |
| 6 | Disable SSH root login in sshd_config non-interactively (sed -i). | Command |
| 7 | Apply the SSH change by restarting the daemon. | Command |

**Hints (−15 XP each)**

1. ls -l /etc/shadow shows the mode string. "r--" in the last triplet means world-readable.
2. chmod 640 /etc/shadow ; then find / -perm -4000 -type f 2>/dev/null and compare with standard binaries.
3. chmod u-s /usr/local/bin/backup-helper ; sed -i 's/^PermitRootLogin yes/PermitRootLogin no/' /etc/ssh/sshd_config ; systemctl restart sshd

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | What it shows |
|---|---|---|
| 1 | `ls -l /etc/shadow` | -rw-r--r-- is world-readable. |
| 2 | `chmod 640 /etc/shadow` |  |
| 3 | `find / -perm -4000 -type f 2>/dev/null` | Lists SUID binaries. |
| 4 | `submit /usr/local/bin/backup-helper` | Not from any package; spawns bash -p. |
| 5 | `chmod u-s /usr/local/bin/backup-helper` | Remove SUID, keep file as evidence. |
| 6 | `sed -i 's/^PermitRootLogin yes/PermitRootLogin no/' /etc/ssh/sshd_config` |  |
| 7 | `systemctl restart sshd` |  |

</details>

**Debrief.** Least privilege at the filesystem level (640 on /etc/shadow), removal of unauthorized SUID binaries (a persistence/privilege escalation technique), and disabling direct root SSH are core hardening tasks. Exam tie-ins: secure baselines (CIS), configuration enforcement, change management, permission strings, and evidence preservation during triage.

---

## LAB-005

### Beacon Hunt: C2 Traffic from a Finance Server

- **Domain:** 4.0 Security Operations
- **Difficulty:** Incident Responder · ~22 min
- **Skills/tools:** netstat, ps, tcpdump, iptables, C2
- **Prompt:** `root@fin-app02:~#`

**Scenario.** NetFlow analytics flagged fin-app02 (10.0.8.23) for a long-lived outbound session to an IP on a threat-intel blocklist. EDR is not deployed on this legacy Linux server. You have a root shell and a 10-minute packet capture (beacon.pcap) taken by the network team. Identify the malicious process, characterize the beaconing, and contain egress without destroying volatile evidence.

**Topology**

```text
  fin-app02 (10.0.8.23) ──> core-sw ──> [ egress-fw ] ──> Internet
        |                                       ↑
   postgres, java app                    NetFlow sensor (alert source)
  Threat intel: 185.220.101.0/24 listed as C2 infrastructure (confidence: high)
```

**Artifact: NetFlow alert**

```text
src=10.0.8.23 dst=185.220.101.47 dport=4444 proto=TCP duration=03:41:12 bytes_out=81,920 pkts=2,211
Pattern: periodic small packets ≈ fixed interval
```

**Evidence files:** `ir-notes.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | List active network connections with owning processes. | Command |
| 2 | Submit the C2 server IP address. | Submit |
| 3 | Submit the full on-disk path of the malicious binary. | Submit |
| 4 | Read beacon.pcap and submit the beacon interval in seconds. | Submit |
| 5 | Contain: block egress to the C2 IP with an OUTPUT rule (do not kill the process yet). | Command |
| 6 | Choose the correct next IR step in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. netstat -antp (or ss -tunap) shows connections and PID/program names.
2. ps aux reveals the binary path for PID 2318. In the pcap, compare consecutive outbound timestamps.
3. Timestamps are 14:00:01, 14:01:01, 14:02:01 → 60 s. Contain with: iptables -A OUTPUT -d 185.220.101.47 -j DROP

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | What it shows |
|---|---|---|
| 1 | `netstat -antp` | PID 2318 (kworkerd) → 185.220.101.47:4444. |
| 2 | `ps aux \| grep kworkerd` | Binary path /tmp/.X11-unix/kworkerd. |
| 3 | `submit 185.220.101.47` |  |
| 4 | `submit /tmp/.X11-unix/kworkerd` |  |
| 5 | `tcpdump -nn -r beacon.pcap` | Outbound packets every 60 s. |
| 6 | `submit 60` |  |
| 7 | `iptables -A OUTPUT -d 185.220.101.47 -j DROP` | Contain egress without killing the process. |
| 8 | `Remediation r1 → B` | Capture memory first, then disk, with chain of custody. |

**Remediation r1:** Egress is blocked. According to the order of volatility, what should happen BEFORE eradication (killing the process and rebuilding the server)?

Answer: **B. Acquire a memory image (e.g., AVML/LiME) and hash it, then image the disk, documenting chain of custody**

Order of volatility: CPU registers/cache → RAM (processes, network state, decrypted keys) → swap → disk → logs/backups. The binary is already marked "(deleted)" in /proc, so the only full copy may be in memory. Capture RAM first, hash it, then image the disk, maintaining chain of custody. Rebooting, deleting, or restoring destroys evidence needed for scoping and lessons learned.

</details>

**Debrief.** You pivoted from a NetFlow alert to process attribution (netstat → ps → /proc), characterized fixed-interval beaconing (a C2 indicator), and contained at the network layer while preserving volatile evidence. Exam tie-ins: IoCs, C2/beaconing, order of volatility, containment vs eradication, chain of custody, and why you avoid "pulling the plug" prematurely.

---

## LAB-006

### Web Log Forensics: Injection on the Storefront

- **Domain:** 2.0 Threats, Vulnerabilities, and Mitigations
- **Difficulty:** Intermediate · ~16 min
- **Skills/tools:** grep, access.log, SQLi, XSS, WAF
- **Prompt:** `analyst@soc-ws:~/case-5521$`

**Scenario.** Customer support reports that product pages displayed a strange pop-up yesterday, and the DBA noticed an unusual spike of reads on the users table. You have the Apache access log for the storefront (access.log). Hunt for injection attacks, attribute them, determine the vulnerable parameter, and recommend the correct code-level fix.

**Topology**

```text
  Internet ──> [ CDN ] ──> [ LB ] ──> web-store01 (Apache + PHP) ──> mysql-01 (users, orders)
                              access.log staged at ~/case-5521/
```

**Evidence files:** `access.log`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Search access.log for SQL injection keywords (e.g., UNION, SELECT, ORDER BY) with grep. | Command |
| 2 | Submit the IP address of the SQL injection attacker. | Submit |
| 3 | Submit the automated tool identified from the User-Agent. | Submit |
| 4 | Submit the name of the vulnerable query-string parameter. | Submit |
| 5 | A second actor attacked search.php. Submit the attack type. | Submit |
| 6 | Choose the correct primary fix in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. grep -i "union" access.log — URL encoding turns spaces into %20 but keywords stay readable.
2. The SQLi lines all share the same source IP and a User-Agent that names the tool. The parameter is after "products.php?".
3. Answers: 198.51.100.23, sqlmap, id. The %3Cscript%3E payload in search.php is reflected Cross-Site Scripting (XSS).

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | What it shows |
|---|---|---|
| 1 | `grep -i "union" access.log` | UNION-based extraction from 198.51.100.23. |
| 2 | `submit 198.51.100.23` |  |
| 3 | `submit sqlmap` | From the User-Agent. |
| 4 | `submit id` | products.php?id= |
| 5 | `grep -i "script" access.log` | Reflected XSS from 192.0.2.88 in search.php. |
| 6 | `submit XSS` |  |
| 7 | `Remediation r1 → B` | Parameterized queries + allow-list validation. |

**Remediation r1:** The UNION-based dump of the users table returned 482 KB with HTTP 200. Which control MOST directly eliminates this vulnerability class in products.php?

Answer: **B. Rewrite the query using parameterized statements (prepared statements) with server-side input validation**

SQL injection occurs when untrusted input is concatenated into a query. Parameterized queries keep code and data separate so input can never change query structure; validation (allow-list id as integer) adds depth. A WAF and UA blocking are compensating controls that are easily bypassed (UA is attacker-controlled). Encryption at rest does not stop the application from reading and returning data. CAPTCHA does nothing for injection.

</details>

**Debrief.** You identified a full sqlmap kill chain (boolean tests → ORDER BY column enumeration → UNION extraction of credentials) and a separate reflected XSS cookie-theft attempt. Exam tie-ins: injection attacks, XSS, input validation, parameterized queries, WAF as compensating control, and HTTP status codes/response sizes as indicators of data exfiltration.

---

## LAB-007

### LOLBin Alert: certutil Pulled a Payload

- **Domain:** 4.0 Security Operations
- **Difficulty:** Intermediate · ~15 min
- **Skills/tools:** certutil, findstr, Sysmon, living off the land, Windows
- **Prompt:** `C:\IR\FIN-LT-114>`

**Scenario.** A Sysmon rule fired on workstation FIN-LT-114: certutil.exe made an outbound HTTP connection. Attackers abuse built-in "living off the land" binaries because they are signed by Microsoft. Review the exported Sysmon events, find out what launched certutil, hash the dropped file, and match it against the threat-intel feed.

**Topology**

```text
  FIN-LT-114 (10.20.3.114, user: j.ortiz) ──> proxy ──> Internet (45.137.21.9)
  Mail flow: O365 ──> Outlook ──> attachment "Invoice_Q4.docm"
```

**Artifact: Sysmon rule hit**

```text
RuleName: LOLBin_Certutil_Network
Image: C:\Windows\System32\certutil.exe
EventID: 3 (NetworkConnect)  DestinationIp: 45.137.21.9:80
```

**Evidence files:** `sysmon_events.txt`, `ioc_feed.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Search the Sysmon export for certutil activity (findstr or grep). | Command |
| 2 | Submit the Office process that ultimately spawned the download chain. | Submit |
| 3 | Hash the dropped file with certutil using SHA256. | Command |
| 4 | Match the hash against ioc_feed.txt and submit the malware family. | Submit |
| 5 | Submit the registry value name used for persistence. | Submit |
| 6 | Choose the correct immediate containment action in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. findstr /i certutil sysmon_events.txt   (grep works too)
2. Follow ParentImage upward: certutil ← cmd.exe ← ? . Then run: certutil -hashfile C:\Users\Public\svchost.exe SHA256
3. Parent is WINWORD.EXE (macro). The hash 9c1e7f... maps to AgentTesla in ioc_feed.txt. Persistence: Run key value "NetSvc".

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | What it shows |
|---|---|---|
| 1 | `findstr /i certutil sysmon_events.txt` | cmd.exe → certutil download chain. |
| 2 | `submit winword.exe` | ParentImage of cmd.exe is WINWORD.EXE (macro). |
| 3 | `certutil -hashfile C:\Users\Public\svchost.exe SHA256` | Hash 9c1e7f…d1e. |
| 4 | `findstr 9c1e7f ioc_feed.txt` | Maps to AgentTesla. |
| 5 | `submit AgentTesla` |  |
| 6 | `submit NetSvc` | Run-key value from Sysmon EventID 13. |
| 7 | `Remediation r1 → B` | EDR isolation, credential reset, IOC blocking. |

**Remediation r1:** AgentTesla is an info-stealer with an active outbound session from FIN-LT-114. What is the BEST immediate action?

Answer: **B. Network-isolate the endpoint via EDR, reset j.ortiz credentials from a clean device, and block 45.137.21.9 + the hash enterprise-wide**

Isolation stops exfiltration while preserving the host for forensics; info-stealers harvest credentials so the account must be reset from a known-clean machine; IOC blocking (IP + hash) protects the rest of the fleet. Deleting the file leaves persistence and stolen creds unaddressed. certutil is a core OS binary; instead restrict it via application control (WDAC/AppLocker) and attack surface reduction rules blocking Office child processes.

</details>

**Debrief.** Macro-enabled document → cmd → certutil -urlcache download → masquerading svchost.exe in a user-writable path → Run-key persistence. You used process lineage, hashing, and threat intel to attribute it. Exam tie-ins: LOLBins, masquerading, IoCs, file integrity hashing, application allow-listing, and EDR isolation.

---

## LAB-008

### Perimeter Policy: Build a Default-Deny Host Firewall

- **Domain:** 3.0 Security Architecture
- **Difficulty:** Intermediate · ~18 min
- **Skills/tools:** iptables, implicit deny, ACL, segmentation
- **Prompt:** `root@web-dmz01:~#`

**Scenario.** web-dmz01 was deployed with a wide-open host firewall (policy ACCEPT, no rules). Security Architecture requires a default-deny inbound policy: only HTTPS from anywhere, SSH only from the management subnet 10.0.99.0/24, loopback, and return traffic for established sessions. Build the ruleset in the right order so you do not lock yourself out, then set the default policy.

**Topology**

```text
  Internet ──443──> [ edge-fw ] ──> web-dmz01 (172.16.10.20)
  Mgmt VLAN 10.0.99.0/24 ──22──────────────^
  You are connected via SSH from 10.0.99.14 (do not cut your own session!)
```

**Artifact: Policy SEC-NET-07**

```text
Inbound: deny by default
Allow: tcp/443 any → web tier
Allow: tcp/22 from 10.0.99.0/24 only
Allow: loopback, ESTABLISHED/RELATED
All changes must be verified with iptables -L -n --line-numbers
```

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | List the current INPUT chain with line numbers. | Command |
| 2 | Allow ESTABLISHED,RELATED return traffic (state or conntrack match). | Command |
| 3 | Allow all traffic on the loopback interface. | Command |
| 4 | Allow inbound HTTPS (tcp/443) from anywhere. | Command |
| 5 | Allow SSH (tcp/22) only from 10.0.99.0/24. | Command |
| 6 | Set the INPUT chain default policy to DROP (implicit deny). | Command |
| 7 | Answer the rule-ordering question in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. iptables -L INPUT -n --line-numbers  shows rule order.
2. iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT ; iptables -A INPUT -i lo -j ACCEPT
3. iptables -A INPUT -p tcp --dport 443 -j ACCEPT ; iptables -A INPUT -p tcp -s 10.0.99.0/24 --dport 22 -j ACCEPT ; iptables -P INPUT DROP

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | What it shows |
|---|---|---|
| 1 | `iptables -L INPUT -n --line-numbers` | Empty chain, policy ACCEPT. |
| 2 | `iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT` |  |
| 3 | `iptables -A INPUT -i lo -j ACCEPT` |  |
| 4 | `iptables -A INPUT -p tcp --dport 443 -j ACCEPT` |  |
| 5 | `iptables -A INPUT -p tcp -s 10.0.99.0/24 --dport 22 -j ACCEPT` |  |
| 6 | `iptables -P INPUT DROP` | Only after the allow rules exist. |
| 7 | `Remediation r1 → B` | First match wins; avoid locking yourself out. |

**Remediation r1:** Why must the SSH allow rule for 10.0.99.0/24 exist BEFORE you run "iptables -P INPUT DROP" on a remote session?

Answer: **B. Rules are evaluated top-down, first match wins; with no matching allow rule your management session falls through to the DROP policy and you lock yourself out**

Firewall ACLs are processed in order and the first matching rule decides; traffic matching nothing hits the default policy (implicit deny). Adding ESTABLISHED/RELATED and the management SSH allow before flipping the policy keeps your session alive. A policy change does not flush rules, and SSH runs over TCP.

</details>

**Debrief.** You converted an allow-all host into a least-privilege, default-deny posture with explicit allow rules, connection tracking, and source-restricted management access. Exam tie-ins: implicit deny, ACL ordering (first match), stateful vs stateless filtering, screened subnets/DMZ, and secure management plane access.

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

| Step | Command / action | What it shows |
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

| Step | Command / action | What it shows |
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
