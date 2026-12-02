# Labs: 4.0 Security Operations

63 labs. Back to the [Lab Guide](../LABS.md).

> **Spoiler warning:** each lab ends with a full solution walkthrough.

- [LAB-002](#lab-002) SSH Brute Force: Who Got In? (Intermediate)
- [LAB-005](#lab-005) Beacon Hunt: C2 Traffic from a Finance Server (Incident Responder)
- [LAB-007](#lab-007) LOLBin Alert: certutil Pulled a Payload (Intermediate)
- [LAB-101](#lab-101) Brute Force against sftp01 (SSH) (Beginner)
- [LAB-102](#lab-102) Brute Force against portal01 (WEB) (Beginner)
- [LAB-103](#lab-103) Brute Force against TS-BRANCH03 (RDP) (Beginner)
- [LAB-104](#lab-104) Password Spray against git01 (SSH) (Intermediate)
- [LAB-105](#lab-105) Password Spray against owa (WEB) (Intermediate)
- [LAB-106](#lab-106) Brute Force against jump02 (SSH) (Intermediate)
- [LAB-107](#lab-107) Password Spray against RDS-CLAIMS (RDP) (Intermediate)
- [LAB-108](#lab-108) Brute Force against vpn-portal (WEB) (Incident Responder)
- [LAB-109](#lab-109) Password Spray against edi-sftp (SSH) (Incident Responder)
- [LAB-110](#lab-110) Brute Force against TS-LAB (RDP) (Incident Responder)
- [LAB-111](#lab-111) Beacon Hunt: dbus-daemon-x on pacs-02 (Beginner)
- [LAB-112](#lab-112) Beacon Hunt: kthreadd2 on wms-01 (Beginner)
- [LAB-113](#lab-113) Beacon Hunt: systemd-resolve on swift-gw (Beginner)
- [LAB-114](#lab-114) Beacon Hunt: php-fpm7 on shop-web02 (Intermediate)
- [LAB-115](#lab-115) Beacon Hunt: crond-update on hist-01 (Intermediate)
- [LAB-116](#lab-116) Beacon Hunt: node-agent on build-02 (Intermediate)
- [LAB-117](#lab-117) Beacon Hunt: java-update on claims-app (Intermediate)
- [LAB-118](#lab-118) Beacon Hunt: mysqld_helper on pos-db (Incident Responder)
- [LAB-119](#lab-119) Beacon Hunt: sshd-keygen on edi-gw (Incident Responder)
- [LAB-120](#lab-120) Beacon Hunt: python3.11-ext on lims-app (Incident Responder)
- [LAB-121](#lab-121) LOLBin Alert: bitsadmin on NW-RN-042 (Beginner)
- [LAB-122](#lab-122) LOLBin Alert: mshta on CL-DISP-07 (Beginner)
- [LAB-123](#lab-123) LOLBin Alert: regsvr32 on FB-TELLER-11 (Beginner)
- [LAB-124](#lab-124) LOLBin Alert: rundll32 on TT-MKT-03 (Intermediate)
- [LAB-125](#lab-125) LOLBin Alert: powershell on AE-ENG-21 (Intermediate)
- [LAB-126](#lab-126) LOLBin Alert: msiexec on LW-DEV-88 (Intermediate)
- [LAB-127](#lab-127) LOLBin Alert: wmic on PI-ADJ-15 (Intermediate)
- [LAB-128](#lab-128) LOLBin Alert: certutil on WG-MGR-02 (Incident Responder)
- [LAB-129](#lab-129) LOLBin Alert: installutil on WWI-FIN-04 (Incident Responder)
- [LAB-130](#lab-130) LOLBin Alert: schtasks on TR-SCI-33 (Incident Responder)
- [LAB-131](#lab-131) DNS Tunneling: Exfil via cdn-telemetry.net (Beginner)
- [LAB-132](#lab-132) DNS Tunneling: Exfil via updates-ms.org (Beginner)
- [LAB-133](#lab-133) DNS Tunneling: Exfil via fbk-analytics.com (Beginner)
- [LAB-134](#lab-134) DNS Tunneling: Exfil via img-cache.io (Intermediate)
- [LAB-135](#lab-135) DNS Tunneling: Exfil via grid-status.info (Intermediate)
- [LAB-136](#lab-136) DNS Tunneling: Exfil via pkg-mirror.dev (Intermediate)
- [LAB-137](#lab-137) DNS Tunneling: Exfil via claimscheck.net (Intermediate)
- [LAB-138](#lab-138) DNS Tunneling: Exfil via pos-metrics.xyz (Incident Responder)
- [LAB-139](#lab-139) DNS Tunneling: Exfil via ship-track.top (Incident Responder)
- [LAB-140](#lab-140) DNS Tunneling: Exfil via genome-sync.org (Incident Responder)
- [LAB-141](#lab-141) Event Log Hunt: Pass-the-hash at Northwind Health (Beginner)
- [LAB-142](#lab-142) Event Log Hunt: PsExec remote service execution at Contoso Logistics (Beginner)
- [LAB-143](#lab-143) Event Log Hunt: RDP lateral movement at Fabrikam Bank (Beginner)
- [LAB-144](#lab-144) Event Log Hunt: WMI remote execution at Tailspin Toys (Intermediate)
- [LAB-145](#lab-145) Event Log Hunt: Kerberoasting at Adatum Energy (Intermediate)
- [LAB-146](#lab-146) Event Log Hunt: AS-REP roasting at Litware Labs (Intermediate)
- [LAB-147](#lab-147) Event Log Hunt: DCSync at Proseware Insurance (Intermediate)
- [LAB-148](#lab-148) Event Log Hunt: Remote scheduled task at Woodgrove Retail (Incident Responder)
- [LAB-149](#lab-149) Event Log Hunt: Password spraying against the DC at Wide World Importers (Incident Responder)
- [LAB-150](#lab-150) Event Log Hunt: Golden ticket at Trey Research (Incident Responder)
- [LAB-151](#lab-151) Vuln Triage: Prioritize Northwind Health's Critical Findings (Beginner)
- [LAB-152](#lab-152) Vuln Triage: Prioritize Contoso Logistics's Critical Findings (Beginner)
- [LAB-153](#lab-153) Vuln Triage: Prioritize Fabrikam Bank's Critical Findings (Beginner)
- [LAB-154](#lab-154) Vuln Triage: Prioritize Tailspin Toys's Critical Findings (Intermediate)
- [LAB-155](#lab-155) Vuln Triage: Prioritize Adatum Energy's Critical Findings (Intermediate)
- [LAB-156](#lab-156) Vuln Triage: Prioritize Litware Labs's Critical Findings (Intermediate)
- [LAB-157](#lab-157) Vuln Triage: Prioritize Proseware Insurance's Critical Findings (Intermediate)
- [LAB-158](#lab-158) Vuln Triage: Prioritize Woodgrove Retail's Critical Findings (Incident Responder)
- [LAB-159](#lab-159) Vuln Triage: Prioritize Wide World Importers's Critical Findings (Incident Responder)
- [LAB-160](#lab-160) Vuln Triage: Prioritize Trey Research's Critical Findings (Incident Responder)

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
| 1 | Count failed password attempts in auth.log (grep -c or grep \| wc -l). | Command |
| 2 | Submit the source IP responsible for the brute-force campaign. | Submit |
| 3 | Determine whether a login succeeded and submit the compromised username. | Submit |
| 4 | Contain: block the attacker at the host firewall with iptables, then list the rules. | Command |
| 5 | Pick the best long-term control in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. Built-in tools work on staged files: grep -c "Failed password" auth.log
2. Find the noisy source: grep "Failed password" auth.log | awk '{print $(NF-3)}' | sort | uniq -c   — or just read the lines.
3. grep Accepted auth.log reveals deploy logged in from 203.0.113.77. Contain with: iptables -I INPUT -s 203.0.113.77 -j DROP

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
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

| Step | Command / action | Notes |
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

| Step | Command / action | Notes |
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

## LAB-101

### Brute Force against sftp01 (SSH)

- **Domain:** 4.0 Security Operations
- **Difficulty:** Beginner · ~12 min
- **Skills/tools:** grep, authentication logs, brute force, iptables
- **Prompt:** `root@sftp01:/var/log#`

**Scenario.** Northwind Health: the SIEM fired "Excessive authentication failures" for sftp01. The relevant log has been staged as auth.log. Identify the source, determine whether any login succeeded, characterise the attack, and contain it at the host firewall while the perimeter change is approved.

**Topology**

```text
  Internet ──> edge-fw ──tcp/22──> sftp01
  Legit admin sources: 10.40.5.20
```

**Evidence files:** `auth.log`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Filter auth.log for failed authentications. | Command |
| 2 | Submit the source IP of the attack. | Submit |
| 3 | Check for a successful login from that IP and submit the compromised account. | Submit |
| 4 | Submit the exact number of failed attempts from the attacker IP. | Submit |
| 5 | Contain: block the source at the host firewall (iptables). | Command |
| 6 | Choose the long-term control in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. grep "Failed password" auth.log   (then look at which IP repeats)
2. Search for successes: grep Accepted auth.log
3. Answers: 203.0.113.91, svc_lab, 14. Block: iptables -I INPUT -s 203.0.113.91 -j DROP

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `grep "Failed password" auth.log` |  |
| 2 | `submit 203.0.113.91` |  |
| 3 | `grep Accepted auth.log` |  |
| 4 | `submit svc_lab` |  |
| 5 | `grep "Failed password" auth.log \| grep -c 203.0.113.91` |  |
| 6 | `submit 14` |  |
| 7 | `iptables -I INPUT -s 203.0.113.91 -j DROP` |  |
| 8 | `Remediation r1 → A` | Enforce MFA / key-based auth, apply account lockout or rate limiting, and reset the compromised account |

**Remediation r1:** Which long-term control set BEST addresses this brute-force compromise?

Answer: **A. Enforce MFA / key-based auth, apply account lockout or rate limiting, and reset the compromised account**

Brute force hammers one account. Lockout/rate limiting and MFA stop it; obscurity and blanket geo-blocks do not fix the root cause.

</details>

**Debrief.** Brute force led to a valid login as svc_lab. Exam tie-ins: authentication indicators, account lockout vs spraying, MFA, containment, and log analysis with grep/findstr.

---

## LAB-102

### Brute Force against portal01 (WEB)

- **Domain:** 4.0 Security Operations
- **Difficulty:** Beginner · ~15 min
- **Skills/tools:** grep, authentication logs, brute force, iptables
- **Prompt:** `root@portal01:/var/log#`

**Scenario.** Contoso Logistics: the SIEM fired "Excessive authentication failures" for portal01. The relevant log has been staged as portal_auth.log. Identify the source, determine whether any login succeeded, characterise the attack, and contain it at the host firewall while the perimeter change is approved.

**Topology**

```text
  Internet ──> edge-fw ──tcp/443──> portal01
  Legit admin sources: 10.22.1.15
```

**Evidence files:** `portal_auth.log`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Filter portal_auth.log for failed authentications. | Command |
| 2 | Submit the source IP of the attack. | Submit |
| 3 | Check for a successful login from that IP and submit the compromised account. | Submit |
| 4 | Submit the exact number of failed attempts from the attacker IP. | Submit |
| 5 | Contain: block the source at the host firewall (iptables). | Command |
| 6 | Choose the long-term control in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. grep "LOGIN_FAILURE" portal_auth.log   (then look at which IP repeats)
2. Search for successes: grep LOGIN_SUCCESS portal_auth.log
3. Answers: 198.51.100.77, dispatch, 18. Block: iptables -I INPUT -s 198.51.100.77 -j DROP

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `grep "LOGIN_FAILURE" portal_auth.log` |  |
| 2 | `submit 198.51.100.77` |  |
| 3 | `grep LOGIN_SUCCESS portal_auth.log` |  |
| 4 | `submit dispatch` |  |
| 5 | `grep "LOGIN_FAILURE" portal_auth.log \| grep -c 198.51.100.77` |  |
| 6 | `submit 18` |  |
| 7 | `iptables -I INPUT -s 198.51.100.77 -j DROP` |  |
| 8 | `Remediation r1 → B` | Enforce MFA / key-based auth, apply account lockout or rate limiting, and reset the compromised account |

**Remediation r1:** Which long-term control set BEST addresses this brute-force compromise?

Answer: **B. Enforce MFA / key-based auth, apply account lockout or rate limiting, and reset the compromised account**

Brute force hammers one account. Lockout/rate limiting and MFA stop it; obscurity and blanket geo-blocks do not fix the root cause.

</details>

**Debrief.** Brute force led to a valid login as dispatch. Exam tie-ins: authentication indicators, account lockout vs spraying, MFA, containment, and log analysis with grep/findstr.

---

## LAB-103

### Brute Force against TS-BRANCH03 (RDP)

- **Domain:** 4.0 Security Operations
- **Difficulty:** Beginner · ~18 min
- **Skills/tools:** findstr, authentication logs, brute force, netsh
- **Prompt:** `C:\IR\TS-BRANCH03>`

**Scenario.** Fabrikam Bank: the SIEM fired "Excessive authentication failures" for TS-BRANCH03. The relevant log has been staged as security_4625.txt. Identify the source, determine whether any login succeeded, characterise the attack, and contain it at the host firewall while the perimeter change is approved.

**Topology**

```text
  Internet ──> edge-fw ──tcp/3389──> TS-BRANCH03
  Legit admin sources: 10.50.3.12
```

**Evidence files:** `security_4625.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Filter security_4625.txt for failed authentications. | Command |
| 2 | Submit the source IP of the attack. | Submit |
| 3 | Check for a successful login from that IP and submit the compromised account. | Submit |
| 4 | Submit the exact number of failed attempts from the attacker IP. | Submit |
| 5 | Contain: block the source at the host firewall (netsh advfirewall). | Command |
| 6 | Choose the long-term control in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. findstr "4625" security_4625.txt   (then look at which IP repeats)
2. Search for successes: findstr 4624 security_4625.txt
3. Answers: 185.191.171.13, branchadmin, 11. Block: netsh advfirewall firewall add rule name="Block 185.191.171.13" dir=in action=block remoteip=185.191.171.13

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `findstr "4625" security_4625.txt` |  |
| 2 | `submit 185.191.171.13` |  |
| 3 | `findstr 4624 security_4625.txt` |  |
| 4 | `submit branchadmin` |  |
| 5 | `findstr 4625 security_4625.txt \| findstr 185.191.171.13 \| wc -l` |  |
| 6 | `submit 11` |  |
| 7 | `netsh advfirewall firewall add rule name="Block 185.191.171.13" dir=in action=block remoteip=185.191.171.13` |  |
| 8 | `Remediation r1 → C` | Enforce MFA / key-based auth, apply account lockout or rate limiting, and reset the compromised account |

**Remediation r1:** Which long-term control set BEST addresses this brute-force compromise?

Answer: **C. Enforce MFA / key-based auth, apply account lockout or rate limiting, and reset the compromised account**

Brute force hammers one account. Lockout/rate limiting and MFA stop it; obscurity and blanket geo-blocks do not fix the root cause.

</details>

**Debrief.** Brute force led to a valid login as branchadmin. Exam tie-ins: authentication indicators, account lockout vs spraying, MFA, containment, and log analysis with grep/findstr.

---

## LAB-104

### Password Spray against git01 (SSH)

- **Domain:** 4.0 Security Operations
- **Difficulty:** Intermediate · ~12 min
- **Skills/tools:** grep, authentication logs, password spraying, iptables
- **Prompt:** `root@git01:/var/log#`

**Scenario.** Tailspin Toys: the SIEM fired "Excessive authentication failures" for git01. The relevant log has been staged as auth.log. Identify the source, determine whether any login succeeded, characterise the attack, and contain it at the host firewall while the perimeter change is approved.

**Topology**

```text
  Internet ──> edge-fw ──tcp/22──> git01
  Legit admin sources: 10.8.3.40
```

**Evidence files:** `auth.log`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Filter auth.log for failed authentications. | Command |
| 2 | Submit the source IP of the attack. | Submit |
| 3 | Check for a successful login from that IP and submit the compromised account. | Submit |
| 4 | Each account was tried only once. Submit the name of this attack technique. | Submit |
| 5 | Contain: block the source at the host firewall (iptables). | Command |
| 6 | Choose the long-term control in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. grep "Failed password" auth.log   (then look at which IP repeats)
2. Search for successes: grep Accepted auth.log
3. Answers: 45.148.10.200, kmorgan, password spraying. Block: iptables -I INPUT -s 45.148.10.200 -j DROP

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `grep "Failed password" auth.log` |  |
| 2 | `submit 45.148.10.200` |  |
| 3 | `grep Accepted auth.log` |  |
| 4 | `submit kmorgan` |  |
| 5 | `submit password spraying` |  |
| 6 | `iptables -I INPUT -s 45.148.10.200 -j DROP` |  |
| 7 | `Remediation r1 → D` | Enforce MFA, block common/breached passwords with a banned-password list, use smart lockout, and reset the compromised account |

**Remediation r1:** Which long-term control set BEST addresses this password spray compromise?

Answer: **D. Enforce MFA, block common/breached passwords with a banned-password list, use smart lockout, and reset the compromised account**

Spraying stays under per-account lockout by trying one common password across many accounts. MFA and banned-password lists defeat it; per-IP blocks are easily evaded with new IPs.

</details>

**Debrief.** Password spraying led to a valid login as kmorgan. Exam tie-ins: authentication indicators, account lockout vs spraying, MFA, containment, and log analysis with grep/findstr.

---

## LAB-105

### Password Spray against owa (WEB)

- **Domain:** 4.0 Security Operations
- **Difficulty:** Intermediate · ~15 min
- **Skills/tools:** grep, authentication logs, password spraying, iptables
- **Prompt:** `root@owa:/var/log#`

**Scenario.** Adatum Energy: the SIEM fired "Excessive authentication failures" for owa. The relevant log has been staged as portal_auth.log. Identify the source, determine whether any login succeeded, characterise the attack, and contain it at the host firewall while the perimeter change is approved.

**Topology**

```text
  Internet ──> edge-fw ──tcp/443──> owa
  Legit admin sources: 10.60.4.21
```

**Evidence files:** `portal_auth.log`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Filter portal_auth.log for failed authentications. | Command |
| 2 | Submit the source IP of the attack. | Submit |
| 3 | Check for a successful login from that IP and submit the compromised account. | Submit |
| 4 | Each account was tried only once. Submit the name of this attack technique. | Submit |
| 5 | Contain: block the source at the host firewall (iptables). | Command |
| 6 | Choose the long-term control in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. grep "LOGIN_FAILURE" portal_auth.log   (then look at which IP repeats)
2. Search for successes: grep LOGIN_SUCCESS portal_auth.log
3. Answers: 91.240.118.5, j.fischer, password spraying. Block: iptables -I INPUT -s 91.240.118.5 -j DROP

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `grep "LOGIN_FAILURE" portal_auth.log` |  |
| 2 | `submit 91.240.118.5` |  |
| 3 | `grep LOGIN_SUCCESS portal_auth.log` |  |
| 4 | `submit j.fischer` |  |
| 5 | `submit password spraying` |  |
| 6 | `iptables -I INPUT -s 91.240.118.5 -j DROP` |  |
| 7 | `Remediation r1 → A` | Enforce MFA, block common/breached passwords with a banned-password list, use smart lockout, and reset the compromised account |

**Remediation r1:** Which long-term control set BEST addresses this password spray compromise?

Answer: **A. Enforce MFA, block common/breached passwords with a banned-password list, use smart lockout, and reset the compromised account**

Spraying stays under per-account lockout by trying one common password across many accounts. MFA and banned-password lists defeat it; per-IP blocks are easily evaded with new IPs.

</details>

**Debrief.** Password spraying led to a valid login as j.fischer. Exam tie-ins: authentication indicators, account lockout vs spraying, MFA, containment, and log analysis with grep/findstr.

---

## LAB-106

### Brute Force against jump02 (SSH)

- **Domain:** 4.0 Security Operations
- **Difficulty:** Intermediate · ~18 min
- **Skills/tools:** grep, authentication logs, brute force, iptables
- **Prompt:** `root@jump02:/var/log#`

**Scenario.** Litware Labs: the SIEM fired "Excessive authentication failures" for jump02. The relevant log has been staged as auth.log. Identify the source, determine whether any login succeeded, characterise the attack, and contain it at the host firewall while the perimeter change is approved.

**Topology**

```text
  Internet ──> edge-fw ──tcp/22──> jump02
  Legit admin sources: 10.70.1.9, 10.70.1.10
```

**Evidence files:** `auth.log`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Filter auth.log for failed authentications. | Command |
| 2 | Submit the source IP of the attack. | Submit |
| 3 | Check for a successful login from that IP and submit the compromised account. | Submit |
| 4 | Submit the exact number of failed attempts from the attacker IP. | Submit |
| 5 | Contain: block the source at the host firewall (iptables). | Command |
| 6 | Choose the long-term control in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. grep "Failed password" auth.log   (then look at which IP repeats)
2. Search for successes: grep Accepted auth.log
3. Answers: 193.32.162.77, builder, 22. Block: iptables -I INPUT -s 193.32.162.77 -j DROP

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `grep "Failed password" auth.log` |  |
| 2 | `submit 193.32.162.77` |  |
| 3 | `grep Accepted auth.log` |  |
| 4 | `submit builder` |  |
| 5 | `grep "Failed password" auth.log \| grep -c 193.32.162.77` |  |
| 6 | `submit 22` |  |
| 7 | `iptables -I INPUT -s 193.32.162.77 -j DROP` |  |
| 8 | `Remediation r1 → B` | Enforce MFA / key-based auth, apply account lockout or rate limiting, and reset the compromised account |

**Remediation r1:** Which long-term control set BEST addresses this brute-force compromise?

Answer: **B. Enforce MFA / key-based auth, apply account lockout or rate limiting, and reset the compromised account**

Brute force hammers one account. Lockout/rate limiting and MFA stop it; obscurity and blanket geo-blocks do not fix the root cause.

</details>

**Debrief.** Brute force led to a valid login as builder. Exam tie-ins: authentication indicators, account lockout vs spraying, MFA, containment, and log analysis with grep/findstr.

---

## LAB-107

### Password Spray against RDS-CLAIMS (RDP)

- **Domain:** 4.0 Security Operations
- **Difficulty:** Intermediate · ~12 min
- **Skills/tools:** findstr, authentication logs, password spraying, netsh
- **Prompt:** `C:\IR\RDS-CLAIMS>`

**Scenario.** Proseware Insurance: the SIEM fired "Excessive authentication failures" for RDS-CLAIMS. The relevant log has been staged as security_4625.txt. Identify the source, determine whether any login succeeded, characterise the attack, and contain it at the host firewall while the perimeter change is approved.

**Topology**

```text
  Internet ──> edge-fw ──tcp/3389──> RDS-CLAIMS
  Legit admin sources: 192.168.50.30
```

**Evidence files:** `security_4625.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Filter security_4625.txt for failed authentications. | Command |
| 2 | Submit the source IP of the attack. | Submit |
| 3 | Check for a successful login from that IP and submit the compromised account. | Submit |
| 4 | Each account was tried only once. Submit the name of this attack technique. | Submit |
| 5 | Contain: block the source at the host firewall (netsh advfirewall). | Command |
| 6 | Choose the long-term control in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. findstr "4625" security_4625.txt   (then look at which IP repeats)
2. Search for successes: findstr 4624 security_4625.txt
3. Answers: 80.94.95.15, tpowell, password spraying. Block: netsh advfirewall firewall add rule name="Block 80.94.95.15" dir=in action=block remoteip=80.94.95.15

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `findstr "4625" security_4625.txt` |  |
| 2 | `submit 80.94.95.15` |  |
| 3 | `findstr 4624 security_4625.txt` |  |
| 4 | `submit tpowell` |  |
| 5 | `submit password spraying` |  |
| 6 | `netsh advfirewall firewall add rule name="Block 80.94.95.15" dir=in action=block remoteip=80.94.95.15` |  |
| 7 | `Remediation r1 → C` | Enforce MFA, block common/breached passwords with a banned-password list, use smart lockout, and reset the compromised account |

**Remediation r1:** Which long-term control set BEST addresses this password spray compromise?

Answer: **C. Enforce MFA, block common/breached passwords with a banned-password list, use smart lockout, and reset the compromised account**

Spraying stays under per-account lockout by trying one common password across many accounts. MFA and banned-password lists defeat it; per-IP blocks are easily evaded with new IPs.

</details>

**Debrief.** Password spraying led to a valid login as tpowell. Exam tie-ins: authentication indicators, account lockout vs spraying, MFA, containment, and log analysis with grep/findstr.

---

## LAB-108

### Brute Force against vpn-portal (WEB)

- **Domain:** 4.0 Security Operations
- **Difficulty:** Incident Responder · ~15 min
- **Skills/tools:** grep, authentication logs, brute force, iptables
- **Prompt:** `root@vpn-portal:/var/log#`

**Scenario.** Woodgrove Retail: the SIEM fired "Excessive authentication failures" for vpn-portal. The relevant log has been staged as portal_auth.log. Identify the source, determine whether any login succeeded, characterise the attack, and contain it at the host firewall while the perimeter change is approved.

**Topology**

```text
  Internet ──> edge-fw ──tcp/443──> vpn-portal
  Legit admin sources: 10.31.12.5
```

**Evidence files:** `portal_auth.log`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Filter portal_auth.log for failed authentications. | Command |
| 2 | Submit the source IP of the attack. | Submit |
| 3 | Check for a successful login from that IP and submit the compromised account. | Submit |
| 4 | Submit the exact number of failed attempts from the attacker IP. | Submit |
| 5 | Contain: block the source at the host firewall (iptables). | Command |
| 6 | Choose the long-term control in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. grep "LOGIN_FAILURE" portal_auth.log   (then look at which IP repeats)
2. Search for successes: grep LOGIN_SUCCESS portal_auth.log
3. Answers: 141.98.11.90, storemgr12, 27. Block: iptables -I INPUT -s 141.98.11.90 -j DROP

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `grep "LOGIN_FAILURE" portal_auth.log` |  |
| 2 | `submit 141.98.11.90` |  |
| 3 | `grep LOGIN_SUCCESS portal_auth.log` |  |
| 4 | `submit storemgr12` |  |
| 5 | `grep "LOGIN_FAILURE" portal_auth.log \| grep -c 141.98.11.90` |  |
| 6 | `submit 27` |  |
| 7 | `iptables -I INPUT -s 141.98.11.90 -j DROP` |  |
| 8 | `Remediation r1 → D` | Enforce MFA / key-based auth, apply account lockout or rate limiting, and reset the compromised account |

**Remediation r1:** Which long-term control set BEST addresses this brute-force compromise?

Answer: **D. Enforce MFA / key-based auth, apply account lockout or rate limiting, and reset the compromised account**

Brute force hammers one account. Lockout/rate limiting and MFA stop it; obscurity and blanket geo-blocks do not fix the root cause.

</details>

**Debrief.** Brute force led to a valid login as storemgr12. Exam tie-ins: authentication indicators, account lockout vs spraying, MFA, containment, and log analysis with grep/findstr.

---

## LAB-109

### Password Spray against edi-sftp (SSH)

- **Domain:** 4.0 Security Operations
- **Difficulty:** Incident Responder · ~18 min
- **Skills/tools:** grep, authentication logs, password spraying, iptables
- **Prompt:** `root@edi-sftp:/var/log#`

**Scenario.** Wide World Importers: the SIEM fired "Excessive authentication failures" for edi-sftp. The relevant log has been staged as auth.log. Identify the source, determine whether any login succeeded, characterise the attack, and contain it at the host firewall while the perimeter change is approved.

**Topology**

```text
  Internet ──> edge-fw ──tcp/22──> edi-sftp
  Legit admin sources: 10.90.2.40
```

**Evidence files:** `auth.log`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Filter auth.log for failed authentications. | Command |
| 2 | Submit the source IP of the attack. | Submit |
| 3 | Check for a successful login from that IP and submit the compromised account. | Submit |
| 4 | Each account was tried only once. Submit the name of this attack technique. | Submit |
| 5 | Contain: block the source at the host firewall (iptables). | Command |
| 6 | Choose the long-term control in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. grep "Failed password" auth.log   (then look at which IP repeats)
2. Search for successes: grep Accepted auth.log
3. Answers: 64.62.197.30, edi_partner7, password spraying. Block: iptables -I INPUT -s 64.62.197.30 -j DROP

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `grep "Failed password" auth.log` |  |
| 2 | `submit 64.62.197.30` |  |
| 3 | `grep Accepted auth.log` |  |
| 4 | `submit edi_partner7` |  |
| 5 | `submit password spraying` |  |
| 6 | `iptables -I INPUT -s 64.62.197.30 -j DROP` |  |
| 7 | `Remediation r1 → A` | Enforce MFA, block common/breached passwords with a banned-password list, use smart lockout, and reset the compromised account |

**Remediation r1:** Which long-term control set BEST addresses this password spray compromise?

Answer: **A. Enforce MFA, block common/breached passwords with a banned-password list, use smart lockout, and reset the compromised account**

Spraying stays under per-account lockout by trying one common password across many accounts. MFA and banned-password lists defeat it; per-IP blocks are easily evaded with new IPs.

</details>

**Debrief.** Password spraying led to a valid login as edi_partner7. Exam tie-ins: authentication indicators, account lockout vs spraying, MFA, containment, and log analysis with grep/findstr.

---

## LAB-110

### Brute Force against TS-LAB (RDP)

- **Domain:** 4.0 Security Operations
- **Difficulty:** Incident Responder · ~12 min
- **Skills/tools:** findstr, authentication logs, brute force, netsh
- **Prompt:** `C:\IR\TS-LAB>`

**Scenario.** Trey Research: the SIEM fired "Excessive authentication failures" for TS-LAB. The relevant log has been staged as security_4625.txt. Identify the source, determine whether any login succeeded, characterise the attack, and contain it at the host firewall while the perimeter change is approved.

**Topology**

```text
  Internet ──> edge-fw ──tcp/3389──> TS-LAB
  Legit admin sources: 10.55.1.33
```

**Evidence files:** `security_4625.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Filter security_4625.txt for failed authentications. | Command |
| 2 | Submit the source IP of the attack. | Submit |
| 3 | Check for a successful login from that IP and submit the compromised account. | Submit |
| 4 | Submit the exact number of failed attempts from the attacker IP. | Submit |
| 5 | Contain: block the source at the host firewall (netsh advfirewall). | Command |
| 6 | Choose the long-term control in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. findstr "4625" security_4625.txt   (then look at which IP repeats)
2. Search for successes: findstr 4624 security_4625.txt
3. Answers: 5.181.80.120, labadmin, 16. Block: netsh advfirewall firewall add rule name="Block 5.181.80.120" dir=in action=block remoteip=5.181.80.120

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `findstr "4625" security_4625.txt` |  |
| 2 | `submit 5.181.80.120` |  |
| 3 | `findstr 4624 security_4625.txt` |  |
| 4 | `submit labadmin` |  |
| 5 | `findstr 4625 security_4625.txt \| findstr 5.181.80.120 \| wc -l` |  |
| 6 | `submit 16` |  |
| 7 | `netsh advfirewall firewall add rule name="Block 5.181.80.120" dir=in action=block remoteip=5.181.80.120` |  |
| 8 | `Remediation r1 → B` | Enforce MFA / key-based auth, apply account lockout or rate limiting, and reset the compromised account |

**Remediation r1:** Which long-term control set BEST addresses this brute-force compromise?

Answer: **B. Enforce MFA / key-based auth, apply account lockout or rate limiting, and reset the compromised account**

Brute force hammers one account. Lockout/rate limiting and MFA stop it; obscurity and blanket geo-blocks do not fix the root cause.

</details>

**Debrief.** Brute force led to a valid login as labadmin. Exam tie-ins: authentication indicators, account lockout vs spraying, MFA, containment, and log analysis with grep/findstr.

---

## LAB-111

### Beacon Hunt: dbus-daemon-x on pacs-02

- **Domain:** 4.0 Security Operations
- **Difficulty:** Beginner · ~14 min
- **Skills/tools:** netstat, ps, tcpdump, iptables, C2
- **Prompt:** `root@pacs-02:~#`

**Scenario.** Northwind Health: NetFlow analytics flagged pacs-02 (10.40.10.11) for a long-lived, periodic outbound session to 45.61.137.12 on port 443. No EDR is deployed on this server. You have a root shell and a 10-minute capture (beacon.pcap). Attribute the connection to a process, characterise the beaconing and contain egress without destroying volatile evidence.

**Topology**

```text
  pacs-02 (10.40.10.11) ──> core ──> egress-fw ──> Internet (45.61.137.12:443)
```

**Evidence files:** `netflow_alert.txt`, `ir-playbook.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | List active connections with owning processes. | Command |
| 2 | Submit the C2 server IP address. | Submit |
| 3 | Submit the full on-disk path of the implant. | Submit |
| 4 | Read beacon.pcap with tcpdump and submit the beacon interval in seconds. | Submit |
| 5 | Contain egress to the C2 with an OUTPUT DROP rule (do not kill the process yet). | Command |
| 6 | Choose the next IR step in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. netstat -antp shows the PID/program talking to 45.61.137.12.
2. ps aux | grep 4471 gives the path. In the pcap, subtract consecutive outbound timestamps.
3. Interval ≈ 30 s. Contain: iptables -A OUTPUT -d 45.61.137.12 -j DROP

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `netstat -antp` |  |
| 2 | `submit 45.61.137.12` |  |
| 3 | `ps aux \| grep 4471` |  |
| 4 | `submit /var/tmp/.cache/dbus-daemon-x` |  |
| 5 | `tcpdump -nn -r beacon.pcap` |  |
| 6 | `submit 30` |  |
| 7 | `iptables -A OUTPUT -d 45.61.137.12 -j DROP` |  |
| 8 | `Remediation r1 → D` | Capture memory and /proc evidence, image the disk and hash everything, then eradicate (kill, remove persistence, rebuild) and recover |

**Remediation r1:** Egress is blocked. What comes next according to the playbook?

Answer: **D. Capture memory and /proc evidence, image the disk and hash everything, then eradicate (kill, remove persistence, rebuild) and recover**

Order of volatility: memory first (the implant may only exist fully in RAM), then disk, with chain of custody. Eradication follows evidence preservation; rebooting or deleting destroys artifacts needed for scoping.

</details>

**Debrief.** Fixed-interval outbound sessions are a hallmark of C2 beaconing. Exam tie-ins: IoCs, network vs host indicators, order of volatility, containment before eradication.

---

## LAB-112

### Beacon Hunt: kthreadd2 on wms-01

- **Domain:** 4.0 Security Operations
- **Difficulty:** Beginner · ~18 min
- **Skills/tools:** netstat, ps, tcpdump, iptables, C2
- **Prompt:** `root@wms-01:~#`

**Scenario.** Contoso Logistics: NetFlow analytics flagged wms-01 (10.22.15.10) for a long-lived, periodic outbound session to 194.165.16.71 on port 8443. No EDR is deployed on this server. You have a root shell and a 10-minute capture (beacon.pcap). Attribute the connection to a process, characterise the beaconing and contain egress without destroying volatile evidence.

**Topology**

```text
  wms-01 (10.22.15.10) ──> core ──> egress-fw ──> Internet (194.165.16.71:8443)
```

**Evidence files:** `netflow_alert.txt`, `ir-playbook.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | List active connections with owning processes. | Command |
| 2 | Submit the C2 server IP address. | Submit |
| 3 | Submit the full on-disk path of the implant. | Submit |
| 4 | Read beacon.pcap with tcpdump and submit the beacon interval in seconds. | Submit |
| 5 | Contain egress to the C2 with an OUTPUT DROP rule (do not kill the process yet). | Command |
| 6 | Choose the next IR step in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. netstat -antp shows the PID/program talking to 194.165.16.71.
2. ps aux | grep 2290 gives the path. In the pcap, subtract consecutive outbound timestamps.
3. Interval ≈ 120 s. Contain: iptables -A OUTPUT -d 194.165.16.71 -j DROP

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `netstat -antp` |  |
| 2 | `submit 194.165.16.71` |  |
| 3 | `ps aux \| grep 2290` |  |
| 4 | `submit /dev/shm/kthreadd2` |  |
| 5 | `tcpdump -nn -r beacon.pcap` |  |
| 6 | `submit 120` |  |
| 7 | `iptables -A OUTPUT -d 194.165.16.71 -j DROP` |  |
| 8 | `Remediation r1 → A` | Capture memory and /proc evidence, image the disk and hash everything, then eradicate (kill, remove persistence, rebuild) and recover |

**Remediation r1:** Egress is blocked. What comes next according to the playbook?

Answer: **A. Capture memory and /proc evidence, image the disk and hash everything, then eradicate (kill, remove persistence, rebuild) and recover**

Order of volatility: memory first (the implant may only exist fully in RAM), then disk, with chain of custody. Eradication follows evidence preservation; rebooting or deleting destroys artifacts needed for scoping.

</details>

**Debrief.** Fixed-interval outbound sessions are a hallmark of C2 beaconing. Exam tie-ins: IoCs, network vs host indicators, order of volatility, containment before eradication.

---

## LAB-113

### Beacon Hunt: systemd-resolve on swift-gw

- **Domain:** 4.0 Security Operations
- **Difficulty:** Beginner · ~22 min
- **Skills/tools:** netstat, ps, tcpdump, iptables, C2
- **Prompt:** `root@swift-gw:~#`

**Scenario.** Fabrikam Bank: NetFlow analytics flagged swift-gw (172.16.60.4) for a long-lived, periodic outbound session to 91.193.75.40 on port 53. No EDR is deployed on this server. You have a root shell and a 10-minute capture (beacon.pcap). Attribute the connection to a process, characterise the beaconing and contain egress without destroying volatile evidence.

**Topology**

```text
  swift-gw (172.16.60.4) ──> core ──> egress-fw ──> Internet (91.193.75.40:53)
```

**Evidence files:** `netflow_alert.txt`, `ir-playbook.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | List active connections with owning processes. | Command |
| 2 | Submit the C2 server IP address. | Submit |
| 3 | Submit the full on-disk path of the implant. | Submit |
| 4 | Read beacon.pcap with tcpdump and submit the beacon interval in seconds. | Submit |
| 5 | Contain egress to the C2 with an OUTPUT DROP rule (do not kill the process yet). | Command |
| 6 | Choose the next IR step in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. netstat -antp shows the PID/program talking to 91.193.75.40.
2. ps aux | grep 6612 gives the path. In the pcap, subtract consecutive outbound timestamps.
3. Interval ≈ 45 s. Contain: iptables -A OUTPUT -d 91.193.75.40 -j DROP

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `netstat -antp` |  |
| 2 | `submit 91.193.75.40` |  |
| 3 | `ps aux \| grep 6612` |  |
| 4 | `submit /tmp/.ICE-unix/systemd-resolve` |  |
| 5 | `tcpdump -nn -r beacon.pcap` |  |
| 6 | `submit 45` |  |
| 7 | `iptables -A OUTPUT -d 91.193.75.40 -j DROP` |  |
| 8 | `Remediation r1 → B` | Capture memory and /proc evidence, image the disk and hash everything, then eradicate (kill, remove persistence, rebuild) and recover |

**Remediation r1:** Egress is blocked. What comes next according to the playbook?

Answer: **B. Capture memory and /proc evidence, image the disk and hash everything, then eradicate (kill, remove persistence, rebuild) and recover**

Order of volatility: memory first (the implant may only exist fully in RAM), then disk, with chain of custody. Eradication follows evidence preservation; rebooting or deleting destroys artifacts needed for scoping.

</details>

**Debrief.** Fixed-interval outbound sessions are a hallmark of C2 beaconing. Exam tie-ins: IoCs, network vs host indicators, order of volatility, containment before eradication.

---

## LAB-114

### Beacon Hunt: php-fpm7 on shop-web02

- **Domain:** 4.0 Security Operations
- **Difficulty:** Intermediate · ~14 min
- **Skills/tools:** netstat, ps, tcpdump, iptables, C2
- **Prompt:** `root@shop-web02:~#`

**Scenario.** Tailspin Toys: NetFlow analytics flagged shop-web02 (10.8.20.12) for a long-lived, periodic outbound session to 185.225.74.91 on port 4444. No EDR is deployed on this server. You have a root shell and a 10-minute capture (beacon.pcap). Attribute the connection to a process, characterise the beaconing and contain egress without destroying volatile evidence.

**Topology**

```text
  shop-web02 (10.8.20.12) ──> core ──> egress-fw ──> Internet (185.225.74.91:4444)
```

**Evidence files:** `netflow_alert.txt`, `ir-playbook.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | List active connections with owning processes. | Command |
| 2 | Submit the C2 server IP address. | Submit |
| 3 | Submit the full on-disk path of the implant. | Submit |
| 4 | Read beacon.pcap with tcpdump and submit the beacon interval in seconds. | Submit |
| 5 | Contain egress to the C2 with an OUTPUT DROP rule (do not kill the process yet). | Command |
| 6 | Hash the implant with sha256sum for the IOC report. | Command |
| 7 | Choose the next IR step in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. netstat -antp shows the PID/program talking to 185.225.74.91.
2. ps aux | grep 3318 gives the path. In the pcap, subtract consecutive outbound timestamps.
3. Interval ≈ 60 s. Contain: iptables -A OUTPUT -d 185.225.74.91 -j DROP

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `netstat -antp` |  |
| 2 | `submit 185.225.74.91` |  |
| 3 | `ps aux \| grep 3318` |  |
| 4 | `submit /var/www/shop/uploads/.php-fpm7` |  |
| 5 | `tcpdump -nn -r beacon.pcap` |  |
| 6 | `submit 60` |  |
| 7 | `iptables -A OUTPUT -d 185.225.74.91 -j DROP` |  |
| 8 | `sha256sum /var/www/shop/uploads/.php-fpm7` |  |
| 9 | `Remediation r1 → C` | Capture memory and /proc evidence, image the disk and hash everything, then eradicate (kill, remove persistence, rebuild) and recover |

**Remediation r1:** Egress is blocked. What comes next according to the playbook?

Answer: **C. Capture memory and /proc evidence, image the disk and hash everything, then eradicate (kill, remove persistence, rebuild) and recover**

Order of volatility: memory first (the implant may only exist fully in RAM), then disk, with chain of custody. Eradication follows evidence preservation; rebooting or deleting destroys artifacts needed for scoping.

</details>

**Debrief.** Fixed-interval outbound sessions are a hallmark of C2 beaconing. Exam tie-ins: IoCs, network vs host indicators, order of volatility, containment before eradication.

---

## LAB-115

### Beacon Hunt: crond-update on hist-01

- **Domain:** 4.0 Security Operations
- **Difficulty:** Intermediate · ~18 min
- **Skills/tools:** netstat, ps, tcpdump, iptables, C2
- **Prompt:** `root@hist-01:~#`

**Scenario.** Adatum Energy: NetFlow analytics flagged hist-01 (10.60.1.10) for a long-lived, periodic outbound session to 109.70.100.33 on port 80. No EDR is deployed on this server. You have a root shell and a 10-minute capture (beacon.pcap). Attribute the connection to a process, characterise the beaconing and contain egress without destroying volatile evidence.

**Topology**

```text
  hist-01 (10.60.1.10) ──> core ──> egress-fw ──> Internet (109.70.100.33:80)
```

**Evidence files:** `netflow_alert.txt`, `ir-playbook.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | List active connections with owning processes. | Command |
| 2 | Submit the C2 server IP address. | Submit |
| 3 | Submit the full on-disk path of the implant. | Submit |
| 4 | Read beacon.pcap with tcpdump and submit the beacon interval in seconds. | Submit |
| 5 | Contain egress to the C2 with an OUTPUT DROP rule (do not kill the process yet). | Command |
| 6 | Hash the implant with sha256sum for the IOC report. | Command |
| 7 | Choose the next IR step in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. netstat -antp shows the PID/program talking to 109.70.100.33.
2. ps aux | grep 1902 gives the path. In the pcap, subtract consecutive outbound timestamps.
3. Interval ≈ 300 s. Contain: iptables -A OUTPUT -d 109.70.100.33 -j DROP

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `netstat -antp` |  |
| 2 | `submit 109.70.100.33` |  |
| 3 | `ps aux \| grep 1902` |  |
| 4 | `submit /usr/local/lib/.crond-update` |  |
| 5 | `tcpdump -nn -r beacon.pcap` |  |
| 6 | `submit 300` |  |
| 7 | `iptables -A OUTPUT -d 109.70.100.33 -j DROP` |  |
| 8 | `sha256sum /usr/local/lib/.crond-update` |  |
| 9 | `Remediation r1 → D` | Capture memory and /proc evidence, image the disk and hash everything, then eradicate (kill, remove persistence, rebuild) and recover |

**Remediation r1:** Egress is blocked. What comes next according to the playbook?

Answer: **D. Capture memory and /proc evidence, image the disk and hash everything, then eradicate (kill, remove persistence, rebuild) and recover**

Order of volatility: memory first (the implant may only exist fully in RAM), then disk, with chain of custody. Eradication follows evidence preservation; rebooting or deleting destroys artifacts needed for scoping.

</details>

**Debrief.** Fixed-interval outbound sessions are a hallmark of C2 beaconing. Exam tie-ins: IoCs, network vs host indicators, order of volatility, containment before eradication.

---

## LAB-116

### Beacon Hunt: node-agent on build-02

- **Domain:** 4.0 Security Operations
- **Difficulty:** Intermediate · ~22 min
- **Skills/tools:** netstat, ps, tcpdump, iptables, C2
- **Prompt:** `root@build-02:~#`

**Scenario.** Litware Labs: NetFlow analytics flagged build-02 (10.70.20.21) for a long-lived, periodic outbound session to 146.70.53.2 on port 9001. No EDR is deployed on this server. You have a root shell and a 10-minute capture (beacon.pcap). Attribute the connection to a process, characterise the beaconing and contain egress without destroying volatile evidence.

**Topology**

```text
  build-02 (10.70.20.21) ──> core ──> egress-fw ──> Internet (146.70.53.2:9001)
```

**Evidence files:** `netflow_alert.txt`, `ir-playbook.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | List active connections with owning processes. | Command |
| 2 | Submit the C2 server IP address. | Submit |
| 3 | Submit the full on-disk path of the implant. | Submit |
| 4 | Read beacon.pcap with tcpdump and submit the beacon interval in seconds. | Submit |
| 5 | Contain egress to the C2 with an OUTPUT DROP rule (do not kill the process yet). | Command |
| 6 | Hash the implant with sha256sum for the IOC report. | Command |
| 7 | Choose the next IR step in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. netstat -antp shows the PID/program talking to 146.70.53.2.
2. ps aux | grep 7730 gives the path. In the pcap, subtract consecutive outbound timestamps.
3. Interval ≈ 15 s. Contain: iptables -A OUTPUT -d 146.70.53.2 -j DROP

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `netstat -antp` |  |
| 2 | `submit 146.70.53.2` |  |
| 3 | `ps aux \| grep 7730` |  |
| 4 | `submit /home/builder/.npm/_cacache/node-agent` |  |
| 5 | `tcpdump -nn -r beacon.pcap` |  |
| 6 | `submit 15` |  |
| 7 | `iptables -A OUTPUT -d 146.70.53.2 -j DROP` |  |
| 8 | `sha256sum /home/builder/.npm/_cacache/node-agent` |  |
| 9 | `Remediation r1 → A` | Capture memory and /proc evidence, image the disk and hash everything, then eradicate (kill, remove persistence, rebuild) and recover |

**Remediation r1:** Egress is blocked. What comes next according to the playbook?

Answer: **A. Capture memory and /proc evidence, image the disk and hash everything, then eradicate (kill, remove persistence, rebuild) and recover**

Order of volatility: memory first (the implant may only exist fully in RAM), then disk, with chain of custody. Eradication follows evidence preservation; rebooting or deleting destroys artifacts needed for scoping.

</details>

**Debrief.** Fixed-interval outbound sessions are a hallmark of C2 beaconing. Exam tie-ins: IoCs, network vs host indicators, order of volatility, containment before eradication.

---

## LAB-117

### Beacon Hunt: java-update on claims-app

- **Domain:** 4.0 Security Operations
- **Difficulty:** Intermediate · ~14 min
- **Skills/tools:** netstat, ps, tcpdump, iptables, C2
- **Prompt:** `root@claims-app:~#`

**Scenario.** Proseware Insurance: NetFlow analytics flagged claims-app (192.168.50.44) for a long-lived, periodic outbound session to 5.252.178.9 on port 443. No EDR is deployed on this server. You have a root shell and a 10-minute capture (beacon.pcap). Attribute the connection to a process, characterise the beaconing and contain egress without destroying volatile evidence.

**Topology**

```text
  claims-app (192.168.50.44) ──> core ──> egress-fw ──> Internet (5.252.178.9:443)
```

**Evidence files:** `netflow_alert.txt`, `ir-playbook.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | List active connections with owning processes. | Command |
| 2 | Submit the C2 server IP address. | Submit |
| 3 | Submit the full on-disk path of the implant. | Submit |
| 4 | Read beacon.pcap with tcpdump and submit the beacon interval in seconds. | Submit |
| 5 | Contain egress to the C2 with an OUTPUT DROP rule (do not kill the process yet). | Command |
| 6 | Hash the implant with sha256sum for the IOC report. | Command |
| 7 | Choose the next IR step in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. netstat -antp shows the PID/program talking to 5.252.178.9.
2. ps aux | grep 5120 gives the path. In the pcap, subtract consecutive outbound timestamps.
3. Interval ≈ 90 s. Contain: iptables -A OUTPUT -d 5.252.178.9 -j DROP

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `netstat -antp` |  |
| 2 | `submit 5.252.178.9` |  |
| 3 | `ps aux \| grep 5120` |  |
| 4 | `submit /opt/claims/tmp/java-update` |  |
| 5 | `tcpdump -nn -r beacon.pcap` |  |
| 6 | `submit 90` |  |
| 7 | `iptables -A OUTPUT -d 5.252.178.9 -j DROP` |  |
| 8 | `sha256sum /opt/claims/tmp/java-update` |  |
| 9 | `Remediation r1 → B` | Capture memory and /proc evidence, image the disk and hash everything, then eradicate (kill, remove persistence, rebuild) and recover |

**Remediation r1:** Egress is blocked. What comes next according to the playbook?

Answer: **B. Capture memory and /proc evidence, image the disk and hash everything, then eradicate (kill, remove persistence, rebuild) and recover**

Order of volatility: memory first (the implant may only exist fully in RAM), then disk, with chain of custody. Eradication follows evidence preservation; rebooting or deleting destroys artifacts needed for scoping.

</details>

**Debrief.** Fixed-interval outbound sessions are a hallmark of C2 beaconing. Exam tie-ins: IoCs, network vs host indicators, order of volatility, containment before eradication.

---

## LAB-118

### Beacon Hunt: mysqld_helper on pos-db

- **Domain:** 4.0 Security Operations
- **Difficulty:** Incident Responder · ~18 min
- **Skills/tools:** netstat, ps, tcpdump, iptables, C2
- **Prompt:** `root@pos-db:~#`

**Scenario.** Woodgrove Retail: NetFlow analytics flagged pos-db (10.31.4.5) for a long-lived, periodic outbound session to 23.106.223.19 on port 8080. No EDR is deployed on this server. You have a root shell and a 10-minute capture (beacon.pcap). Attribute the connection to a process, characterise the beaconing and contain egress without destroying volatile evidence.

**Topology**

```text
  pos-db (10.31.4.5) ──> core ──> egress-fw ──> Internet (23.106.223.19:8080)
```

**Evidence files:** `netflow_alert.txt`, `ir-playbook.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | List active connections with owning processes. | Command |
| 2 | Submit the C2 server IP address. | Submit |
| 3 | Submit the full on-disk path of the implant. | Submit |
| 4 | Read beacon.pcap with tcpdump and submit the beacon interval in seconds (the average; it has jitter). | Submit |
| 5 | Contain egress to the C2 with an OUTPUT DROP rule (do not kill the process yet). | Command |
| 6 | Hash the implant with sha256sum for the IOC report. | Command |
| 7 | Choose the next IR step in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. netstat -antp shows the PID/program talking to 23.106.223.19.
2. ps aux | grep 2851 gives the path. In the pcap, subtract consecutive outbound timestamps.
3. Interval ≈ 60 s. Contain: iptables -A OUTPUT -d 23.106.223.19 -j DROP

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `netstat -antp` |  |
| 2 | `submit 23.106.223.19` |  |
| 3 | `ps aux \| grep 2851` |  |
| 4 | `submit /var/lib/mysql/.mysqld_helper` |  |
| 5 | `tcpdump -nn -r beacon.pcap` |  |
| 6 | `submit 60` |  |
| 7 | `iptables -A OUTPUT -d 23.106.223.19 -j DROP` |  |
| 8 | `sha256sum /var/lib/mysql/.mysqld_helper` |  |
| 9 | `Remediation r1 → C` | Capture memory and /proc evidence, image the disk and hash everything, then eradicate (kill, remove persistence, rebuild) and recover |

**Remediation r1:** Egress is blocked. What comes next according to the playbook?

Answer: **C. Capture memory and /proc evidence, image the disk and hash everything, then eradicate (kill, remove persistence, rebuild) and recover**

Order of volatility: memory first (the implant may only exist fully in RAM), then disk, with chain of custody. Eradication follows evidence preservation; rebooting or deleting destroys artifacts needed for scoping.

</details>

**Debrief.** Fixed-interval (jittered) outbound sessions are a hallmark of C2 beaconing. Exam tie-ins: IoCs, network vs host indicators, order of volatility, containment before eradication.

---

## LAB-119

### Beacon Hunt: sshd-keygen on edi-gw

- **Domain:** 4.0 Security Operations
- **Difficulty:** Incident Responder · ~22 min
- **Skills/tools:** netstat, ps, tcpdump, iptables, C2
- **Prompt:** `root@edi-gw:~#`

**Scenario.** Wide World Importers: NetFlow analytics flagged edi-gw (10.90.2.20) for a long-lived, periodic outbound session to 45.155.205.233 on port 22. No EDR is deployed on this server. You have a root shell and a 10-minute capture (beacon.pcap). Attribute the connection to a process, characterise the beaconing and contain egress without destroying volatile evidence.

**Topology**

```text
  edi-gw (10.90.2.20) ──> core ──> egress-fw ──> Internet (45.155.205.233:22)
```

**Evidence files:** `netflow_alert.txt`, `ir-playbook.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | List active connections with owning processes. | Command |
| 2 | Submit the C2 server IP address. | Submit |
| 3 | Submit the full on-disk path of the implant. | Submit |
| 4 | Read beacon.pcap with tcpdump and submit the beacon interval in seconds (the average; it has jitter). | Submit |
| 5 | Contain egress to the C2 with an OUTPUT DROP rule (do not kill the process yet). | Command |
| 6 | Hash the implant with sha256sum for the IOC report. | Command |
| 7 | Choose the next IR step in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. netstat -antp shows the PID/program talking to 45.155.205.233.
2. ps aux | grep 4096 gives the path. In the pcap, subtract consecutive outbound timestamps.
3. Interval ≈ 180 s. Contain: iptables -A OUTPUT -d 45.155.205.233 -j DROP

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `netstat -antp` |  |
| 2 | `submit 45.155.205.233` |  |
| 3 | `ps aux \| grep 4096` |  |
| 4 | `submit /run/user/1001/sshd-keygen` |  |
| 5 | `tcpdump -nn -r beacon.pcap` |  |
| 6 | `submit 180` |  |
| 7 | `iptables -A OUTPUT -d 45.155.205.233 -j DROP` |  |
| 8 | `sha256sum /run/user/1001/sshd-keygen` |  |
| 9 | `Remediation r1 → D` | Capture memory and /proc evidence, image the disk and hash everything, then eradicate (kill, remove persistence, rebuild) and recover |

**Remediation r1:** Egress is blocked. What comes next according to the playbook?

Answer: **D. Capture memory and /proc evidence, image the disk and hash everything, then eradicate (kill, remove persistence, rebuild) and recover**

Order of volatility: memory first (the implant may only exist fully in RAM), then disk, with chain of custody. Eradication follows evidence preservation; rebooting or deleting destroys artifacts needed for scoping.

</details>

**Debrief.** Fixed-interval (jittered) outbound sessions are a hallmark of C2 beaconing. Exam tie-ins: IoCs, network vs host indicators, order of volatility, containment before eradication.

---

## LAB-120

### Beacon Hunt: python3.11-ext on lims-app

- **Domain:** 4.0 Security Operations
- **Difficulty:** Incident Responder · ~14 min
- **Skills/tools:** netstat, ps, tcpdump, iptables, C2
- **Prompt:** `root@lims-app:~#`

**Scenario.** Trey Research: NetFlow analytics flagged lims-app (10.55.7.10) for a long-lived, periodic outbound session to 185.141.62.123 on port 443. No EDR is deployed on this server. You have a root shell and a 10-minute capture (beacon.pcap). Attribute the connection to a process, characterise the beaconing and contain egress without destroying volatile evidence.

**Topology**

```text
  lims-app (10.55.7.10) ──> core ──> egress-fw ──> Internet (185.141.62.123:443)
```

**Evidence files:** `netflow_alert.txt`, `ir-playbook.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | List active connections with owning processes. | Command |
| 2 | Submit the C2 server IP address. | Submit |
| 3 | Submit the full on-disk path of the implant. | Submit |
| 4 | Read beacon.pcap with tcpdump and submit the beacon interval in seconds (the average; it has jitter). | Submit |
| 5 | Contain egress to the C2 with an OUTPUT DROP rule (do not kill the process yet). | Command |
| 6 | Hash the implant with sha256sum for the IOC report. | Command |
| 7 | Choose the next IR step in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. netstat -antp shows the PID/program talking to 185.141.62.123.
2. ps aux | grep 8812 gives the path. In the pcap, subtract consecutive outbound timestamps.
3. Interval ≈ 240 s. Contain: iptables -A OUTPUT -d 185.141.62.123 -j DROP

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `netstat -antp` |  |
| 2 | `submit 185.141.62.123` |  |
| 3 | `ps aux \| grep 8812` |  |
| 4 | `submit /srv/lims/venv/bin/python3.11-ext` |  |
| 5 | `tcpdump -nn -r beacon.pcap` |  |
| 6 | `submit 240` |  |
| 7 | `iptables -A OUTPUT -d 185.141.62.123 -j DROP` |  |
| 8 | `sha256sum /srv/lims/venv/bin/python3.11-ext` |  |
| 9 | `Remediation r1 → A` | Capture memory and /proc evidence, image the disk and hash everything, then eradicate (kill, remove persistence, rebuild) and recover |

**Remediation r1:** Egress is blocked. What comes next according to the playbook?

Answer: **A. Capture memory and /proc evidence, image the disk and hash everything, then eradicate (kill, remove persistence, rebuild) and recover**

Order of volatility: memory first (the implant may only exist fully in RAM), then disk, with chain of custody. Eradication follows evidence preservation; rebooting or deleting destroys artifacts needed for scoping.

</details>

**Debrief.** Fixed-interval (jittered) outbound sessions are a hallmark of C2 beaconing. Exam tie-ins: IoCs, network vs host indicators, order of volatility, containment before eradication.

---

## LAB-121

### LOLBin Alert: bitsadmin on NW-RN-042

- **Domain:** 4.0 Security Operations
- **Difficulty:** Beginner · ~12 min
- **Skills/tools:** bitsadmin, Sysmon, living off the land, findstr, IoC
- **Prompt:** `C:\IR\NW-RN-042>`

**Scenario.** Northwind Health: a detection rule fired on NW-RN-042 because the signed Windows binary bitsadmin was used in an unusual way. Review the Sysmon export, establish process lineage, hash the dropped file, match it to threat intel and identify persistence.

**Topology**

```text
  NW-RN-042 (user: k.alvarez) ──> proxy ──> Internet
  Telemetry: Sysmon → SIEM; exported to C:\IR\NW-RN-042
```

**Evidence files:** `sysmon_events.txt`, `ioc_feed.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Search sysmon_events.txt for bitsadmin activity. | Command |
| 2 | Submit the parent process that launched bitsadmin. | Submit |
| 3 | Hash the dropped file with SHA256 (certutil -hashfile or Get-FileHash). | Command |
| 4 | Match the hash in ioc_feed.txt and submit the malware family. | Submit |
| 5 | Submit the name of the persistence entry (Run key). | Submit |
| 6 | Choose the immediate response in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. findstr /i bitsadmin sysmon_events.txt — then read ParentImage.
2. certutil -hashfile C:\Users\Public\upd.exe SHA256, then findstr <first chars of hash> ioc_feed.txt
3. Answers: EXCEL.EXE, Formbook, UpdSvc.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `findstr /i bitsadmin sysmon_events.txt` |  |
| 2 | `submit EXCEL.EXE` |  |
| 3 | `certutil -hashfile C:\Users\Public\upd.exe SHA256` |  |
| 4 | `findstr bcb06e7cc4a9 ioc_feed.txt` |  |
| 5 | `submit Formbook` |  |
| 6 | `submit UpdSvc` |  |
| 7 | `Remediation r1 → A` | Isolate the endpoint via EDR, reset k.alvarez credentials from a clean device, block the hash/C2 enterprise-wide and remove the run key |

**Remediation r1:** Best immediate response for NW-RN-042?

Answer: **A. Isolate the endpoint via EDR, reset k.alvarez credentials from a clean device, block the hash/C2 enterprise-wide and remove the run key**

LOLBins are signed OS components, so you cannot simply remove them; constrain them with application control and ASR rules. Isolation stops further damage while preserving evidence; persistence and stolen credentials must also be addressed.

</details>

**Debrief.** EXCEL.EXE → bitsadmin → C:\Users\Public\upd.exe → Run key. Exam tie-ins: living-off-the-land techniques, process lineage, hashing for IoC matching, persistence mechanisms, EDR isolation and application control.

---

## LAB-122

### LOLBin Alert: mshta on CL-DISP-07

- **Domain:** 4.0 Security Operations
- **Difficulty:** Beginner · ~15 min
- **Skills/tools:** mshta, Sysmon, living off the land, findstr, IoC
- **Prompt:** `C:\IR\CL-DISP-07>`

**Scenario.** Contoso Logistics: a detection rule fired on CL-DISP-07 because the signed Windows binary mshta was used in an unusual way. Review the Sysmon export, establish process lineage, hash the dropped file, match it to threat intel and identify persistence.

**Topology**

```text
  CL-DISP-07 (user: r.osei) ──> proxy ──> Internet
  Telemetry: Sysmon → SIEM; exported to C:\IR\CL-DISP-07
```

**Evidence files:** `sysmon_events.txt`, `ioc_feed.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Search sysmon_events.txt for mshta activity. | Command |
| 2 | Submit the parent process that launched mshta. | Submit |
| 3 | Hash the dropped file with SHA256 (certutil -hashfile or Get-FileHash). | Command |
| 4 | Match the hash in ioc_feed.txt and submit the malware family. | Submit |
| 5 | Submit the name of the persistence entry (Scheduled task). | Submit |
| 6 | Choose the immediate response in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. findstr /i mshta sysmon_events.txt — then read ParentImage.
2. certutil -hashfile C:\Users\r.osei\AppData\Local\Temp\inv.exe SHA256, then findstr <first chars of hash> ioc_feed.txt
3. Answers: OUTLOOK.EXE, Lumma Stealer, ContosoSync.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `findstr /i mshta sysmon_events.txt` |  |
| 2 | `submit OUTLOOK.EXE` |  |
| 3 | `certutil -hashfile C:\Users\r.osei\AppData\Local\Temp\inv.exe SHA256` |  |
| 4 | `findstr 4ccfbf69af80 ioc_feed.txt` |  |
| 5 | `submit Lumma Stealer` |  |
| 6 | `submit ContosoSync` |  |
| 7 | `Remediation r1 → B` | Isolate the endpoint via EDR, reset r.osei credentials from a clean device, block the hash/C2 enterprise-wide and remove the scheduled task |

**Remediation r1:** Best immediate response for CL-DISP-07?

Answer: **B. Isolate the endpoint via EDR, reset r.osei credentials from a clean device, block the hash/C2 enterprise-wide and remove the scheduled task**

LOLBins are signed OS components, so you cannot simply remove them; constrain them with application control and ASR rules. Isolation stops further damage while preserving evidence; persistence and stolen credentials must also be addressed.

</details>

**Debrief.** OUTLOOK.EXE → mshta → C:\Users\r.osei\AppData\Local\Temp\inv.exe → Scheduled task. Exam tie-ins: living-off-the-land techniques, process lineage, hashing for IoC matching, persistence mechanisms, EDR isolation and application control.

---

## LAB-123

### LOLBin Alert: regsvr32 on FB-TELLER-11

- **Domain:** 4.0 Security Operations
- **Difficulty:** Beginner · ~18 min
- **Skills/tools:** regsvr32, Sysmon, living off the land, findstr, IoC
- **Prompt:** `C:\IR\FB-TELLER-11>`

**Scenario.** Fabrikam Bank: a detection rule fired on FB-TELLER-11 because the signed Windows binary regsvr32 was used in an unusual way. Review the Sysmon export, establish process lineage, hash the dropped file, match it to threat intel and identify persistence.

**Topology**

```text
  FB-TELLER-11 (user: m.ito) ──> proxy ──> Internet
  Telemetry: Sysmon → SIEM; exported to C:\IR\FB-TELLER-11
```

**Evidence files:** `sysmon_events.txt`, `ioc_feed.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Search sysmon_events.txt for regsvr32 activity. | Command |
| 2 | Submit the parent process that launched regsvr32. | Submit |
| 3 | Hash the dropped file with SHA256 (certutil -hashfile or Get-FileHash). | Command |
| 4 | Match the hash in ioc_feed.txt and submit the malware family. | Submit |
| 5 | Submit the name of the persistence entry (Service). | Submit |
| 6 | Choose the immediate response in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. findstr /i regsvr32 sysmon_events.txt — then read ParentImage.
2. certutil -hashfile C:\ProgramData\x64\svc.dll SHA256, then findstr <first chars of hash> ioc_feed.txt
3. Answers: WINWORD.EXE, Cobalt Strike, FbUpdateSvc.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `findstr /i regsvr32 sysmon_events.txt` |  |
| 2 | `submit WINWORD.EXE` |  |
| 3 | `certutil -hashfile C:\ProgramData\x64\svc.dll SHA256` |  |
| 4 | `findstr 5dbbbaf7ef1a ioc_feed.txt` |  |
| 5 | `submit Cobalt Strike` |  |
| 6 | `submit FbUpdateSvc` |  |
| 7 | `Remediation r1 → C` | Isolate the endpoint via EDR, reset m.ito credentials from a clean device, block the hash/C2 enterprise-wide and remove the service |

**Remediation r1:** Best immediate response for FB-TELLER-11?

Answer: **C. Isolate the endpoint via EDR, reset m.ito credentials from a clean device, block the hash/C2 enterprise-wide and remove the service**

LOLBins are signed OS components, so you cannot simply remove them; constrain them with application control and ASR rules. Isolation stops further damage while preserving evidence; persistence and stolen credentials must also be addressed.

</details>

**Debrief.** WINWORD.EXE → regsvr32 → C:\ProgramData\x64\svc.dll → Service. Exam tie-ins: living-off-the-land techniques, process lineage, hashing for IoC matching, persistence mechanisms, EDR isolation and application control.

---

## LAB-124

### LOLBin Alert: rundll32 on TT-MKT-03

- **Domain:** 4.0 Security Operations
- **Difficulty:** Intermediate · ~12 min
- **Skills/tools:** rundll32, Sysmon, living off the land, findstr, IoC
- **Prompt:** `C:\IR\TT-MKT-03>`

**Scenario.** Tailspin Toys: a detection rule fired on TT-MKT-03 because the signed Windows binary rundll32 was used in an unusual way. Review the Sysmon export, establish process lineage, hash the dropped file, match it to threat intel and identify persistence.

**Topology**

```text
  TT-MKT-03 (user: l.berg) ──> proxy ──> Internet
  Telemetry: Sysmon → SIEM; exported to C:\IR\TT-MKT-03
```

**Evidence files:** `sysmon_events.txt`, `ioc_feed.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Search sysmon_events.txt for rundll32 activity. | Command |
| 2 | Submit the parent process that launched rundll32. | Submit |
| 3 | Hash the dropped file with SHA256 (certutil -hashfile or Get-FileHash). | Command |
| 4 | Match the hash in ioc_feed.txt and submit the malware family. | Submit |
| 5 | Submit the name of the persistence entry (Run key). | Submit |
| 6 | Choose the immediate response in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. findstr /i rundll32 sysmon_events.txt — then read ParentImage.
2. certutil -hashfile C:\Users\l.berg\Downloads\invoice.dll SHA256, then findstr <first chars of hash> ioc_feed.txt
3. Answers: explorer.exe, QakBot, Mktg.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `findstr /i rundll32 sysmon_events.txt` |  |
| 2 | `submit explorer.exe` |  |
| 3 | `certutil -hashfile C:\Users\l.berg\Downloads\invoice.dll SHA256` |  |
| 4 | `findstr a22035253646 ioc_feed.txt` |  |
| 5 | `submit QakBot` |  |
| 6 | `submit Mktg` |  |
| 7 | `Remediation r1 → D` | Isolate the endpoint via EDR, reset l.berg credentials from a clean device, block the hash/C2 enterprise-wide and remove the run key |

**Remediation r1:** Best immediate response for TT-MKT-03?

Answer: **D. Isolate the endpoint via EDR, reset l.berg credentials from a clean device, block the hash/C2 enterprise-wide and remove the run key**

LOLBins are signed OS components, so you cannot simply remove them; constrain them with application control and ASR rules. Isolation stops further damage while preserving evidence; persistence and stolen credentials must also be addressed.

</details>

**Debrief.** explorer.exe → rundll32 → C:\Users\l.berg\Downloads\invoice.dll → Run key. Exam tie-ins: living-off-the-land techniques, process lineage, hashing for IoC matching, persistence mechanisms, EDR isolation and application control.

---

## LAB-125

### LOLBin Alert: powershell on AE-ENG-21

- **Domain:** 4.0 Security Operations
- **Difficulty:** Intermediate · ~15 min
- **Skills/tools:** powershell, Sysmon, living off the land, findstr, IoC
- **Prompt:** `C:\IR\AE-ENG-21>`

**Scenario.** Adatum Energy: a detection rule fired on AE-ENG-21 because the signed Windows binary powershell was used in an unusual way. Review the Sysmon export, establish process lineage, hash the dropped file, match it to threat intel and identify persistence.

**Topology**

```text
  AE-ENG-21 (user: p.schmidt) ──> proxy ──> Internet
  Telemetry: Sysmon → SIEM; exported to C:\IR\AE-ENG-21
```

**Evidence files:** `sysmon_events.txt`, `ioc_feed.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Search sysmon_events.txt for powershell activity. | Command |
| 2 | Submit the parent process that launched powershell. | Submit |
| 3 | Hash the dropped file with SHA256 (certutil -hashfile or Get-FileHash). | Command |
| 4 | Match the hash in ioc_feed.txt and submit the malware family. | Submit |
| 5 | Submit the name of the persistence entry (WMI subscription). | Submit |
| 6 | Find the decoded ScriptBlock (EventID 4104) and submit the download host IP. | Submit |
| 7 | Choose the immediate response in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. findstr /i powershell sysmon_events.txt — then read ParentImage.
2. certutil -hashfile C:\Users\p.schmidt\AppData\Roaming\a.ps1 SHA256, then findstr <first chars of hash> ioc_feed.txt
3. Answers: WINWORD.EXE, AsyncRAT, AdatumUpd.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `findstr /i powershell sysmon_events.txt` |  |
| 2 | `submit WINWORD.EXE` |  |
| 3 | `certutil -hashfile C:\Users\p.schmidt\AppData\Roaming\a.ps1 SHA256` |  |
| 4 | `findstr 00943398d6a4 ioc_feed.txt` |  |
| 5 | `submit AsyncRAT` |  |
| 6 | `submit AdatumUpd` |  |
| 7 | `findstr 4104 sysmon_events.txt` |  |
| 8 | `submit 185.100.87.202` |  |
| 9 | `Remediation r1 → A` | Isolate the endpoint via EDR, reset p.schmidt credentials from a clean device, block the hash/C2 enterprise-wide and remove the wmi subscription |

**Remediation r1:** Best immediate response for AE-ENG-21?

Answer: **A. Isolate the endpoint via EDR, reset p.schmidt credentials from a clean device, block the hash/C2 enterprise-wide and remove the wmi subscription**

LOLBins are signed OS components, so you cannot simply remove them; constrain them with application control and ASR rules. Isolation stops further damage while preserving evidence; persistence and stolen credentials must also be addressed.

</details>

**Debrief.** WINWORD.EXE → powershell → C:\Users\p.schmidt\AppData\Roaming\a.ps1 → WMI subscription. Exam tie-ins: living-off-the-land techniques, process lineage, hashing for IoC matching, persistence mechanisms, EDR isolation and application control.

---

## LAB-126

### LOLBin Alert: msiexec on LW-DEV-88

- **Domain:** 4.0 Security Operations
- **Difficulty:** Intermediate · ~18 min
- **Skills/tools:** msiexec, Sysmon, living off the land, findstr, IoC
- **Prompt:** `C:\IR\LW-DEV-88>`

**Scenario.** Litware Labs: a detection rule fired on LW-DEV-88 because the signed Windows binary msiexec was used in an unusual way. Review the Sysmon export, establish process lineage, hash the dropped file, match it to threat intel and identify persistence.

**Topology**

```text
  LW-DEV-88 (user: j.wu) ──> proxy ──> Internet
  Telemetry: Sysmon → SIEM; exported to C:\IR\LW-DEV-88
```

**Evidence files:** `sysmon_events.txt`, `ioc_feed.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Search sysmon_events.txt for msiexec activity. | Command |
| 2 | Submit the parent process that launched msiexec. | Submit |
| 3 | Hash the dropped file with SHA256 (certutil -hashfile or Get-FileHash). | Command |
| 4 | Match the hash in ioc_feed.txt and submit the malware family. | Submit |
| 5 | Submit the name of the persistence entry (Startup folder). | Submit |
| 6 | Choose the immediate response in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. findstr /i msiexec sysmon_events.txt — then read ParentImage.
2. certutil -hashfile C:\Windows\Installer\8f1a2.msi SHA256, then findstr <first chars of hash> ioc_feed.txt
3. Answers: chrome.exe, DarkGate, teams.lnk.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `findstr /i msiexec sysmon_events.txt` |  |
| 2 | `submit chrome.exe` |  |
| 3 | `certutil -hashfile C:\Windows\Installer\8f1a2.msi SHA256` |  |
| 4 | `findstr 76c6df3b6fb0 ioc_feed.txt` |  |
| 5 | `submit DarkGate` |  |
| 6 | `submit teams.lnk` |  |
| 7 | `Remediation r1 → B` | Isolate the endpoint via EDR, reset j.wu credentials from a clean device, block the hash/C2 enterprise-wide and remove the startup folder |

**Remediation r1:** Best immediate response for LW-DEV-88?

Answer: **B. Isolate the endpoint via EDR, reset j.wu credentials from a clean device, block the hash/C2 enterprise-wide and remove the startup folder**

LOLBins are signed OS components, so you cannot simply remove them; constrain them with application control and ASR rules. Isolation stops further damage while preserving evidence; persistence and stolen credentials must also be addressed.

</details>

**Debrief.** chrome.exe → msiexec → C:\Windows\Installer\8f1a2.msi → Startup folder. Exam tie-ins: living-off-the-land techniques, process lineage, hashing for IoC matching, persistence mechanisms, EDR isolation and application control.

---

## LAB-127

### LOLBin Alert: wmic on PI-ADJ-15

- **Domain:** 4.0 Security Operations
- **Difficulty:** Intermediate · ~12 min
- **Skills/tools:** wmic, Sysmon, living off the land, findstr, IoC
- **Prompt:** `C:\IR\PI-ADJ-15>`

**Scenario.** Proseware Insurance: a detection rule fired on PI-ADJ-15 because the signed Windows binary wmic was used in an unusual way. Review the Sysmon export, establish process lineage, hash the dropped file, match it to threat intel and identify persistence.

**Topology**

```text
  PI-ADJ-15 (user: c.dunn) ──> proxy ──> Internet
  Telemetry: Sysmon → SIEM; exported to C:\IR\PI-ADJ-15
```

**Evidence files:** `sysmon_events.txt`, `ioc_feed.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Search sysmon_events.txt for wmic activity. | Command |
| 2 | Submit the parent process that launched wmic. | Submit |
| 3 | Hash the dropped file with SHA256 (certutil -hashfile or Get-FileHash). | Command |
| 4 | Match the hash in ioc_feed.txt and submit the malware family. | Submit |
| 5 | Submit the name of the persistence entry (Run key). | Submit |
| 6 | Choose the immediate response in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. findstr /i wmic sysmon_events.txt — then read ParentImage.
2. certutil -hashfile C:\Users\Public\p.exe SHA256, then findstr <first chars of hash> ioc_feed.txt
3. Answers: cmd.exe, Remcos, Remcos.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `findstr /i wmic sysmon_events.txt` |  |
| 2 | `submit cmd.exe` |  |
| 3 | `certutil -hashfile C:\Users\Public\p.exe SHA256` |  |
| 4 | `findstr 0c409495a231 ioc_feed.txt` |  |
| 5 | `submit Remcos` |  |
| 6 | `submit Remcos` |  |
| 7 | `Remediation r1 → C` | Isolate the endpoint via EDR, reset c.dunn credentials from a clean device, block the hash/C2 enterprise-wide and remove the run key |

**Remediation r1:** Best immediate response for PI-ADJ-15?

Answer: **C. Isolate the endpoint via EDR, reset c.dunn credentials from a clean device, block the hash/C2 enterprise-wide and remove the run key**

LOLBins are signed OS components, so you cannot simply remove them; constrain them with application control and ASR rules. Isolation stops further damage while preserving evidence; persistence and stolen credentials must also be addressed.

</details>

**Debrief.** cmd.exe → wmic → C:\Users\Public\p.exe → Run key. Exam tie-ins: living-off-the-land techniques, process lineage, hashing for IoC matching, persistence mechanisms, EDR isolation and application control.

---

## LAB-128

### LOLBin Alert: certutil on WG-MGR-02

- **Domain:** 4.0 Security Operations
- **Difficulty:** Incident Responder · ~15 min
- **Skills/tools:** certutil, Sysmon, living off the land, findstr, IoC
- **Prompt:** `C:\IR\WG-MGR-02>`

**Scenario.** Woodgrove Retail: a detection rule fired on WG-MGR-02 because the signed Windows binary certutil was used in an unusual way. Review the Sysmon export, establish process lineage, hash the dropped file, match it to threat intel and identify persistence.

**Topology**

```text
  WG-MGR-02 (user: a.ross) ──> proxy ──> Internet
  Telemetry: Sysmon → SIEM; exported to C:\IR\WG-MGR-02
```

**Evidence files:** `sysmon_events.txt`, `ioc_feed.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Search sysmon_events.txt for certutil activity. | Command |
| 2 | Submit the parent process that launched certutil. | Submit |
| 3 | Hash the dropped file with SHA256 (certutil -hashfile or Get-FileHash). | Command |
| 4 | Match the hash in ioc_feed.txt and submit the malware family. | Submit |
| 5 | Submit the name of the persistence entry (Scheduled task). | Submit |
| 6 | Choose the immediate response in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. findstr /i certutil sysmon_events.txt — then read ParentImage.
2. certutil -hashfile C:\Users\Public\a.exe SHA256, then findstr <first chars of hash> ioc_feed.txt
3. Answers: WINWORD.EXE, RedLine, WGHelper.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `findstr /i certutil sysmon_events.txt` |  |
| 2 | `submit WINWORD.EXE` |  |
| 3 | `certutil -hashfile C:\Users\Public\a.exe SHA256` |  |
| 4 | `findstr 0c1c1b2dded0 ioc_feed.txt` |  |
| 5 | `submit RedLine` |  |
| 6 | `submit WGHelper` |  |
| 7 | `Remediation r1 → D` | Isolate the endpoint via EDR, reset a.ross credentials from a clean device, block the hash/C2 enterprise-wide and remove the scheduled task |

**Remediation r1:** Best immediate response for WG-MGR-02?

Answer: **D. Isolate the endpoint via EDR, reset a.ross credentials from a clean device, block the hash/C2 enterprise-wide and remove the scheduled task**

LOLBins are signed OS components, so you cannot simply remove them; constrain them with application control and ASR rules. Isolation stops further damage while preserving evidence; persistence and stolen credentials must also be addressed.

</details>

**Debrief.** WINWORD.EXE → certutil → C:\Users\Public\a.exe → Scheduled task. Exam tie-ins: living-off-the-land techniques, process lineage, hashing for IoC matching, persistence mechanisms, EDR isolation and application control.

---

## LAB-129

### LOLBin Alert: installutil on WWI-FIN-04

- **Domain:** 4.0 Security Operations
- **Difficulty:** Incident Responder · ~18 min
- **Skills/tools:** installutil, Sysmon, living off the land, findstr, IoC
- **Prompt:** `C:\IR\WWI-FIN-04>`

**Scenario.** Wide World Importers: a detection rule fired on WWI-FIN-04 because the signed Windows binary installutil was used in an unusual way. Review the Sysmon export, establish process lineage, hash the dropped file, match it to threat intel and identify persistence.

**Topology**

```text
  WWI-FIN-04 (user: s.khan) ──> proxy ──> Internet
  Telemetry: Sysmon → SIEM; exported to C:\IR\WWI-FIN-04
```

**Evidence files:** `sysmon_events.txt`, `ioc_feed.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Search sysmon_events.txt for installutil activity. | Command |
| 2 | Submit the parent process that launched installutil. | Submit |
| 3 | Hash the dropped file with SHA256 (certutil -hashfile or Get-FileHash). | Command |
| 4 | Match the hash in ioc_feed.txt and submit the malware family. | Submit |
| 5 | Submit the name of the persistence entry (Service). | Submit |
| 6 | Choose the immediate response in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. findstr /i installutil sysmon_events.txt — then read ParentImage.
2. certutil -hashfile C:\Users\Public\inst.dll SHA256, then findstr <first chars of hash> ioc_feed.txt
3. Answers: powershell.exe, njRAT, WwiPrint.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `findstr /i installutil sysmon_events.txt` |  |
| 2 | `submit powershell.exe` |  |
| 3 | `certutil -hashfile C:\Users\Public\inst.dll SHA256` |  |
| 4 | `findstr f4af359cee61 ioc_feed.txt` |  |
| 5 | `submit njRAT` |  |
| 6 | `submit WwiPrint` |  |
| 7 | `Remediation r1 → A` | Isolate the endpoint via EDR, reset s.khan credentials from a clean device, block the hash/C2 enterprise-wide and remove the service |

**Remediation r1:** Best immediate response for WWI-FIN-04?

Answer: **A. Isolate the endpoint via EDR, reset s.khan credentials from a clean device, block the hash/C2 enterprise-wide and remove the service**

LOLBins are signed OS components, so you cannot simply remove them; constrain them with application control and ASR rules. Isolation stops further damage while preserving evidence; persistence and stolen credentials must also be addressed.

</details>

**Debrief.** powershell.exe → installutil → C:\Users\Public\inst.dll → Service. Exam tie-ins: living-off-the-land techniques, process lineage, hashing for IoC matching, persistence mechanisms, EDR isolation and application control.

---

## LAB-130

### LOLBin Alert: schtasks on TR-SCI-33

- **Domain:** 4.0 Security Operations
- **Difficulty:** Incident Responder · ~12 min
- **Skills/tools:** schtasks, Sysmon, living off the land, findstr, IoC
- **Prompt:** `C:\IR\TR-SCI-33>`

**Scenario.** Trey Research: a detection rule fired on TR-SCI-33 because the signed Windows binary schtasks was used in an unusual way. Review the Sysmon export, establish process lineage, hash the dropped file, match it to threat intel and identify persistence.

**Topology**

```text
  TR-SCI-33 (user: h.park) ──> proxy ──> Internet
  Telemetry: Sysmon → SIEM; exported to C:\IR\TR-SCI-33
```

**Evidence files:** `sysmon_events.txt`, `ioc_feed.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Search sysmon_events.txt for schtasks activity. | Command |
| 2 | Submit the parent process that launched schtasks. | Submit |
| 3 | Hash the dropped file with SHA256 (certutil -hashfile or Get-FileHash). | Command |
| 4 | Match the hash in ioc_feed.txt and submit the malware family. | Submit |
| 5 | Submit the name of the persistence entry (Scheduled task). | Submit |
| 6 | Choose the immediate response in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. findstr /i schtasks sysmon_events.txt — then read ParentImage.
2. certutil -hashfile C:\Users\Public\ts.exe SHA256, then findstr <first chars of hash> ioc_feed.txt
3. Answers: cmd.exe, Agent Tesla, TreySync.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `findstr /i schtasks sysmon_events.txt` |  |
| 2 | `submit cmd.exe` |  |
| 3 | `certutil -hashfile C:\Users\Public\ts.exe SHA256` |  |
| 4 | `findstr 0655e01cab82 ioc_feed.txt` |  |
| 5 | `submit Agent Tesla` |  |
| 6 | `submit TreySync` |  |
| 7 | `Remediation r1 → B` | Isolate the endpoint via EDR, reset h.park credentials from a clean device, block the hash/C2 enterprise-wide and remove the scheduled task |

**Remediation r1:** Best immediate response for TR-SCI-33?

Answer: **B. Isolate the endpoint via EDR, reset h.park credentials from a clean device, block the hash/C2 enterprise-wide and remove the scheduled task**

LOLBins are signed OS components, so you cannot simply remove them; constrain them with application control and ASR rules. Isolation stops further damage while preserving evidence; persistence and stolen credentials must also be addressed.

</details>

**Debrief.** cmd.exe → schtasks → C:\Users\Public\ts.exe → Scheduled task. Exam tie-ins: living-off-the-land techniques, process lineage, hashing for IoC matching, persistence mechanisms, EDR isolation and application control.

---

## LAB-131

### DNS Tunneling: Exfil via cdn-telemetry.net

- **Domain:** 4.0 Security Operations
- **Difficulty:** Beginner · ~12 min
- **Skills/tools:** dns, exfiltration, awk, sinkhole
- **Prompt:** `root@resolver01:/var/log/unbound#`

**Scenario.** Northwind Health: the DLP team sees no large uploads, yet a sensitive file appeared on a paste site. The internal resolver query log for the morning has been staged. Look for data encoded in DNS queries, identify the source host and tunnel domain, and sinkhole it.

**Topology**

```text
  clients ──udp/53──> resolver01 (unbound, logs to dns.log) ──> Internet
  Suspected exfil window: 09:00–10:00
```

**Evidence files:** `dns.log`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Review dns.log for unusually long or random-looking queries. | Command |
| 2 | Submit the parent domain receiving the encoded subdomains. | Submit |
| 3 | Submit the internal client IP generating them. | Submit |
| 4 | Submit the DNS record type used for the tunnel. | Submit |
| 5 | Sinkhole the domain on the internal resolver (append an unbound local-zone always_nxdomain entry). | Command |
| 6 | Choose the preventive control in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. awk '{print $6}' dns.log | sort | uniq -c | sort -nr | head   (field 6 is the query name)
2. Look for long hex labels under one parent domain; grep that domain to see the client and record type.
3. Answers: cdn-telemetry.net, 10.40.11.23, TXT. Sinkhole: echo 'local-zone: "cdn-telemetry.net." always_nxdomain' >> /etc/unbound/unbound.conf.d/blocklist.conf

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `awk '{print $6}' dns.log \| sort \| uniq -c \| sort -nr \| head` |  |
| 2 | `grep cdn-telemetry.net dns.log` |  |
| 3 | `submit cdn-telemetry.net` |  |
| 4 | `submit 10.40.11.23` |  |
| 5 | `submit TXT` |  |
| 6 | `echo 'local-zone: "cdn-telemetry.net." always_nxdomain' >> /etc/unbound/unbound.conf.d/blocklist.conf` |  |
| 7 | `Remediation r1 → B` | Force all clients to use internal resolvers (block outbound 53/853/DoH to the internet) and inspect queries with DNS security analytics for entropy/length anomalies |

**Remediation r1:** What prevents DNS tunneling from bypassing egress controls in the future?

Answer: **B. Force all clients to use internal resolvers (block outbound 53/853/DoH to the internet) and inspect queries with DNS security analytics for entropy/length anomalies**

Tunnels encode data in query names and records. Centralizing DNS through monitored resolvers, blocking direct external DNS/DoH, and alerting on high-entropy, high-volume subdomains detects and stops it. DNSSEC protects integrity of answers, not exfiltration.

</details>

**Debrief.** High-entropy subdomains to a single parent domain, from one client, at a steady rate = DNS tunneling. Exam tie-ins: data exfiltration techniques, DNS filtering/sinkholing, network indicators and egress control.

---

## LAB-132

### DNS Tunneling: Exfil via updates-ms.org

- **Domain:** 4.0 Security Operations
- **Difficulty:** Beginner · ~15 min
- **Skills/tools:** dns, exfiltration, awk, sinkhole
- **Prompt:** `root@resolver01:/var/log/unbound#`

**Scenario.** Contoso Logistics: the DLP team sees no large uploads, yet a sensitive file appeared on a paste site. The internal resolver query log for the morning has been staged. Look for data encoded in DNS queries, identify the source host and tunnel domain, and sinkhole it.

**Topology**

```text
  clients ──udp/53──> resolver01 (unbound, logs to dns.log) ──> Internet
  Suspected exfil window: 09:00–10:00
```

**Evidence files:** `dns.log`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Review dns.log for unusually long or random-looking queries. | Command |
| 2 | Submit the parent domain receiving the encoded subdomains. | Submit |
| 3 | Submit the internal client IP generating them. | Submit |
| 4 | Submit the DNS record type used for the tunnel. | Submit |
| 5 | Sinkhole the domain on the internal resolver (append an unbound local-zone always_nxdomain entry). | Command |
| 6 | Choose the preventive control in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. awk '{print $6}' dns.log | sort | uniq -c | sort -nr | head   (field 6 is the query name)
2. Look for long hex labels under one parent domain; grep that domain to see the client and record type.
3. Answers: updates-ms.org, 10.22.7.41, A. Sinkhole: echo 'local-zone: "updates-ms.org." always_nxdomain' >> /etc/unbound/unbound.conf.d/blocklist.conf

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `awk '{print $6}' dns.log \| sort \| uniq -c \| sort -nr \| head` |  |
| 2 | `grep updates-ms.org dns.log` |  |
| 3 | `submit updates-ms.org` |  |
| 4 | `submit 10.22.7.41` |  |
| 5 | `submit A` |  |
| 6 | `echo 'local-zone: "updates-ms.org." always_nxdomain' >> /etc/unbound/unbound.conf.d/blocklist.conf` |  |
| 7 | `Remediation r1 → C` | Force all clients to use internal resolvers (block outbound 53/853/DoH to the internet) and inspect queries with DNS security analytics for entropy/length anomalies |

**Remediation r1:** What prevents DNS tunneling from bypassing egress controls in the future?

Answer: **C. Force all clients to use internal resolvers (block outbound 53/853/DoH to the internet) and inspect queries with DNS security analytics for entropy/length anomalies**

Tunnels encode data in query names and records. Centralizing DNS through monitored resolvers, blocking direct external DNS/DoH, and alerting on high-entropy, high-volume subdomains detects and stops it. DNSSEC protects integrity of answers, not exfiltration.

</details>

**Debrief.** High-entropy subdomains to a single parent domain, from one client, at a steady rate = DNS tunneling. Exam tie-ins: data exfiltration techniques, DNS filtering/sinkholing, network indicators and egress control.

---

## LAB-133

### DNS Tunneling: Exfil via fbk-analytics.com

- **Domain:** 4.0 Security Operations
- **Difficulty:** Beginner · ~18 min
- **Skills/tools:** dns, exfiltration, awk, sinkhole
- **Prompt:** `root@resolver01:/var/log/unbound#`

**Scenario.** Fabrikam Bank: the DLP team sees no large uploads, yet a sensitive file appeared on a paste site. The internal resolver query log for the morning has been staged. Look for data encoded in DNS queries, identify the source host and tunnel domain, and sinkhole it.

**Topology**

```text
  clients ──udp/53──> resolver01 (unbound, logs to dns.log) ──> Internet
  Suspected exfil window: 09:00–10:00
```

**Evidence files:** `dns.log`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Review dns.log for unusually long or random-looking queries. | Command |
| 2 | Submit the parent domain receiving the encoded subdomains. | Submit |
| 3 | Submit the internal client IP generating them. | Submit |
| 4 | Submit the DNS record type used for the tunnel. | Submit |
| 5 | Sinkhole the domain on the internal resolver (append an unbound local-zone always_nxdomain entry). | Command |
| 6 | Choose the preventive control in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. awk '{print $6}' dns.log | sort | uniq -c | sort -nr | head   (field 6 is the query name)
2. Look for long hex labels under one parent domain; grep that domain to see the client and record type.
3. Answers: fbk-analytics.com, 172.16.40.88, TXT. Sinkhole: echo 'local-zone: "fbk-analytics.com." always_nxdomain' >> /etc/unbound/unbound.conf.d/blocklist.conf

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `awk '{print $6}' dns.log \| sort \| uniq -c \| sort -nr \| head` |  |
| 2 | `grep fbk-analytics.com dns.log` |  |
| 3 | `submit fbk-analytics.com` |  |
| 4 | `submit 172.16.40.88` |  |
| 5 | `submit TXT` |  |
| 6 | `echo 'local-zone: "fbk-analytics.com." always_nxdomain' >> /etc/unbound/unbound.conf.d/blocklist.conf` |  |
| 7 | `Remediation r1 → D` | Force all clients to use internal resolvers (block outbound 53/853/DoH to the internet) and inspect queries with DNS security analytics for entropy/length anomalies |

**Remediation r1:** What prevents DNS tunneling from bypassing egress controls in the future?

Answer: **D. Force all clients to use internal resolvers (block outbound 53/853/DoH to the internet) and inspect queries with DNS security analytics for entropy/length anomalies**

Tunnels encode data in query names and records. Centralizing DNS through monitored resolvers, blocking direct external DNS/DoH, and alerting on high-entropy, high-volume subdomains detects and stops it. DNSSEC protects integrity of answers, not exfiltration.

</details>

**Debrief.** High-entropy subdomains to a single parent domain, from one client, at a steady rate = DNS tunneling. Exam tie-ins: data exfiltration techniques, DNS filtering/sinkholing, network indicators and egress control.

---

## LAB-134

### DNS Tunneling: Exfil via img-cache.io

- **Domain:** 4.0 Security Operations
- **Difficulty:** Intermediate · ~12 min
- **Skills/tools:** dns, exfiltration, awk, sinkhole
- **Prompt:** `root@resolver01:/var/log/unbound#`

**Scenario.** Tailspin Toys: the DLP team sees no large uploads, yet a sensitive file appeared on a paste site. The internal resolver query log for the morning has been staged. Look for data encoded in DNS queries, identify the source host and tunnel domain, and sinkhole it.

**Topology**

```text
  clients ──udp/53──> resolver01 (unbound, logs to dns.log) ──> Internet
  Suspected exfil window: 09:00–10:00
```

**Evidence files:** `dns.log`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Review dns.log for unusually long or random-looking queries. | Command |
| 2 | Submit the parent domain receiving the encoded subdomains. | Submit |
| 3 | Submit the internal client IP generating them. | Submit |
| 4 | Submit the DNS record type used for the tunnel. | Submit |
| 5 | Submit how many tunnel queries are in the log. | Submit |
| 6 | Sinkhole the domain on the internal resolver (append an unbound local-zone always_nxdomain entry). | Command |
| 7 | Choose the preventive control in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. awk '{print $6}' dns.log | sort | uniq -c | sort -nr | head   (field 6 is the query name)
2. Look for long hex labels under one parent domain; grep that domain to see the client and record type.
3. Answers: img-cache.io, 10.8.5.19, CNAME. Sinkhole: echo 'local-zone: "img-cache.io." always_nxdomain' >> /etc/unbound/unbound.conf.d/blocklist.conf

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `awk '{print $6}' dns.log \| sort \| uniq -c \| sort -nr \| head` |  |
| 2 | `grep img-cache.io dns.log` |  |
| 3 | `submit img-cache.io` |  |
| 4 | `submit 10.8.5.19` |  |
| 5 | `submit CNAME` |  |
| 6 | `grep -c img-cache.io dns.log` |  |
| 7 | `submit 10` |  |
| 8 | `echo 'local-zone: "img-cache.io." always_nxdomain' >> /etc/unbound/unbound.conf.d/blocklist.conf` |  |
| 9 | `Remediation r1 → A` | Force all clients to use internal resolvers (block outbound 53/853/DoH to the internet) and inspect queries with DNS security analytics for entropy/length anomalies |

**Remediation r1:** What prevents DNS tunneling from bypassing egress controls in the future?

Answer: **A. Force all clients to use internal resolvers (block outbound 53/853/DoH to the internet) and inspect queries with DNS security analytics for entropy/length anomalies**

Tunnels encode data in query names and records. Centralizing DNS through monitored resolvers, blocking direct external DNS/DoH, and alerting on high-entropy, high-volume subdomains detects and stops it. DNSSEC protects integrity of answers, not exfiltration.

</details>

**Debrief.** High-entropy subdomains to a single parent domain, from one client, at a steady rate = DNS tunneling. Exam tie-ins: data exfiltration techniques, DNS filtering/sinkholing, network indicators and egress control.

---

## LAB-135

### DNS Tunneling: Exfil via grid-status.info

- **Domain:** 4.0 Security Operations
- **Difficulty:** Intermediate · ~15 min
- **Skills/tools:** dns, exfiltration, awk, sinkhole
- **Prompt:** `root@resolver01:/var/log/unbound#`

**Scenario.** Adatum Energy: the DLP team sees no large uploads, yet a sensitive file appeared on a paste site. The internal resolver query log for the morning has been staged. Look for data encoded in DNS queries, identify the source host and tunnel domain, and sinkhole it.

**Topology**

```text
  clients ──udp/53──> resolver01 (unbound, logs to dns.log) ──> Internet
  Suspected exfil window: 09:00–10:00
```

**Evidence files:** `dns.log`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Review dns.log for unusually long or random-looking queries. | Command |
| 2 | Submit the parent domain receiving the encoded subdomains. | Submit |
| 3 | Submit the internal client IP generating them. | Submit |
| 4 | Submit the DNS record type used for the tunnel. | Submit |
| 5 | Submit how many tunnel queries are in the log. | Submit |
| 6 | Sinkhole the domain on the internal resolver (append an unbound local-zone always_nxdomain entry). | Command |
| 7 | Choose the preventive control in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. awk '{print $6}' dns.log | sort | uniq -c | sort -nr | head   (field 6 is the query name)
2. Look for long hex labels under one parent domain; grep that domain to see the client and record type.
3. Answers: grid-status.info, 10.60.3.7, TXT. Sinkhole: echo 'local-zone: "grid-status.info." always_nxdomain' >> /etc/unbound/unbound.conf.d/blocklist.conf

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `awk '{print $6}' dns.log \| sort \| uniq -c \| sort -nr \| head` |  |
| 2 | `grep grid-status.info dns.log` |  |
| 3 | `submit grid-status.info` |  |
| 4 | `submit 10.60.3.7` |  |
| 5 | `submit TXT` |  |
| 6 | `grep -c grid-status.info dns.log` |  |
| 7 | `submit 12` |  |
| 8 | `echo 'local-zone: "grid-status.info." always_nxdomain' >> /etc/unbound/unbound.conf.d/blocklist.conf` |  |
| 9 | `Remediation r1 → B` | Force all clients to use internal resolvers (block outbound 53/853/DoH to the internet) and inspect queries with DNS security analytics for entropy/length anomalies |

**Remediation r1:** What prevents DNS tunneling from bypassing egress controls in the future?

Answer: **B. Force all clients to use internal resolvers (block outbound 53/853/DoH to the internet) and inspect queries with DNS security analytics for entropy/length anomalies**

Tunnels encode data in query names and records. Centralizing DNS through monitored resolvers, blocking direct external DNS/DoH, and alerting on high-entropy, high-volume subdomains detects and stops it. DNSSEC protects integrity of answers, not exfiltration.

</details>

**Debrief.** High-entropy subdomains to a single parent domain, from one client, at a steady rate = DNS tunneling. Exam tie-ins: data exfiltration techniques, DNS filtering/sinkholing, network indicators and egress control.

---

## LAB-136

### DNS Tunneling: Exfil via pkg-mirror.dev

- **Domain:** 4.0 Security Operations
- **Difficulty:** Intermediate · ~18 min
- **Skills/tools:** dns, exfiltration, awk, sinkhole
- **Prompt:** `root@resolver01:/var/log/unbound#`

**Scenario.** Litware Labs: the DLP team sees no large uploads, yet a sensitive file appeared on a paste site. The internal resolver query log for the morning has been staged. Look for data encoded in DNS queries, identify the source host and tunnel domain, and sinkhole it.

**Topology**

```text
  clients ──udp/53──> resolver01 (unbound, logs to dns.log) ──> Internet
  Suspected exfil window: 09:00–10:00
```

**Evidence files:** `dns.log`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Review dns.log for unusually long or random-looking queries. | Command |
| 2 | Submit the parent domain receiving the encoded subdomains. | Submit |
| 3 | Submit the internal client IP generating them. | Submit |
| 4 | Submit the DNS record type used for the tunnel. | Submit |
| 5 | Submit how many tunnel queries are in the log. | Submit |
| 6 | Sinkhole the domain on the internal resolver (append an unbound local-zone always_nxdomain entry). | Command |
| 7 | Choose the preventive control in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. awk '{print $6}' dns.log | sort | uniq -c | sort -nr | head   (field 6 is the query name)
2. Look for long hex labels under one parent domain; grep that domain to see the client and record type.
3. Answers: pkg-mirror.dev, 10.70.20.45, NULL. Sinkhole: echo 'local-zone: "pkg-mirror.dev." always_nxdomain' >> /etc/unbound/unbound.conf.d/blocklist.conf

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `awk '{print $6}' dns.log \| sort \| uniq -c \| sort -nr \| head` |  |
| 2 | `grep pkg-mirror.dev dns.log` |  |
| 3 | `submit pkg-mirror.dev` |  |
| 4 | `submit 10.70.20.45` |  |
| 5 | `submit NULL` |  |
| 6 | `grep -c pkg-mirror.dev dns.log` |  |
| 7 | `submit 9` |  |
| 8 | `echo 'local-zone: "pkg-mirror.dev." always_nxdomain' >> /etc/unbound/unbound.conf.d/blocklist.conf` |  |
| 9 | `Remediation r1 → C` | Force all clients to use internal resolvers (block outbound 53/853/DoH to the internet) and inspect queries with DNS security analytics for entropy/length anomalies |

**Remediation r1:** What prevents DNS tunneling from bypassing egress controls in the future?

Answer: **C. Force all clients to use internal resolvers (block outbound 53/853/DoH to the internet) and inspect queries with DNS security analytics for entropy/length anomalies**

Tunnels encode data in query names and records. Centralizing DNS through monitored resolvers, blocking direct external DNS/DoH, and alerting on high-entropy, high-volume subdomains detects and stops it. DNSSEC protects integrity of answers, not exfiltration.

</details>

**Debrief.** High-entropy subdomains to a single parent domain, from one client, at a steady rate = DNS tunneling. Exam tie-ins: data exfiltration techniques, DNS filtering/sinkholing, network indicators and egress control.

---

## LAB-137

### DNS Tunneling: Exfil via claimscheck.net

- **Domain:** 4.0 Security Operations
- **Difficulty:** Intermediate · ~12 min
- **Skills/tools:** dns, exfiltration, awk, sinkhole
- **Prompt:** `root@resolver01:/var/log/unbound#`

**Scenario.** Proseware Insurance: the DLP team sees no large uploads, yet a sensitive file appeared on a paste site. The internal resolver query log for the morning has been staged. Look for data encoded in DNS queries, identify the source host and tunnel domain, and sinkhole it.

**Topology**

```text
  clients ──udp/53──> resolver01 (unbound, logs to dns.log) ──> Internet
  Suspected exfil window: 09:00–10:00
```

**Evidence files:** `dns.log`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Review dns.log for unusually long or random-looking queries. | Command |
| 2 | Submit the parent domain receiving the encoded subdomains. | Submit |
| 3 | Submit the internal client IP generating them. | Submit |
| 4 | Submit the DNS record type used for the tunnel. | Submit |
| 5 | Submit how many tunnel queries are in the log. | Submit |
| 6 | Sinkhole the domain on the internal resolver (append an unbound local-zone always_nxdomain entry). | Command |
| 7 | Choose the preventive control in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. awk '{print $6}' dns.log | sort | uniq -c | sort -nr | head   (field 6 is the query name)
2. Look for long hex labels under one parent domain; grep that domain to see the client and record type.
3. Answers: claimscheck.net, 192.168.50.71, MX. Sinkhole: echo 'local-zone: "claimscheck.net." always_nxdomain' >> /etc/unbound/unbound.conf.d/blocklist.conf

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `awk '{print $6}' dns.log \| sort \| uniq -c \| sort -nr \| head` |  |
| 2 | `grep claimscheck.net dns.log` |  |
| 3 | `submit claimscheck.net` |  |
| 4 | `submit 192.168.50.71` |  |
| 5 | `submit MX` |  |
| 6 | `grep -c claimscheck.net dns.log` |  |
| 7 | `submit 7` |  |
| 8 | `echo 'local-zone: "claimscheck.net." always_nxdomain' >> /etc/unbound/unbound.conf.d/blocklist.conf` |  |
| 9 | `Remediation r1 → D` | Force all clients to use internal resolvers (block outbound 53/853/DoH to the internet) and inspect queries with DNS security analytics for entropy/length anomalies |

**Remediation r1:** What prevents DNS tunneling from bypassing egress controls in the future?

Answer: **D. Force all clients to use internal resolvers (block outbound 53/853/DoH to the internet) and inspect queries with DNS security analytics for entropy/length anomalies**

Tunnels encode data in query names and records. Centralizing DNS through monitored resolvers, blocking direct external DNS/DoH, and alerting on high-entropy, high-volume subdomains detects and stops it. DNSSEC protects integrity of answers, not exfiltration.

</details>

**Debrief.** High-entropy subdomains to a single parent domain, from one client, at a steady rate = DNS tunneling. Exam tie-ins: data exfiltration techniques, DNS filtering/sinkholing, network indicators and egress control.

---

## LAB-138

### DNS Tunneling: Exfil via pos-metrics.xyz

- **Domain:** 4.0 Security Operations
- **Difficulty:** Incident Responder · ~15 min
- **Skills/tools:** dns, exfiltration, awk, sinkhole
- **Prompt:** `root@resolver01:/var/log/unbound#`

**Scenario.** Woodgrove Retail: the DLP team sees no large uploads, yet a sensitive file appeared on a paste site. The internal resolver query log for the morning has been staged. Look for data encoded in DNS queries, identify the source host and tunnel domain, and sinkhole it.

**Topology**

```text
  clients ──udp/53──> resolver01 (unbound, logs to dns.log) ──> Internet
  Suspected exfil window: 09:00–10:00
```

**Evidence files:** `dns.log`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Review dns.log for unusually long or random-looking queries. | Command |
| 2 | Submit the parent domain receiving the encoded subdomains. | Submit |
| 3 | Submit the internal client IP generating them. | Submit |
| 4 | Submit the DNS record type used for the tunnel. | Submit |
| 5 | Submit how many tunnel queries are in the log. | Submit |
| 6 | Sinkhole the domain on the internal resolver (append an unbound local-zone always_nxdomain entry). | Command |
| 7 | Choose the preventive control in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. awk '{print $6}' dns.log | sort | uniq -c | sort -nr | head   (field 6 is the query name)
2. Look for long hex labels under one parent domain; grep that domain to see the client and record type.
3. Answers: pos-metrics.xyz, 10.31.6.14, TXT. Sinkhole: echo 'local-zone: "pos-metrics.xyz." always_nxdomain' >> /etc/unbound/unbound.conf.d/blocklist.conf

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `awk '{print $6}' dns.log \| sort \| uniq -c \| sort -nr \| head` |  |
| 2 | `grep pos-metrics.xyz dns.log` |  |
| 3 | `submit pos-metrics.xyz` |  |
| 4 | `submit 10.31.6.14` |  |
| 5 | `submit TXT` |  |
| 6 | `grep -c pos-metrics.xyz dns.log` |  |
| 7 | `submit 13` |  |
| 8 | `echo 'local-zone: "pos-metrics.xyz." always_nxdomain' >> /etc/unbound/unbound.conf.d/blocklist.conf` |  |
| 9 | `Remediation r1 → A` | Force all clients to use internal resolvers (block outbound 53/853/DoH to the internet) and inspect queries with DNS security analytics for entropy/length anomalies |

**Remediation r1:** What prevents DNS tunneling from bypassing egress controls in the future?

Answer: **A. Force all clients to use internal resolvers (block outbound 53/853/DoH to the internet) and inspect queries with DNS security analytics for entropy/length anomalies**

Tunnels encode data in query names and records. Centralizing DNS through monitored resolvers, blocking direct external DNS/DoH, and alerting on high-entropy, high-volume subdomains detects and stops it. DNSSEC protects integrity of answers, not exfiltration.

</details>

**Debrief.** High-entropy subdomains to a single parent domain, from one client, at a steady rate = DNS tunneling. Exam tie-ins: data exfiltration techniques, DNS filtering/sinkholing, network indicators and egress control.

---

## LAB-139

### DNS Tunneling: Exfil via ship-track.top

- **Domain:** 4.0 Security Operations
- **Difficulty:** Incident Responder · ~18 min
- **Skills/tools:** dns, exfiltration, awk, sinkhole
- **Prompt:** `root@resolver01:/var/log/unbound#`

**Scenario.** Wide World Importers: the DLP team sees no large uploads, yet a sensitive file appeared on a paste site. The internal resolver query log for the morning has been staged. Look for data encoded in DNS queries, identify the source host and tunnel domain, and sinkhole it.

**Topology**

```text
  clients ──udp/53──> resolver01 (unbound, logs to dns.log) ──> Internet
  Suspected exfil window: 09:00–10:00
```

**Evidence files:** `dns.log`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Review dns.log for unusually long or random-looking queries. | Command |
| 2 | Submit the parent domain receiving the encoded subdomains. | Submit |
| 3 | Submit the internal client IP generating them. | Submit |
| 4 | Submit the DNS record type used for the tunnel. | Submit |
| 5 | Submit how many tunnel queries are in the log. | Submit |
| 6 | Sinkhole the domain on the internal resolver (append an unbound local-zone always_nxdomain entry). | Command |
| 7 | Choose the preventive control in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. awk '{print $6}' dns.log | sort | uniq -c | sort -nr | head   (field 6 is the query name)
2. Look for long hex labels under one parent domain; grep that domain to see the client and record type.
3. Answers: ship-track.top, 10.90.4.33, AAAA. Sinkhole: echo 'local-zone: "ship-track.top." always_nxdomain' >> /etc/unbound/unbound.conf.d/blocklist.conf

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `awk '{print $6}' dns.log \| sort \| uniq -c \| sort -nr \| head` |  |
| 2 | `grep ship-track.top dns.log` |  |
| 3 | `submit ship-track.top` |  |
| 4 | `submit 10.90.4.33` |  |
| 5 | `submit AAAA` |  |
| 6 | `grep -c ship-track.top dns.log` |  |
| 7 | `submit 10` |  |
| 8 | `echo 'local-zone: "ship-track.top." always_nxdomain' >> /etc/unbound/unbound.conf.d/blocklist.conf` |  |
| 9 | `Remediation r1 → B` | Force all clients to use internal resolvers (block outbound 53/853/DoH to the internet) and inspect queries with DNS security analytics for entropy/length anomalies |

**Remediation r1:** What prevents DNS tunneling from bypassing egress controls in the future?

Answer: **B. Force all clients to use internal resolvers (block outbound 53/853/DoH to the internet) and inspect queries with DNS security analytics for entropy/length anomalies**

Tunnels encode data in query names and records. Centralizing DNS through monitored resolvers, blocking direct external DNS/DoH, and alerting on high-entropy, high-volume subdomains detects and stops it. DNSSEC protects integrity of answers, not exfiltration.

</details>

**Debrief.** High-entropy subdomains to a single parent domain, from one client, at a steady rate = DNS tunneling. Exam tie-ins: data exfiltration techniques, DNS filtering/sinkholing, network indicators and egress control.

---

## LAB-140

### DNS Tunneling: Exfil via genome-sync.org

- **Domain:** 4.0 Security Operations
- **Difficulty:** Incident Responder · ~12 min
- **Skills/tools:** dns, exfiltration, awk, sinkhole
- **Prompt:** `root@resolver01:/var/log/unbound#`

**Scenario.** Trey Research: the DLP team sees no large uploads, yet a sensitive file appeared on a paste site. The internal resolver query log for the morning has been staged. Look for data encoded in DNS queries, identify the source host and tunnel domain, and sinkhole it.

**Topology**

```text
  clients ──udp/53──> resolver01 (unbound, logs to dns.log) ──> Internet
  Suspected exfil window: 09:00–10:00
```

**Evidence files:** `dns.log`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Review dns.log for unusually long or random-looking queries. | Command |
| 2 | Submit the parent domain receiving the encoded subdomains. | Submit |
| 3 | Submit the internal client IP generating them. | Submit |
| 4 | Submit the DNS record type used for the tunnel. | Submit |
| 5 | Submit how many tunnel queries are in the log. | Submit |
| 6 | Sinkhole the domain on the internal resolver (append an unbound local-zone always_nxdomain entry). | Command |
| 7 | Choose the preventive control in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. awk '{print $6}' dns.log | sort | uniq -c | sort -nr | head   (field 6 is the query name)
2. Look for long hex labels under one parent domain; grep that domain to see the client and record type.
3. Answers: genome-sync.org, 10.55.2.61, TXT. Sinkhole: echo 'local-zone: "genome-sync.org." always_nxdomain' >> /etc/unbound/unbound.conf.d/blocklist.conf

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `awk '{print $6}' dns.log \| sort \| uniq -c \| sort -nr \| head` |  |
| 2 | `grep genome-sync.org dns.log` |  |
| 3 | `submit genome-sync.org` |  |
| 4 | `submit 10.55.2.61` |  |
| 5 | `submit TXT` |  |
| 6 | `grep -c genome-sync.org dns.log` |  |
| 7 | `submit 11` |  |
| 8 | `echo 'local-zone: "genome-sync.org." always_nxdomain' >> /etc/unbound/unbound.conf.d/blocklist.conf` |  |
| 9 | `Remediation r1 → C` | Force all clients to use internal resolvers (block outbound 53/853/DoH to the internet) and inspect queries with DNS security analytics for entropy/length anomalies |

**Remediation r1:** What prevents DNS tunneling from bypassing egress controls in the future?

Answer: **C. Force all clients to use internal resolvers (block outbound 53/853/DoH to the internet) and inspect queries with DNS security analytics for entropy/length anomalies**

Tunnels encode data in query names and records. Centralizing DNS through monitored resolvers, blocking direct external DNS/DoH, and alerting on high-entropy, high-volume subdomains detects and stops it. DNSSEC protects integrity of answers, not exfiltration.

</details>

**Debrief.** High-entropy subdomains to a single parent domain, from one client, at a steady rate = DNS tunneling. Exam tie-ins: data exfiltration techniques, DNS filtering/sinkholing, network indicators and egress control.

---

## LAB-141

### Event Log Hunt: Pass-the-hash at Northwind Health

- **Domain:** 4.0 Security Operations
- **Difficulty:** Beginner · ~12 min
- **Skills/tools:** Windows events, Active Directory, lateral movement, EventID 4624
- **Prompt:** `C:\IR\lateral>`

**Scenario.** Northwind Health: the SOC correlated suspicious authentication from NW-WS-117. The relevant Windows Security (and Sysmon/TerminalServices) events were exported to security_events.txt. Identify the technique, the source and the abused account, then choose the mitigation.

**Topology**

```text
  NW-WS-117 ──SMB/RPC/Kerberos──> servers & domain controllers
  Logs: DCs + member servers → SIEM → security_events.txt
```

**Evidence files:** `security_events.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Filter the export for EventID 4624 with findstr (or grep). | Command |
| 2 | Submit the source workstation/host the activity came from. | Submit |
| 3 | Submit the account being abused. | Submit |
| 4 | Submit the technique name. | Submit |
| 5 | Choose the mitigation in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. findstr 4624 security_events.txt
2. Key event IDs: 4624 type 3/10 (network/RDP logon), 4769 (service ticket, 0x17 = RC4), 4768 (TGT, PreAuthType 0), 4662 (replication GUIDs), 4698 (task), 7045 (service), 4771 (Kerberos pre-auth failure).
3. Answers: NW-WS-117, svc_backup, pass-the-hash.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `findstr 4624 security_events.txt` |  |
| 2 | `submit NW-WS-117` |  |
| 3 | `submit svc_backup` |  |
| 4 | `submit pass-the-hash` |  |
| 5 | `Remediation r1 → C` | Enable Credential Guard, add privileged accounts to Protected Users, use LAPS for unique local admin passwords and restrict NTLM |

**Remediation r1:** Which mitigation best addresses pass-the-hash?

Answer: **C. Enable Credential Guard, add privileged accounts to Protected Users, use LAPS for unique local admin passwords and restrict NTLM**

Mitigations target the mechanism: credential protection, least privilege/tiering, Kerberos hardening and specific detections on the event IDs you just used.

</details>

**Debrief.** Technique: pass-the-hash. Exam tie-ins: indicators of lateral movement and credential attacks in Windows logs, Kerberos/NTLM weaknesses, privileged access management and SIEM correlation.

---

## LAB-142

### Event Log Hunt: PsExec remote service execution at Contoso Logistics

- **Domain:** 4.0 Security Operations
- **Difficulty:** Beginner · ~16 min
- **Skills/tools:** Windows events, Active Directory, lateral movement, EventID 7045
- **Prompt:** `C:\IR\lateral>`

**Scenario.** Contoso Logistics: the SOC correlated suspicious authentication from CL-IT-09. The relevant Windows Security (and Sysmon/TerminalServices) events were exported to security_events.txt. Identify the technique, the source and the abused account, then choose the mitigation.

**Topology**

```text
  CL-IT-09 ──SMB/RPC/Kerberos──> servers & domain controllers
  Logs: DCs + member servers → SIEM → security_events.txt
```

**Evidence files:** `security_events.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Filter the export for EventID 7045 with findstr (or grep). | Command |
| 2 | Submit the source workstation/host the activity came from. | Submit |
| 3 | Submit the account being abused. | Submit |
| 4 | Submit the technique name. | Submit |
| 5 | Choose the mitigation in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. findstr 7045 security_events.txt
2. Key event IDs: 4624 type 3/10 (network/RDP logon), 4769 (service ticket, 0x17 = RC4), 4768 (TGT, PreAuthType 0), 4662 (replication GUIDs), 4698 (task), 7045 (service), 4771 (Kerberos pre-auth failure).
3. Answers: CL-IT-09, it.admin2, PsExec.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `findstr 7045 security_events.txt` |  |
| 2 | `submit CL-IT-09` |  |
| 3 | `submit it.admin2` |  |
| 4 | `submit PsExec` |  |
| 5 | `Remediation r1 → D` | Restrict admin shares and remote service creation to jump hosts, use tiered admin accounts, and alert on PSEXESVC service installs |

**Remediation r1:** Which mitigation best addresses PsExec?

Answer: **D. Restrict admin shares and remote service creation to jump hosts, use tiered admin accounts, and alert on PSEXESVC service installs**

Mitigations target the mechanism: credential protection, least privilege/tiering, Kerberos hardening and specific detections on the event IDs you just used.

</details>

**Debrief.** Technique: PsExec. Exam tie-ins: indicators of lateral movement and credential attacks in Windows logs, Kerberos/NTLM weaknesses, privileged access management and SIEM correlation.

---

## LAB-143

### Event Log Hunt: RDP lateral movement at Fabrikam Bank

- **Domain:** 4.0 Security Operations
- **Difficulty:** Beginner · ~20 min
- **Skills/tools:** Windows events, Active Directory, lateral movement, EventID 4624
- **Prompt:** `C:\IR\lateral>`

**Scenario.** Fabrikam Bank: the SOC correlated suspicious authentication from FB-HD-03. The relevant Windows Security (and Sysmon/TerminalServices) events were exported to security_events.txt. Identify the technique, the source and the abused account, then choose the mitigation.

**Topology**

```text
  FB-HD-03 ──SMB/RPC/Kerberos──> servers & domain controllers
  Logs: DCs + member servers → SIEM → security_events.txt
```

**Evidence files:** `security_events.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Filter the export for EventID 4624 with findstr (or grep). | Command |
| 2 | Submit the source workstation/host the activity came from. | Submit |
| 3 | Submit the account being abused. | Submit |
| 4 | Submit the technique name. | Submit |
| 5 | Choose the mitigation in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. findstr 4624 security_events.txt
2. Key event IDs: 4624 type 3/10 (network/RDP logon), 4769 (service ticket, 0x17 = RC4), 4768 (TGT, PreAuthType 0), 4662 (replication GUIDs), 4698 (task), 7045 (service), 4771 (Kerberos pre-auth failure).
3. Answers: FB-HD-03, helpdesk7, RDP.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `findstr 4624 security_events.txt` |  |
| 2 | `submit FB-HD-03` |  |
| 3 | `submit helpdesk7` |  |
| 4 | `submit RDP` |  |
| 5 | `Remediation r1 → A` | Allow RDP to sensitive servers only from PAW/jump hosts with MFA and just-in-time access; help-desk accounts should not reach payment systems |

**Remediation r1:** Which mitigation best addresses RDP?

Answer: **A. Allow RDP to sensitive servers only from PAW/jump hosts with MFA and just-in-time access; help-desk accounts should not reach payment systems**

Mitigations target the mechanism: credential protection, least privilege/tiering, Kerberos hardening and specific detections on the event IDs you just used.

</details>

**Debrief.** Technique: RDP. Exam tie-ins: indicators of lateral movement and credential attacks in Windows logs, Kerberos/NTLM weaknesses, privileged access management and SIEM correlation.

---

## LAB-144

### Event Log Hunt: WMI remote execution at Tailspin Toys

- **Domain:** 4.0 Security Operations
- **Difficulty:** Intermediate · ~12 min
- **Skills/tools:** Windows events, Active Directory, lateral movement, EventID 4688
- **Prompt:** `C:\IR\lateral>`

**Scenario.** Tailspin Toys: the SOC correlated suspicious authentication from TT-DEV-14. The relevant Windows Security (and Sysmon/TerminalServices) events were exported to security_events.txt. Identify the technique, the source and the abused account, then choose the mitigation.

**Topology**

```text
  TT-DEV-14 ──SMB/RPC/Kerberos──> servers & domain controllers
  Logs: DCs + member servers → SIEM → security_events.txt
```

**Evidence files:** `security_events.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Filter the export for EventID 4688 with findstr (or grep). | Command |
| 2 | Submit the source workstation/host the activity came from. | Submit |
| 3 | Submit the account being abused. | Submit |
| 4 | Submit the technique name. | Submit |
| 5 | Choose the mitigation in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. findstr 4688 security_events.txt
2. Key event IDs: 4624 type 3/10 (network/RDP logon), 4769 (service ticket, 0x17 = RC4), 4768 (TGT, PreAuthType 0), 4662 (replication GUIDs), 4698 (task), 7045 (service), 4771 (Kerberos pre-auth failure).
3. Answers: TT-DEV-14, dev.ops, WMI.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `findstr 4688 security_events.txt` |  |
| 2 | `submit TT-DEV-14` |  |
| 3 | `submit dev.ops` |  |
| 4 | `submit WMI` |  |
| 5 | `Remediation r1 → B` | Limit remote WMI/DCOM to management servers via firewall rules, use least-privilege admin groups, and alert on WmiPrvSE spawning shells |

**Remediation r1:** Which mitigation best addresses WMI?

Answer: **B. Limit remote WMI/DCOM to management servers via firewall rules, use least-privilege admin groups, and alert on WmiPrvSE spawning shells**

Mitigations target the mechanism: credential protection, least privilege/tiering, Kerberos hardening and specific detections on the event IDs you just used.

</details>

**Debrief.** Technique: WMI. Exam tie-ins: indicators of lateral movement and credential attacks in Windows logs, Kerberos/NTLM weaknesses, privileged access management and SIEM correlation.

---

## LAB-145

### Event Log Hunt: Kerberoasting at Adatum Energy

- **Domain:** 4.0 Security Operations
- **Difficulty:** Intermediate · ~16 min
- **Skills/tools:** Windows events, Active Directory, lateral movement, EventID 4769
- **Prompt:** `C:\IR\lateral>`

**Scenario.** Adatum Energy: the SOC correlated suspicious authentication from AE-ENG-40. The relevant Windows Security (and Sysmon/TerminalServices) events were exported to security_events.txt. Identify the technique, the source and the abused account, then choose the mitigation.

**Topology**

```text
  AE-ENG-40 ──SMB/RPC/Kerberos──> servers & domain controllers
  Logs: DCs + member servers → SIEM → security_events.txt
```

**Evidence files:** `security_events.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Filter the export for EventID 4769 with findstr (or grep). | Command |
| 2 | Submit the source workstation/host the activity came from. | Submit |
| 3 | Submit the account being abused. | Submit |
| 4 | Submit the technique name. | Submit |
| 5 | Choose the mitigation in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. findstr 4769 security_events.txt
2. Key event IDs: 4624 type 3/10 (network/RDP logon), 4769 (service ticket, 0x17 = RC4), 4768 (TGT, PreAuthType 0), 4662 (replication GUIDs), 4698 (task), 7045 (service), 4771 (Kerberos pre-auth failure).
3. Answers: AE-ENG-40, r.mueller, Kerberoasting.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `findstr 4769 security_events.txt` |  |
| 2 | `submit AE-ENG-40` |  |
| 3 | `submit r.mueller` |  |
| 4 | `submit Kerberoasting` |  |
| 5 | `Remediation r1 → C` | Use gMSA or 25+ character random passwords for service accounts, enforce AES-only Kerberos, and alert on bursts of RC4 (0x17) service tickets |

**Remediation r1:** Which mitigation best addresses Kerberoasting?

Answer: **C. Use gMSA or 25+ character random passwords for service accounts, enforce AES-only Kerberos, and alert on bursts of RC4 (0x17) service tickets**

Mitigations target the mechanism: credential protection, least privilege/tiering, Kerberos hardening and specific detections on the event IDs you just used.

</details>

**Debrief.** Technique: Kerberoasting. Exam tie-ins: indicators of lateral movement and credential attacks in Windows logs, Kerberos/NTLM weaknesses, privileged access management and SIEM correlation.

---

## LAB-146

### Event Log Hunt: AS-REP roasting at Litware Labs

- **Domain:** 4.0 Security Operations
- **Difficulty:** Intermediate · ~20 min
- **Skills/tools:** Windows events, Active Directory, lateral movement, EventID 4768
- **Prompt:** `C:\IR\lateral>`

**Scenario.** Litware Labs: the SOC correlated suspicious authentication from LW-INT-02. The relevant Windows Security (and Sysmon/TerminalServices) events were exported to security_events.txt. Identify the technique, the source and the abused account, then choose the mitigation.

**Topology**

```text
  LW-INT-02 ──SMB/RPC/Kerberos──> servers & domain controllers
  Logs: DCs + member servers → SIEM → security_events.txt
```

**Evidence files:** `security_events.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Filter the export for EventID 4768 with findstr (or grep). | Command |
| 2 | Submit the source workstation/host the activity came from. | Submit |
| 3 | Submit the account being abused. | Submit |
| 4 | Submit the technique name. | Submit |
| 5 | Choose the mitigation in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. findstr 4768 security_events.txt
2. Key event IDs: 4624 type 3/10 (network/RDP logon), 4769 (service ticket, 0x17 = RC4), 4768 (TGT, PreAuthType 0), 4662 (replication GUIDs), 4698 (task), 7045 (service), 4771 (Kerberos pre-auth failure).
3. Answers: LW-INT-02, intern04, AS-REP roasting.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `findstr 4768 security_events.txt` |  |
| 2 | `submit LW-INT-02` |  |
| 3 | `submit intern04` |  |
| 4 | `submit AS-REP roasting` |  |
| 5 | `Remediation r1 → D` | Enable Kerberos pre-authentication on every account (remove "Do not require Kerberos preauthentication") and rotate those passwords |

**Remediation r1:** Which mitigation best addresses AS-REP roasting?

Answer: **D. Enable Kerberos pre-authentication on every account (remove "Do not require Kerberos preauthentication") and rotate those passwords**

Mitigations target the mechanism: credential protection, least privilege/tiering, Kerberos hardening and specific detections on the event IDs you just used.

</details>

**Debrief.** Technique: AS-REP roasting. Exam tie-ins: indicators of lateral movement and credential attacks in Windows logs, Kerberos/NTLM weaknesses, privileged access management and SIEM correlation.

---

## LAB-147

### Event Log Hunt: DCSync at Proseware Insurance

- **Domain:** 4.0 Security Operations
- **Difficulty:** Intermediate · ~12 min
- **Skills/tools:** Windows events, Active Directory, lateral movement, EventID 4662
- **Prompt:** `C:\IR\lateral>`

**Scenario.** Proseware Insurance: the SOC correlated suspicious authentication from PI-WS-221. The relevant Windows Security (and Sysmon/TerminalServices) events were exported to security_events.txt. Identify the technique, the source and the abused account, then choose the mitigation.

**Topology**

```text
  PI-WS-221 ──SMB/RPC/Kerberos──> servers & domain controllers
  Logs: DCs + member servers → SIEM → security_events.txt
```

**Evidence files:** `security_events.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Filter the export for EventID 4662 with findstr (or grep). | Command |
| 2 | Submit the source workstation/host the activity came from. | Submit |
| 3 | Submit the account being abused. | Submit |
| 4 | Submit the technique name. | Submit |
| 5 | Choose the mitigation in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. findstr 4662 security_events.txt
2. Key event IDs: 4624 type 3/10 (network/RDP logon), 4769 (service ticket, 0x17 = RC4), 4768 (TGT, PreAuthType 0), 4662 (replication GUIDs), 4698 (task), 7045 (service), 4771 (Kerberos pre-auth failure).
3. Answers: PI-WS-221, svc_reporting, DCSync.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `findstr 4662 security_events.txt` |  |
| 2 | `submit PI-WS-221` |  |
| 3 | `submit svc_reporting` |  |
| 4 | `submit DCSync` |  |
| 5 | `Remediation r1 → A` | Remove replication rights from non-DC accounts, alert on 4662 replication GUIDs from non-DC sources, then reset krbtgt twice and all privileged passwords |

**Remediation r1:** Which mitigation best addresses DCSync?

Answer: **A. Remove replication rights from non-DC accounts, alert on 4662 replication GUIDs from non-DC sources, then reset krbtgt twice and all privileged passwords**

Mitigations target the mechanism: credential protection, least privilege/tiering, Kerberos hardening and specific detections on the event IDs you just used.

</details>

**Debrief.** Technique: DCSync. Exam tie-ins: indicators of lateral movement and credential attacks in Windows logs, Kerberos/NTLM weaknesses, privileged access management and SIEM correlation.

---

## LAB-148

### Event Log Hunt: Remote scheduled task at Woodgrove Retail

- **Domain:** 4.0 Security Operations
- **Difficulty:** Incident Responder · ~16 min
- **Skills/tools:** Windows events, Active Directory, lateral movement, EventID 4698
- **Prompt:** `C:\IR\lateral>`

**Scenario.** Woodgrove Retail: the SOC correlated suspicious authentication from WG-HQ-55. The relevant Windows Security (and Sysmon/TerminalServices) events were exported to security_events.txt. Identify the technique, the source and the abused account, then choose the mitigation.

**Topology**

```text
  WG-HQ-55 ──SMB/RPC/Kerberos──> servers & domain controllers
  Logs: DCs + member servers → SIEM → security_events.txt
```

**Evidence files:** `security_events.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Filter the export for EventID 4698 with findstr (or grep). | Command |
| 2 | Submit the source workstation/host the activity came from. | Submit |
| 3 | Submit the account being abused. | Submit |
| 4 | Submit the technique name. | Submit |
| 5 | Choose the mitigation in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. findstr 4698 security_events.txt
2. Key event IDs: 4624 type 3/10 (network/RDP logon), 4769 (service ticket, 0x17 = RC4), 4768 (TGT, PreAuthType 0), 4662 (replication GUIDs), 4698 (task), 7045 (service), 4771 (Kerberos pre-auth failure).
3. Answers: WG-HQ-55, pos.admin, Scheduled task.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `findstr 4698 security_events.txt` |  |
| 2 | `submit WG-HQ-55` |  |
| 3 | `submit pos.admin` |  |
| 4 | `submit Scheduled task` |  |
| 5 | `Remediation r1 → B` | Restrict who can create tasks remotely, monitor 4698 on servers, and use application allow-listing on POS infrastructure |

**Remediation r1:** Which mitigation best addresses Scheduled task?

Answer: **B. Restrict who can create tasks remotely, monitor 4698 on servers, and use application allow-listing on POS infrastructure**

Mitigations target the mechanism: credential protection, least privilege/tiering, Kerberos hardening and specific detections on the event IDs you just used.

</details>

**Debrief.** Technique: Scheduled task. Exam tie-ins: indicators of lateral movement and credential attacks in Windows logs, Kerberos/NTLM weaknesses, privileged access management and SIEM correlation.

---

## LAB-149

### Event Log Hunt: Password spraying against the DC at Wide World Importers

- **Domain:** 4.0 Security Operations
- **Difficulty:** Incident Responder · ~20 min
- **Skills/tools:** Windows events, Active Directory, lateral movement, EventID 4771
- **Prompt:** `C:\IR\lateral>`

**Scenario.** Wide World Importers: the SOC correlated suspicious authentication from WWI-KIOSK-01. The relevant Windows Security (and Sysmon/TerminalServices) events were exported to security_events.txt. Identify the technique, the source and the abused account, then choose the mitigation.

**Topology**

```text
  WWI-KIOSK-01 ──SMB/RPC/Kerberos──> servers & domain controllers
  Logs: DCs + member servers → SIEM → security_events.txt
```

**Evidence files:** `security_events.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Filter the export for EventID 4771 with findstr (or grep). | Command |
| 2 | Submit the source workstation/host the activity came from. | Submit |
| 3 | Submit the account being abused. | Submit |
| 4 | Submit the technique name. | Submit |
| 5 | Choose the mitigation in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. findstr 4771 security_events.txt
2. Key event IDs: 4624 type 3/10 (network/RDP logon), 4769 (service ticket, 0x17 = RC4), 4768 (TGT, PreAuthType 0), 4662 (replication GUIDs), 4698 (task), 7045 (service), 4771 (Kerberos pre-auth failure).
3. Answers: WWI-KIOSK-01, l.moreno, Password spraying.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `findstr 4771 security_events.txt` |  |
| 2 | `submit WWI-KIOSK-01` |  |
| 3 | `submit l.moreno` |  |
| 4 | `submit Password spraying` |  |
| 5 | `Remediation r1 → C` | Require MFA, block common passwords with a banned-password list, and alert on many 4771 failures across different users from one source |

**Remediation r1:** Which mitigation best addresses Password spraying?

Answer: **C. Require MFA, block common passwords with a banned-password list, and alert on many 4771 failures across different users from one source**

Mitigations target the mechanism: credential protection, least privilege/tiering, Kerberos hardening and specific detections on the event IDs you just used.

</details>

**Debrief.** Technique: Password spraying. Exam tie-ins: indicators of lateral movement and credential attacks in Windows logs, Kerberos/NTLM weaknesses, privileged access management and SIEM correlation.

---

## LAB-150

### Event Log Hunt: Golden ticket at Trey Research

- **Domain:** 4.0 Security Operations
- **Difficulty:** Incident Responder · ~12 min
- **Skills/tools:** Windows events, Active Directory, lateral movement, EventID 4769
- **Prompt:** `C:\IR\lateral>`

**Scenario.** Trey Research: the SOC correlated suspicious authentication from TR-LAB-12. The relevant Windows Security (and Sysmon/TerminalServices) events were exported to security_events.txt. Identify the technique, the source and the abused account, then choose the mitigation.

**Topology**

```text
  TR-LAB-12 ──SMB/RPC/Kerberos──> servers & domain controllers
  Logs: DCs + member servers → SIEM → security_events.txt
```

**Evidence files:** `security_events.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Filter the export for EventID 4769 with findstr (or grep). | Command |
| 2 | Submit the source workstation/host the activity came from. | Submit |
| 3 | Submit the account being abused. | Submit |
| 4 | Submit the technique name. | Submit |
| 5 | Choose the mitigation in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. findstr 4769 security_events.txt
2. Key event IDs: 4624 type 3/10 (network/RDP logon), 4769 (service ticket, 0x17 = RC4), 4768 (TGT, PreAuthType 0), 4662 (replication GUIDs), 4698 (task), 7045 (service), 4771 (Kerberos pre-auth failure).
3. Answers: TR-LAB-12, Administrator, Golden ticket.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `findstr 4769 security_events.txt` |  |
| 2 | `submit TR-LAB-12` |  |
| 3 | `submit Administrator` |  |
| 4 | `submit Golden ticket` |  |
| 5 | `Remediation r1 → D` | Reset the krbtgt password twice (with replication in between), investigate how krbtgt was obtained, and monitor for TGS requests without matching TGTs |

**Remediation r1:** Which mitigation best addresses Golden ticket?

Answer: **D. Reset the krbtgt password twice (with replication in between), investigate how krbtgt was obtained, and monitor for TGS requests without matching TGTs**

Mitigations target the mechanism: credential protection, least privilege/tiering, Kerberos hardening and specific detections on the event IDs you just used.

</details>

**Debrief.** Technique: Golden ticket. Exam tie-ins: indicators of lateral movement and credential attacks in Windows logs, Kerberos/NTLM weaknesses, privileged access management and SIEM correlation.

---

## LAB-151

### Vuln Triage: Prioritize Northwind Health's Critical Findings

- **Domain:** 4.0 Security Operations
- **Difficulty:** Beginner · ~12 min
- **Skills/tools:** vulnerability management, CVSS, KEV, false positive, sort
- **Prompt:** `analyst@vm-console:~/scans$`

**Scenario.** Northwind Health ran its monthly authenticated + unauthenticated scan. Four critical findings came back and the patch team can only take one emergency change today. Prioritize using the policy (exposure and known exploitation before raw CVSS), and validate a suspected false positive.

**Topology**

```text
  scanner ──> internet-facing DMZ + internal VLANs (+ isolated OT where noted)
  Input: scan_results.csv, policy.txt
```

**Evidence files:** `scan_results.csv`, `policy.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Sort scan_results.csv by CVSS (column 4), highest first. | Command |
| 2 | Apply policy.txt and submit the host that must be patched first. | Submit |
| 3 | Submit the CVE on that host. | Submit |
| 4 | Verify the finding on ehr-app with a credentialed package check (dpkg -l / rpm -q / Get-HotFix). | Command |
| 5 | Submit the CVE that is a false positive. | Submit |
| 6 | Choose the interim action in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. sort -t, -k4 -nr scan_results.csv  then  cat policy.txt
2. Internet-facing AND in CISA KEV beats a higher CVSS on an internal or isolated host.
3. Answers: portal (CVE-2023-46604). False positive: CVE-2024-6387 — check with: ssh ehr-app dpkg -l

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `sort -t, -k4 -nr scan_results.csv` |  |
| 2 | `cat policy.txt` |  |
| 3 | `submit portal` |  |
| 4 | `submit CVE-2023-46604` |  |
| 5 | `ssh ehr-app dpkg -l` |  |
| 6 | `submit CVE-2024-6387` |  |
| 7 | `Remediation r1 → A` | Apply compensating controls now (WAF/virtual patch or restrict access, increase monitoring), document the exception with an owner and deadline, and patch at the window |

**Remediation r1:** The vendor patch for portal needs a maintenance window 5 days out. What do you do meanwhile?

Answer: **A. Apply compensating controls now (WAF/virtual patch or restrict access, increase monitoring), document the exception with an owner and deadline, and patch at the window**

When a patch cannot be applied within SLA, compensating controls reduce exposure and a documented exception tracks residual risk. Hiding or rescoring findings falsifies risk.

</details>

**Debrief.** Risk-based prioritization: exposure + active exploitation (KEV) first, CVSS second; validate with credentialed checks to remove false positives. Exam tie-ins: vulnerability management lifecycle, CVSS, CVE, false positives/negatives, compensating controls and exceptions.

---

## LAB-152

### Vuln Triage: Prioritize Contoso Logistics's Critical Findings

- **Domain:** 4.0 Security Operations
- **Difficulty:** Beginner · ~15 min
- **Skills/tools:** vulnerability management, CVSS, KEV, false positive, sort
- **Prompt:** `analyst@vm-console:~/scans$`

**Scenario.** Contoso Logistics ran its monthly authenticated + unauthenticated scan. Four critical findings came back and the patch team can only take one emergency change today. Prioritize using the policy (exposure and known exploitation before raw CVSS), and validate a suspected false positive.

**Topology**

```text
  scanner ──> internet-facing DMZ + internal VLANs (+ isolated OT where noted)
  Input: scan_results.csv, policy.txt
```

**Evidence files:** `scan_results.csv`, `policy.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Sort scan_results.csv by CVSS (column 4), highest first. | Command |
| 2 | Apply policy.txt and submit the host that must be patched first. | Submit |
| 3 | Submit the CVE on that host. | Submit |
| 4 | Verify the finding on ftp-02 with a credentialed package check (dpkg -l / rpm -q / Get-HotFix). | Command |
| 5 | Submit the CVE that is a false positive. | Submit |
| 6 | Choose the interim action in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. sort -t, -k4 -nr scan_results.csv  then  cat policy.txt
2. Internet-facing AND in CISA KEV beats a higher CVSS on an internal or isolated host.
3. Answers: track-web (CVE-2024-4577). False positive: CVE-2023-38408 — check with: ssh ftp-02 dpkg -l

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `sort -t, -k4 -nr scan_results.csv` |  |
| 2 | `cat policy.txt` |  |
| 3 | `submit track-web` |  |
| 4 | `submit CVE-2024-4577` |  |
| 5 | `ssh ftp-02 dpkg -l` |  |
| 6 | `submit CVE-2023-38408` |  |
| 7 | `Remediation r1 → B` | Apply compensating controls now (WAF/virtual patch or restrict access, increase monitoring), document the exception with an owner and deadline, and patch at the window |

**Remediation r1:** The vendor patch for track-web needs a maintenance window 5 days out. What do you do meanwhile?

Answer: **B. Apply compensating controls now (WAF/virtual patch or restrict access, increase monitoring), document the exception with an owner and deadline, and patch at the window**

When a patch cannot be applied within SLA, compensating controls reduce exposure and a documented exception tracks residual risk. Hiding or rescoring findings falsifies risk.

</details>

**Debrief.** Risk-based prioritization: exposure + active exploitation (KEV) first, CVSS second; validate with credentialed checks to remove false positives. Exam tie-ins: vulnerability management lifecycle, CVSS, CVE, false positives/negatives, compensating controls and exceptions.

---

## LAB-153

### Vuln Triage: Prioritize Fabrikam Bank's Critical Findings

- **Domain:** 4.0 Security Operations
- **Difficulty:** Beginner · ~18 min
- **Skills/tools:** vulnerability management, CVSS, KEV, false positive, sort
- **Prompt:** `analyst@vm-console:~/scans$`

**Scenario.** Fabrikam Bank ran its monthly authenticated + unauthenticated scan. Four critical findings came back and the patch team can only take one emergency change today. Prioritize using the policy (exposure and known exploitation before raw CVSS), and validate a suspected false positive.

**Topology**

```text
  scanner ──> internet-facing DMZ + internal VLANs (+ isolated OT where noted)
  Input: scan_results.csv, policy.txt
```

**Evidence files:** `scan_results.csv`, `policy.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Sort scan_results.csv by CVSS (column 4), highest first. | Command |
| 2 | Apply policy.txt and submit the host that must be patched first. | Submit |
| 3 | Submit the CVE on that host. | Submit |
| 4 | Verify the finding on core-db with a credentialed package check (dpkg -l / rpm -q / Get-HotFix). | Command |
| 5 | Submit the CVE that is a false positive. | Submit |
| 6 | Choose the interim action in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. sort -t, -k4 -nr scan_results.csv  then  cat policy.txt
2. Internet-facing AND in CISA KEV beats a higher CVSS on an internal or isolated host.
3. Answers: vpn-edge (CVE-2024-21762). False positive: CVE-2024-21413 — check with: ssh core-db dpkg -l

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `sort -t, -k4 -nr scan_results.csv` |  |
| 2 | `cat policy.txt` |  |
| 3 | `submit vpn-edge` |  |
| 4 | `submit CVE-2024-21762` |  |
| 5 | `ssh core-db dpkg -l` |  |
| 6 | `submit CVE-2024-21413` |  |
| 7 | `Remediation r1 → C` | Apply compensating controls now (WAF/virtual patch or restrict access, increase monitoring), document the exception with an owner and deadline, and patch at the window |

**Remediation r1:** The vendor patch for vpn-edge needs a maintenance window 5 days out. What do you do meanwhile?

Answer: **C. Apply compensating controls now (WAF/virtual patch or restrict access, increase monitoring), document the exception with an owner and deadline, and patch at the window**

When a patch cannot be applied within SLA, compensating controls reduce exposure and a documented exception tracks residual risk. Hiding or rescoring findings falsifies risk.

</details>

**Debrief.** Risk-based prioritization: exposure + active exploitation (KEV) first, CVSS second; validate with credentialed checks to remove false positives. Exam tie-ins: vulnerability management lifecycle, CVSS, CVE, false positives/negatives, compensating controls and exceptions.

---

## LAB-154

### Vuln Triage: Prioritize Tailspin Toys's Critical Findings

- **Domain:** 4.0 Security Operations
- **Difficulty:** Intermediate · ~12 min
- **Skills/tools:** vulnerability management, CVSS, KEV, false positive, sort
- **Prompt:** `analyst@vm-console:~/scans$`

**Scenario.** Tailspin Toys ran its monthly authenticated + unauthenticated scan. Four critical findings came back and the patch team can only take one emergency change today. Prioritize using the policy (exposure and known exploitation before raw CVSS), and validate a suspected false positive.

**Topology**

```text
  scanner ──> internet-facing DMZ + internal VLANs (+ isolated OT where noted)
  Input: scan_results.csv, policy.txt
```

**Evidence files:** `scan_results.csv`, `policy.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Sort scan_results.csv by CVSS (column 4), highest first. | Command |
| 2 | Apply policy.txt and submit the host that must be patched first. | Submit |
| 3 | Submit the CVE on that host. | Submit |
| 4 | Verify the finding on build-01 with a credentialed package check (dpkg -l / rpm -q / Get-HotFix). | Command |
| 5 | Submit the CVE that is a false positive. | Submit |
| 6 | Choose the interim action in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. sort -t, -k4 -nr scan_results.csv  then  cat policy.txt
2. Internet-facing AND in CISA KEV beats a higher CVSS on an internal or isolated host.
3. Answers: shop-web (CVE-2023-50164). False positive: CVE-2024-3094 — check with: ssh build-01 dpkg -l

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `sort -t, -k4 -nr scan_results.csv` |  |
| 2 | `cat policy.txt` |  |
| 3 | `submit shop-web` |  |
| 4 | `submit CVE-2023-50164` |  |
| 5 | `ssh build-01 dpkg -l` |  |
| 6 | `submit CVE-2024-3094` |  |
| 7 | `Remediation r1 → D` | Apply compensating controls now (WAF/virtual patch or restrict access, increase monitoring), document the exception with an owner and deadline, and patch at the window |

**Remediation r1:** The vendor patch for shop-web needs a maintenance window 5 days out. What do you do meanwhile?

Answer: **D. Apply compensating controls now (WAF/virtual patch or restrict access, increase monitoring), document the exception with an owner and deadline, and patch at the window**

When a patch cannot be applied within SLA, compensating controls reduce exposure and a documented exception tracks residual risk. Hiding or rescoring findings falsifies risk.

</details>

**Debrief.** Risk-based prioritization: exposure + active exploitation (KEV) first, CVSS second; validate with credentialed checks to remove false positives. Exam tie-ins: vulnerability management lifecycle, CVSS, CVE, false positives/negatives, compensating controls and exceptions.

---

## LAB-155

### Vuln Triage: Prioritize Adatum Energy's Critical Findings

- **Domain:** 4.0 Security Operations
- **Difficulty:** Intermediate · ~15 min
- **Skills/tools:** vulnerability management, CVSS, KEV, false positive, sort
- **Prompt:** `analyst@vm-console:~/scans$`

**Scenario.** Adatum Energy ran its monthly authenticated + unauthenticated scan. Four critical findings came back and the patch team can only take one emergency change today. Prioritize using the policy (exposure and known exploitation before raw CVSS), and validate a suspected false positive.

**Topology**

```text
  scanner ──> internet-facing DMZ + internal VLANs (+ isolated OT where noted)
  Input: scan_results.csv, policy.txt
```

**Evidence files:** `scan_results.csv`, `policy.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Sort scan_results.csv by CVSS (column 4), highest first. | Command |
| 2 | Apply policy.txt and submit the host that must be patched first. | Submit |
| 3 | Submit the CVE on that host. | Submit |
| 4 | Verify the finding on dev-vm with a credentialed package check (dpkg -l / rpm -q / Get-HotFix). | Command |
| 5 | Submit the CVE that is a false positive. | Submit |
| 6 | Choose the interim action in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. sort -t, -k4 -nr scan_results.csv  then  cat policy.txt
2. Internet-facing AND in CISA KEV beats a higher CVSS on an internal or isolated host.
3. Answers: hist-web (CVE-2023-4966). False positive: CVE-2024-6387 — check with: ssh dev-vm dpkg -l

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `sort -t, -k4 -nr scan_results.csv` |  |
| 2 | `cat policy.txt` |  |
| 3 | `submit hist-web` |  |
| 4 | `submit CVE-2023-4966` |  |
| 5 | `ssh dev-vm dpkg -l` |  |
| 6 | `submit CVE-2024-6387` |  |
| 7 | `Remediation r1 → A` | Apply compensating controls now (WAF/virtual patch or restrict access, increase monitoring), document the exception with an owner and deadline, and patch at the window |

**Remediation r1:** The vendor patch for hist-web needs a maintenance window 5 days out. What do you do meanwhile?

Answer: **A. Apply compensating controls now (WAF/virtual patch or restrict access, increase monitoring), document the exception with an owner and deadline, and patch at the window**

When a patch cannot be applied within SLA, compensating controls reduce exposure and a documented exception tracks residual risk. Hiding or rescoring findings falsifies risk.

</details>

**Debrief.** Risk-based prioritization: exposure + active exploitation (KEV) first, CVSS second; validate with credentialed checks to remove false positives. Exam tie-ins: vulnerability management lifecycle, CVSS, CVE, false positives/negatives, compensating controls and exceptions.

---

## LAB-156

### Vuln Triage: Prioritize Litware Labs's Critical Findings

- **Domain:** 4.0 Security Operations
- **Difficulty:** Intermediate · ~18 min
- **Skills/tools:** vulnerability management, CVSS, KEV, false positive, sort
- **Prompt:** `analyst@vm-console:~/scans$`

**Scenario.** Litware Labs ran its monthly authenticated + unauthenticated scan. Four critical findings came back and the patch team can only take one emergency change today. Prioritize using the policy (exposure and known exploitation before raw CVSS), and validate a suspected false positive.

**Topology**

```text
  scanner ──> internet-facing DMZ + internal VLANs (+ isolated OT where noted)
  Input: scan_results.csv, policy.txt
```

**Evidence files:** `scan_results.csv`, `policy.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Sort scan_results.csv by CVSS (column 4), highest first. | Command |
| 2 | Apply policy.txt and submit the host that must be patched first. | Submit |
| 3 | Submit the CVE on that host. | Submit |
| 4 | Verify the finding on lab-vm with a credentialed package check (dpkg -l / rpm -q / Get-HotFix). | Command |
| 5 | Submit the CVE that is a false positive. | Submit |
| 6 | Choose the interim action in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. sort -t, -k4 -nr scan_results.csv  then  cat policy.txt
2. Internet-facing AND in CISA KEV beats a higher CVSS on an internal or isolated host.
3. Answers: git01 (CVE-2023-7028). False positive: CVE-2021-3156 — check with: ssh lab-vm dpkg -l

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `sort -t, -k4 -nr scan_results.csv` |  |
| 2 | `cat policy.txt` |  |
| 3 | `submit git01` |  |
| 4 | `submit CVE-2023-7028` |  |
| 5 | `ssh lab-vm dpkg -l` |  |
| 6 | `submit CVE-2021-3156` |  |
| 7 | `Remediation r1 → B` | Apply compensating controls now (WAF/virtual patch or restrict access, increase monitoring), document the exception with an owner and deadline, and patch at the window |

**Remediation r1:** The vendor patch for git01 needs a maintenance window 5 days out. What do you do meanwhile?

Answer: **B. Apply compensating controls now (WAF/virtual patch or restrict access, increase monitoring), document the exception with an owner and deadline, and patch at the window**

When a patch cannot be applied within SLA, compensating controls reduce exposure and a documented exception tracks residual risk. Hiding or rescoring findings falsifies risk.

</details>

**Debrief.** Risk-based prioritization: exposure + active exploitation (KEV) first, CVSS second; validate with credentialed checks to remove false positives. Exam tie-ins: vulnerability management lifecycle, CVSS, CVE, false positives/negatives, compensating controls and exceptions.

---

## LAB-157

### Vuln Triage: Prioritize Proseware Insurance's Critical Findings

- **Domain:** 4.0 Security Operations
- **Difficulty:** Intermediate · ~12 min
- **Skills/tools:** vulnerability management, CVSS, KEV, false positive, sort
- **Prompt:** `analyst@vm-console:~/scans$`

**Scenario.** Proseware Insurance ran its monthly authenticated + unauthenticated scan. Four critical findings came back and the patch team can only take one emergency change today. Prioritize using the policy (exposure and known exploitation before raw CVSS), and validate a suspected false positive.

**Topology**

```text
  scanner ──> internet-facing DMZ + internal VLANs (+ isolated OT where noted)
  Input: scan_results.csv, policy.txt
```

**Evidence files:** `scan_results.csv`, `policy.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Sort scan_results.csv by CVSS (column 4), highest first. | Command |
| 2 | Apply policy.txt and submit the host that must be patched first. | Submit |
| 3 | Submit the CVE on that host. | Submit |
| 4 | Verify the finding on dc02 with a credentialed package check (dpkg -l / rpm -q / Get-HotFix). | Command |
| 5 | Submit the CVE that is a false positive. | Submit |
| 6 | Choose the interim action in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. sort -t, -k4 -nr scan_results.csv  then  cat policy.txt
2. Internet-facing AND in CISA KEV beats a higher CVSS on an internal or isolated host.
3. Answers: claims-portal (CVE-2023-34362). False positive: CVE-2022-26923 — check with: ssh dc02 dpkg -l

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `sort -t, -k4 -nr scan_results.csv` |  |
| 2 | `cat policy.txt` |  |
| 3 | `submit claims-portal` |  |
| 4 | `submit CVE-2023-34362` |  |
| 5 | `ssh dc02 dpkg -l` |  |
| 6 | `submit CVE-2022-26923` |  |
| 7 | `Remediation r1 → C` | Apply compensating controls now (WAF/virtual patch or restrict access, increase monitoring), document the exception with an owner and deadline, and patch at the window |

**Remediation r1:** The vendor patch for claims-portal needs a maintenance window 5 days out. What do you do meanwhile?

Answer: **C. Apply compensating controls now (WAF/virtual patch or restrict access, increase monitoring), document the exception with an owner and deadline, and patch at the window**

When a patch cannot be applied within SLA, compensating controls reduce exposure and a documented exception tracks residual risk. Hiding or rescoring findings falsifies risk.

</details>

**Debrief.** Risk-based prioritization: exposure + active exploitation (KEV) first, CVSS second; validate with credentialed checks to remove false positives. Exam tie-ins: vulnerability management lifecycle, CVSS, CVE, false positives/negatives, compensating controls and exceptions.

---

## LAB-158

### Vuln Triage: Prioritize Woodgrove Retail's Critical Findings

- **Domain:** 4.0 Security Operations
- **Difficulty:** Incident Responder · ~15 min
- **Skills/tools:** vulnerability management, CVSS, KEV, false positive, sort
- **Prompt:** `analyst@vm-console:~/scans$`

**Scenario.** Woodgrove Retail ran its monthly authenticated + unauthenticated scan. Four critical findings came back and the patch team can only take one emergency change today. Prioritize using the policy (exposure and known exploitation before raw CVSS), and validate a suspected false positive.

**Topology**

```text
  scanner ──> internet-facing DMZ + internal VLANs (+ isolated OT where noted)
  Input: scan_results.csv, policy.txt
```

**Evidence files:** `scan_results.csv`, `policy.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Sort scan_results.csv by CVSS (column 4), highest first. | Command |
| 2 | Apply policy.txt and submit the host that must be patched first. | Submit |
| 3 | Submit the CVE on that host. | Submit |
| 4 | Verify the finding on pos-hub with a credentialed package check (dpkg -l / rpm -q / Get-HotFix). | Command |
| 5 | Submit the CVE that is a false positive. | Submit |
| 6 | Choose the interim action in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. sort -t, -k4 -nr scan_results.csv  then  cat policy.txt
2. Internet-facing AND in CISA KEV beats a higher CVSS on an internal or isolated host.
3. Answers: ecom (CVE-2024-4577). False positive: CVE-2024-38063 — check with: ssh pos-hub dpkg -l

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `sort -t, -k4 -nr scan_results.csv` |  |
| 2 | `cat policy.txt` |  |
| 3 | `submit ecom` |  |
| 4 | `submit CVE-2024-4577` |  |
| 5 | `ssh pos-hub dpkg -l` |  |
| 6 | `submit CVE-2024-38063` |  |
| 7 | `Remediation r1 → D` | Apply compensating controls now (WAF/virtual patch or restrict access, increase monitoring), document the exception with an owner and deadline, and patch at the window |

**Remediation r1:** The vendor patch for ecom needs a maintenance window 5 days out. What do you do meanwhile?

Answer: **D. Apply compensating controls now (WAF/virtual patch or restrict access, increase monitoring), document the exception with an owner and deadline, and patch at the window**

When a patch cannot be applied within SLA, compensating controls reduce exposure and a documented exception tracks residual risk. Hiding or rescoring findings falsifies risk.

</details>

**Debrief.** Risk-based prioritization: exposure + active exploitation (KEV) first, CVSS second; validate with credentialed checks to remove false positives. Exam tie-ins: vulnerability management lifecycle, CVSS, CVE, false positives/negatives, compensating controls and exceptions.

---

## LAB-159

### Vuln Triage: Prioritize Wide World Importers's Critical Findings

- **Domain:** 4.0 Security Operations
- **Difficulty:** Incident Responder · ~18 min
- **Skills/tools:** vulnerability management, CVSS, KEV, false positive, sort
- **Prompt:** `analyst@vm-console:~/scans$`

**Scenario.** Wide World Importers ran its monthly authenticated + unauthenticated scan. Four critical findings came back and the patch team can only take one emergency change today. Prioritize using the policy (exposure and known exploitation before raw CVSS), and validate a suspected false positive.

**Topology**

```text
  scanner ──> internet-facing DMZ + internal VLANs (+ isolated OT where noted)
  Input: scan_results.csv, policy.txt
```

**Evidence files:** `scan_results.csv`, `policy.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Sort scan_results.csv by CVSS (column 4), highest first. | Command |
| 2 | Apply policy.txt and submit the host that must be patched first. | Submit |
| 3 | Submit the CVE on that host. | Submit |
| 4 | Verify the finding on mon01 with a credentialed package check (dpkg -l / rpm -q / Get-HotFix). | Command |
| 5 | Submit the CVE that is a false positive. | Submit |
| 6 | Choose the interim action in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. sort -t, -k4 -nr scan_results.csv  then  cat policy.txt
2. Internet-facing AND in CISA KEV beats a higher CVSS on an internal or isolated host.
3. Answers: edi-gw (CVE-2024-5806). False positive: CVE-2024-6387 — check with: ssh mon01 dpkg -l

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `sort -t, -k4 -nr scan_results.csv` |  |
| 2 | `cat policy.txt` |  |
| 3 | `submit edi-gw` |  |
| 4 | `submit CVE-2024-5806` |  |
| 5 | `ssh mon01 dpkg -l` |  |
| 6 | `submit CVE-2024-6387` |  |
| 7 | `Remediation r1 → A` | Apply compensating controls now (WAF/virtual patch or restrict access, increase monitoring), document the exception with an owner and deadline, and patch at the window |

**Remediation r1:** The vendor patch for edi-gw needs a maintenance window 5 days out. What do you do meanwhile?

Answer: **A. Apply compensating controls now (WAF/virtual patch or restrict access, increase monitoring), document the exception with an owner and deadline, and patch at the window**

When a patch cannot be applied within SLA, compensating controls reduce exposure and a documented exception tracks residual risk. Hiding or rescoring findings falsifies risk.

</details>

**Debrief.** Risk-based prioritization: exposure + active exploitation (KEV) first, CVSS second; validate with credentialed checks to remove false positives. Exam tie-ins: vulnerability management lifecycle, CVSS, CVE, false positives/negatives, compensating controls and exceptions.

---

## LAB-160

### Vuln Triage: Prioritize Trey Research's Critical Findings

- **Domain:** 4.0 Security Operations
- **Difficulty:** Incident Responder · ~12 min
- **Skills/tools:** vulnerability management, CVSS, KEV, false positive, sort
- **Prompt:** `analyst@vm-console:~/scans$`

**Scenario.** Trey Research ran its monthly authenticated + unauthenticated scan. Four critical findings came back and the patch team can only take one emergency change today. Prioritize using the policy (exposure and known exploitation before raw CVSS), and validate a suspected false positive.

**Topology**

```text
  scanner ──> internet-facing DMZ + internal VLANs (+ isolated OT where noted)
  Input: scan_results.csv, policy.txt
```

**Evidence files:** `scan_results.csv`, `policy.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Sort scan_results.csv by CVSS (column 4), highest first. | Command |
| 2 | Apply policy.txt and submit the host that must be patched first. | Submit |
| 3 | Submit the CVE on that host. | Submit |
| 4 | Verify the finding on stats with a credentialed package check (dpkg -l / rpm -q / Get-HotFix). | Command |
| 5 | Submit the CVE that is a false positive. | Submit |
| 6 | Choose the interim action in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. sort -t, -k4 -nr scan_results.csv  then  cat policy.txt
2. Internet-facing AND in CISA KEV beats a higher CVSS on an internal or isolated host.
3. Answers: lims-web (CVE-2024-24919). False positive: CVE-2023-38545 — check with: ssh stats dpkg -l

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `sort -t, -k4 -nr scan_results.csv` |  |
| 2 | `cat policy.txt` |  |
| 3 | `submit lims-web` |  |
| 4 | `submit CVE-2024-24919` |  |
| 5 | `ssh stats dpkg -l` |  |
| 6 | `submit CVE-2023-38545` |  |
| 7 | `Remediation r1 → B` | Apply compensating controls now (WAF/virtual patch or restrict access, increase monitoring), document the exception with an owner and deadline, and patch at the window |

**Remediation r1:** The vendor patch for lims-web needs a maintenance window 5 days out. What do you do meanwhile?

Answer: **B. Apply compensating controls now (WAF/virtual patch or restrict access, increase monitoring), document the exception with an owner and deadline, and patch at the window**

When a patch cannot be applied within SLA, compensating controls reduce exposure and a documented exception tracks residual risk. Hiding or rescoring findings falsifies risk.

</details>

**Debrief.** Risk-based prioritization: exposure + active exploitation (KEV) first, CVSS second; validate with credentialed checks to remove false positives. Exam tie-ins: vulnerability management lifecycle, CVSS, CVE, false positives/negatives, compensating controls and exceptions.
