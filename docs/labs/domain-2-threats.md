# Labs: 2.0 Threats, Vulnerabilities, and Mitigations

42 labs. Back to the [Lab Guide](../LABS.md).

> **Spoiler warning:** each lab ends with a full solution walkthrough.

- [LAB-001](#lab-001) Recon: The Unregistered HMI on the Factory Floor (Beginner)
- [LAB-006](#lab-006) Web Log Forensics: Injection on the Storefront (Intermediate)
- [LAB-031](#lab-031) Recon: Unregistered TELNET Service at Northwind Health (Beginner)
- [LAB-032](#lab-032) Recon: Unregistered FTP Service at Contoso Logistics (Beginner)
- [LAB-033](#lab-033) Recon: Unregistered HTTP Service at Fabrikam Bank (Beginner)
- [LAB-034](#lab-034) Recon: Unregistered MICROSOFT-DS Service at Tailspin Toys (Intermediate)
- [LAB-035](#lab-035) Recon: Unregistered LDAP Service at Adatum Energy (Intermediate)
- [LAB-036](#lab-036) Recon: Unregistered MS-WBT-SERVER Service at Litware Labs (Intermediate)
- [LAB-037](#lab-037) Recon: Unregistered VNC Service at Proseware Insurance (Intermediate)
- [LAB-038](#lab-038) Recon: Unregistered MYSQL Service at Woodgrove Retail (Incident Responder)
- [LAB-039](#lab-039) Recon: Unregistered REDIS Service at Wide World Importers (Incident Responder)
- [LAB-040](#lab-040) Recon: Unregistered HTTP Service at Trey Research (Incident Responder)
- [LAB-041](#lab-041) Web Forensics: SQL injection at Tailspin Toys (Beginner)
- [LAB-042](#lab-042) Web Forensics: SQL injection at Woodgrove Retail (Beginner)
- [LAB-043](#lab-043) Web Forensics: Reflected XSS at Litware Labs (Beginner)
- [LAB-044](#lab-044) Web Forensics: Directory traversal at Contoso Logistics (Intermediate)
- [LAB-045](#lab-045) Web Forensics: Command injection at Adatum Energy (Intermediate)
- [LAB-046](#lab-046) Web Forensics: SSRF at Wide World Importers (Intermediate)
- [LAB-047](#lab-047) Web Forensics: Web shell at Proseware Insurance (Intermediate)
- [LAB-048](#lab-048) Web Forensics: Directory enumeration at Fabrikam Bank (Incident Responder)
- [LAB-049](#lab-049) Web Forensics: LFI at Trey Research (Incident Responder)
- [LAB-050](#lab-050) Web Forensics: Stored XSS at Northwind Health (Incident Responder)
- [LAB-051](#lab-051) Phishing Triage: BEC wire-transfer request at Fabrikam Bank (Beginner)
- [LAB-052](#lab-052) Phishing Triage: Vendor invoice redirection at Contoso Logistics (Beginner)
- [LAB-053](#lab-053) Phishing Triage: Credential harvesting at Northwind Health (Beginner)
- [LAB-054](#lab-054) Phishing Triage: Payroll diversion at Woodgrove Retail (Intermediate)
- [LAB-055](#lab-055) Phishing Triage: Fake file-share notification at Litware Labs (Intermediate)
- [LAB-056](#lab-056) Phishing Triage: MFA fatigue / credential harvesting at Adatum Energy (Intermediate)
- [LAB-057](#lab-057) Phishing Triage: Gift-card BEC with spoofed From at Tailspin Toys (Intermediate)
- [LAB-058](#lab-058) Phishing Triage: Malicious attachment (HTML smuggling) at Proseware Insurance (Incident Responder)
- [LAB-059](#lab-059) Phishing Triage: Thread hijack from compromised vendor at Wide World Importers (Incident Responder)
- [LAB-060](#lab-060) Phishing Triage: DocuSign-style e-signature lure at Trey Research (Incident Responder)
- [LAB-061](#lab-061) Wireless Assessment: Evil twin (open) at Northwind Health (Beginner)
- [LAB-062](#lab-062) Wireless Assessment: Legacy WEP at Contoso Logistics (Beginner)
- [LAB-063](#lab-063) Wireless Assessment: WPS enabled at Fabrikam Bank (Beginner)
- [LAB-064](#lab-064) Wireless Assessment: Deauthentication flood at Tailspin Toys (Intermediate)
- [LAB-065](#lab-065) Wireless Assessment: Rogue AP on the LAN at Adatum Energy (Intermediate)
- [LAB-066](#lab-066) Wireless Assessment: WPA/TKIP downgrade at Litware Labs (Intermediate)
- [LAB-067](#lab-067) Wireless Assessment: Evil twin with captive portal at Proseware Insurance (Intermediate)
- [LAB-068](#lab-068) Wireless Assessment: Default-configured consumer AP at Woodgrove Retail (Incident Responder)
- [LAB-069](#lab-069) Wireless Assessment: KARMA / probe-response attack at Wide World Importers (Incident Responder)
- [LAB-070](#lab-070) Wireless Assessment: PMKID / weak PSK exposure at Trey Research (Incident Responder)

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

| Step | Command / action | Notes |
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

| Step | Command / action | Notes |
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

## LAB-031

### Recon: Unregistered TELNET Service at Northwind Health

- **Domain:** 2.0 Threats, Vulnerabilities, and Mitigations
- **Difficulty:** Beginner · ~10 min
- **Skills/tools:** nmap, discovery, telnet, asset management
- **Prompt:** `analyst@kali:~$`

**Scenario.** Northwind Health: A kiosk appeared on the clinic VLAN after a vendor visit. You hold signed Rules of Engagement for 10.40.12.0/24. Find the host that is not in the asset inventory, fingerprint it, and confirm the insecure service without exploiting it.

**Topology**

```text
  [ scanner VLAN ] ──> fw ──> 10.40.12.0/24
      .1  gw-clinic
      .10  pacs-01
      .11  pacs-02
      .20  ehr-app
      .???  (not in assets.csv)
```

**Evidence files:** `assets.csv`, `roe.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Discover live hosts on 10.40.12.0/24 with a ping sweep. | Command |
| 2 | Compare with assets.csv and run a service/version scan on the unregistered host. | Command |
| 3 | Submit the TCP port of the cleartext remote shell. | Submit |
| 4 | Confirm the weakness with a read-only check (banner grab). | Command |
| 5 | Pick the remediation in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. nmap -sn 10.40.12.0/24 then compare with cat assets.csv
2. The unknown host is 10.40.12.77. Run: nmap -sV 10.40.12.77
3. Port 23. Confirm with: nc 10.40.12.77 23

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `nmap -sn 10.40.12.0/24` |  |
| 2 | `cat assets.csv` |  |
| 3 | `nmap -sV 10.40.12.77` |  |
| 4 | `submit 23` |  |
| 5 | `nc 10.40.12.77 23` |  |
| 6 | `Remediation r1 → B` | Register the asset, then replace/lock down the service: SSH (22) with key-based auth |

**Remediation r1:** What is the BEST remediation for the telnet exposure on 10.40.12.77?

Answer: **B. Register the asset, then replace/lock down the service: SSH (22) with key-based auth**

Unregistered assets with insecure services are classic attack surface. Asset management plus secure protocols (SSH (22) with key-based auth) and least-functionality configuration remove the exposure. Blocking ping or renaming is obscurity; AV does not fix a misconfigured service.

</details>

**Debrief.** You detected an unmanaged asset and an insecure service (telnet/23). Exam tie-ins: asset inventory, secure protocols, default credentials, unnecessary services, and authorized scanning under Rules of Engagement.

---

## LAB-032

### Recon: Unregistered FTP Service at Contoso Logistics

- **Domain:** 2.0 Threats, Vulnerabilities, and Mitigations
- **Difficulty:** Beginner · ~13 min
- **Skills/tools:** nmap, discovery, ftp, asset management
- **Prompt:** `analyst@kali:~$`

**Scenario.** Contoso Logistics: Warehouse staff installed a label server so scanners could upload files. You hold signed Rules of Engagement for 10.22.5.0/24. Find the host that is not in the asset inventory, fingerprint it, and confirm the insecure service without exploiting it.

**Topology**

```text
  [ scanner VLAN ] ──> fw ──> 10.22.5.0/24
      .1  gw-dc
      .15  wms-01
      .16  wms-02
      .30  print-01
      .???  (not in assets.csv)
```

**Evidence files:** `assets.csv`, `roe.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Discover live hosts on 10.22.5.0/24 with a ping sweep. | Command |
| 2 | Compare with assets.csv and run a service/version scan on the unregistered host. | Command |
| 3 | Submit the TCP port of the cleartext file-transfer service that allows anonymous login. | Submit |
| 4 | Confirm the weakness with a read-only check (banner grab). | Command |
| 5 | Pick the remediation in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. nmap -sn 10.22.5.0/24 then compare with cat assets.csv
2. The unknown host is 10.22.5.140. Run: nmap -sV 10.22.5.140
3. Port 21. Confirm with: nc 10.22.5.140 21

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `nmap -sn 10.22.5.0/24` |  |
| 2 | `cat assets.csv` |  |
| 3 | `nmap -sV 10.22.5.140` |  |
| 4 | `submit 21` |  |
| 5 | `nc 10.22.5.140 21` |  |
| 6 | `Remediation r1 → C` | Register the asset, then replace/lock down the service: SFTP/FTPS with named accounts |

**Remediation r1:** What is the BEST remediation for the ftp exposure on 10.22.5.140?

Answer: **C. Register the asset, then replace/lock down the service: SFTP/FTPS with named accounts**

Unregistered assets with insecure services are classic attack surface. Asset management plus secure protocols (SFTP/FTPS with named accounts) and least-functionality configuration remove the exposure. Blocking ping or renaming is obscurity; AV does not fix a misconfigured service.

</details>

**Debrief.** You detected an unmanaged asset and an insecure service (ftp/21). Exam tie-ins: asset inventory, secure protocols, default credentials, unnecessary services, and authorized scanning under Rules of Engagement.

---

## LAB-033

### Recon: Unregistered HTTP Service at Fabrikam Bank

- **Domain:** 2.0 Threats, Vulnerabilities, and Mitigations
- **Difficulty:** Beginner · ~16 min
- **Skills/tools:** nmap, discovery, http, asset management
- **Prompt:** `analyst@kali:~$`

**Scenario.** Fabrikam Bank: Branch IT added a "temporary" router to bypass a slow link. You hold signed Rules of Engagement for 172.16.40.0/24. Find the host that is not in the asset inventory, fingerprint it, and confirm the insecure service without exploiting it.

**Topology**

```text
  [ scanner VLAN ] ──> fw ──> 172.16.40.0/24
      .1  core-sw
      .5  atm-mgmt
      .6  atm-mgmt2
      .50  jump01
      .???  (not in assets.csv)
```

**Evidence files:** `assets.csv`, `roe.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Discover live hosts on 172.16.40.0/24 with a ping sweep. | Command |
| 2 | Compare with assets.csv and run a service/version scan on the unregistered host. | Command |
| 3 | Submit the TCP port of the management web interface served without TLS. | Submit |
| 4 | Confirm the weakness with a read-only check (banner grab). | Command |
| 5 | Pick the remediation in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. nmap -sn 172.16.40.0/24 then compare with cat assets.csv
2. The unknown host is 172.16.40.9. Run: nmap -sV 172.16.40.9
3. Port 80. Confirm with: nc 172.16.40.9 80

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `nmap -sn 172.16.40.0/24` |  |
| 2 | `cat assets.csv` |  |
| 3 | `nmap -sV 172.16.40.9` |  |
| 4 | `submit 80` |  |
| 5 | `nc 172.16.40.9 80` |  |
| 6 | `Remediation r1 → D` | Register the asset, then replace/lock down the service: HTTPS-only management restricted to the management VLAN |

**Remediation r1:** What is the BEST remediation for the http exposure on 172.16.40.9?

Answer: **D. Register the asset, then replace/lock down the service: HTTPS-only management restricted to the management VLAN**

Unregistered assets with insecure services are classic attack surface. Asset management plus secure protocols (HTTPS-only management restricted to the management VLAN) and least-functionality configuration remove the exposure. Blocking ping or renaming is obscurity; AV does not fix a misconfigured service.

</details>

**Debrief.** You detected an unmanaged asset and an insecure service (http/80). Exam tie-ins: asset inventory, secure protocols, default credentials, unnecessary services, and authorized scanning under Rules of Engagement.

---

## LAB-034

### Recon: Unregistered MICROSOFT-DS Service at Tailspin Toys

- **Domain:** 2.0 Threats, Vulnerabilities, and Mitigations
- **Difficulty:** Intermediate · ~10 min
- **Skills/tools:** nmap, discovery, microsoft-ds, asset management
- **Prompt:** `analyst@kali:~$`

**Scenario.** Tailspin Toys: An old NAS was re-racked in the office after a cleanup. You hold signed Rules of Engagement for 10.8.3.0/24. Find the host that is not in the asset inventory, fingerprint it, and confirm the insecure service without exploiting it.

**Topology**

```text
  [ scanner VLAN ] ──> fw ──> 10.8.3.0/24
      .1  gw-office
      .10  dc01
      .11  dc02
      .25  files01
      .???  (not in assets.csv)
```

**Evidence files:** `assets.csv`, `roe.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Discover live hosts on 10.8.3.0/24 with a ping sweep. | Command |
| 2 | Compare with assets.csv and run a service/version scan on the unregistered host. | Command |
| 3 | Submit the TCP port of the file-sharing service still negotiating SMBv1. | Submit |
| 4 | Confirm the weakness with a read-only check (nmap). | Command |
| 5 | Pick the remediation in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. nmap -sn 10.8.3.0/24 then compare with cat assets.csv
2. The unknown host is 10.8.3.210. Run: nmap -sV 10.8.3.210
3. Port 445. Confirm with: nmap --script smb-protocols -p445 10.8.3.210

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `nmap -sn 10.8.3.0/24` |  |
| 2 | `cat assets.csv` |  |
| 3 | `nmap -sV 10.8.3.210` |  |
| 4 | `submit 445` |  |
| 5 | `nmap --script smb-protocols -p445 10.8.3.210` |  |
| 6 | `Remediation r1 → A` | Register the asset, then replace/lock down the service: SMBv3 only with signing/encryption, SMBv1 disabled |

**Remediation r1:** What is the BEST remediation for the microsoft-ds exposure on 10.8.3.210?

Answer: **A. Register the asset, then replace/lock down the service: SMBv3 only with signing/encryption, SMBv1 disabled**

Unregistered assets with insecure services are classic attack surface. Asset management plus secure protocols (SMBv3 only with signing/encryption, SMBv1 disabled) and least-functionality configuration remove the exposure. Blocking ping or renaming is obscurity; AV does not fix a misconfigured service.

</details>

**Debrief.** You detected an unmanaged asset and an insecure service (microsoft-ds/445). Exam tie-ins: asset inventory, secure protocols, default credentials, unnecessary services, and authorized scanning under Rules of Engagement.

---

## LAB-035

### Recon: Unregistered LDAP Service at Adatum Energy

- **Domain:** 2.0 Threats, Vulnerabilities, and Mitigations
- **Difficulty:** Intermediate · ~13 min
- **Skills/tools:** nmap, discovery, ldap, asset management
- **Prompt:** `analyst@kali:~$`

**Scenario.** Adatum Energy: A contractor deployed a directory replica to speed up logins at a substation. You hold signed Rules of Engagement for 10.60.1.0/24. Find the host that is not in the asset inventory, fingerprint it, and confirm the insecure service without exploiting it.

**Topology**

```text
  [ scanner VLAN ] ──> fw ──> 10.60.1.0/24
      .1  gw-ot-dmz
      .10  hist-01
      .12  scada-web
      .40  patch-01
      .???  (not in assets.csv)
```

**Evidence files:** `assets.csv`, `roe.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Discover live hosts on 10.60.1.0/24 with a ping sweep. | Command |
| 2 | Compare with assets.csv and run a service/version scan on the unregistered host. | Command |
| 3 | Submit the TCP port of the directory service accepting simple binds in cleartext. | Submit |
| 4 | Confirm the weakness with a read-only check (ldapsearch). | Command |
| 5 | Pick the remediation in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. nmap -sn 10.60.1.0/24 then compare with cat assets.csv
2. The unknown host is 10.60.1.33. Run: nmap -sV 10.60.1.33
3. Port 389. Confirm with: ldapsearch -x -H ldap://10.60.1.33 -s base

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `nmap -sn 10.60.1.0/24` |  |
| 2 | `cat assets.csv` |  |
| 3 | `nmap -sV 10.60.1.33` |  |
| 4 | `submit 389` |  |
| 5 | `ldapsearch -x -H ldap://10.60.1.33 -s base` |  |
| 6 | `Remediation r1 → B` | Register the asset, then replace/lock down the service: LDAPS (636) or StartTLS with simple binds over cleartext disabled |

**Remediation r1:** What is the BEST remediation for the ldap exposure on 10.60.1.33?

Answer: **B. Register the asset, then replace/lock down the service: LDAPS (636) or StartTLS with simple binds over cleartext disabled**

Unregistered assets with insecure services are classic attack surface. Asset management plus secure protocols (LDAPS (636) or StartTLS with simple binds over cleartext disabled) and least-functionality configuration remove the exposure. Blocking ping or renaming is obscurity; AV does not fix a misconfigured service.

</details>

**Debrief.** You detected an unmanaged asset and an insecure service (ldap/389). Exam tie-ins: asset inventory, secure protocols, default credentials, unnecessary services, and authorized scanning under Rules of Engagement.

---

## LAB-036

### Recon: Unregistered MS-WBT-SERVER Service at Litware Labs

- **Domain:** 2.0 Threats, Vulnerabilities, and Mitigations
- **Difficulty:** Intermediate · ~16 min
- **Skills/tools:** nmap, discovery, ms-wbt-server, asset management
- **Prompt:** `analyst@kali:~$`

**Scenario.** Litware Labs: A developer set up a personal Windows test box and opened RDP to the lab. You hold signed Rules of Engagement for 10.70.9.0/24. Find the host that is not in the asset inventory, fingerprint it, and confirm the insecure service without exploiting it.

**Topology**

```text
  [ scanner VLAN ] ──> fw ──> 10.70.9.0/24
      .1  gw-lab
      .20  build-01
      .21  build-02
      .30  artifact-01
      .???  (not in assets.csv)
```

**Evidence files:** `assets.csv`, `roe.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Discover live hosts on 10.70.9.0/24 with a ping sweep. | Command |
| 2 | Compare with assets.csv and run a service/version scan on the unregistered host. | Command |
| 3 | Submit the TCP port of the remote desktop service without Network Level Authentication. | Submit |
| 4 | Confirm the weakness with a read-only check (nmap). | Command |
| 5 | Pick the remediation in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. nmap -sn 10.70.9.0/24 then compare with cat assets.csv
2. The unknown host is 10.70.9.88. Run: nmap -sV 10.70.9.88
3. Port 3389. Confirm with: nmap --script rdp-enum-encryption -p3389 10.70.9.88

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `nmap -sn 10.70.9.0/24` |  |
| 2 | `cat assets.csv` |  |
| 3 | `nmap -sV 10.70.9.88` |  |
| 4 | `submit 3389` |  |
| 5 | `nmap --script rdp-enum-encryption -p3389 10.70.9.88` |  |
| 6 | `Remediation r1 → C` | Register the asset, then replace/lock down the service: RDP only through a gateway/bastion with NLA + MFA |

**Remediation r1:** What is the BEST remediation for the ms-wbt-server exposure on 10.70.9.88?

Answer: **C. Register the asset, then replace/lock down the service: RDP only through a gateway/bastion with NLA + MFA**

Unregistered assets with insecure services are classic attack surface. Asset management plus secure protocols (RDP only through a gateway/bastion with NLA + MFA) and least-functionality configuration remove the exposure. Blocking ping or renaming is obscurity; AV does not fix a misconfigured service.

</details>

**Debrief.** You detected an unmanaged asset and an insecure service (ms-wbt-server/3389). Exam tie-ins: asset inventory, secure protocols, default credentials, unnecessary services, and authorized scanning under Rules of Engagement.

---

## LAB-037

### Recon: Unregistered VNC Service at Proseware Insurance

- **Domain:** 2.0 Threats, Vulnerabilities, and Mitigations
- **Difficulty:** Intermediate · ~10 min
- **Skills/tools:** nmap, discovery, vnc, asset management
- **Prompt:** `analyst@kali:~$`

**Scenario.** Proseware Insurance: A new server's out-of-band console was cabled into the user VLAN by mistake. You hold signed Rules of Engagement for 192.168.50.0/24. Find the host that is not in the asset inventory, fingerprint it, and confirm the insecure service without exploiting it.

**Topology**

```text
  [ scanner VLAN ] ──> fw ──> 192.168.50.0/24
      .1  gw-hq
      .10  esx-01
      .11  esx-02
      .20  vcenter
      .???  (not in assets.csv)
```

**Evidence files:** `assets.csv`, `roe.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Discover live hosts on 192.168.50.0/24 with a ping sweep. | Command |
| 2 | Compare with assets.csv and run a service/version scan on the unregistered host. | Command |
| 3 | Submit the TCP port of the remote-console service that requires no authentication. | Submit |
| 4 | Confirm the weakness with a read-only check (banner grab). | Command |
| 5 | Pick the remediation in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. nmap -sn 192.168.50.0/24 then compare with cat assets.csv
2. The unknown host is 192.168.50.61. Run: nmap -sV 192.168.50.61
3. Port 5900. Confirm with: nc 192.168.50.61 5900

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `nmap -sn 192.168.50.0/24` |  |
| 2 | `cat assets.csv` |  |
| 3 | `nmap -sV 192.168.50.61` |  |
| 4 | `submit 5900` |  |
| 5 | `nc 192.168.50.61 5900` |  |
| 6 | `Remediation r1 → D` | Register the asset, then replace/lock down the service: Isolated OOB management network with authenticated, encrypted consoles |

**Remediation r1:** What is the BEST remediation for the vnc exposure on 192.168.50.61?

Answer: **D. Register the asset, then replace/lock down the service: Isolated OOB management network with authenticated, encrypted consoles**

Unregistered assets with insecure services are classic attack surface. Asset management plus secure protocols (Isolated OOB management network with authenticated, encrypted consoles) and least-functionality configuration remove the exposure. Blocking ping or renaming is obscurity; AV does not fix a misconfigured service.

</details>

**Debrief.** You detected an unmanaged asset and an insecure service (vnc/5900). Exam tie-ins: asset inventory, secure protocols, default credentials, unnecessary services, and authorized scanning under Rules of Engagement.

---

## LAB-038

### Recon: Unregistered MYSQL Service at Woodgrove Retail

- **Domain:** 2.0 Threats, Vulnerabilities, and Mitigations
- **Difficulty:** Incident Responder · ~13 min
- **Skills/tools:** nmap, discovery, mysql, asset management
- **Prompt:** `analyst@kali:~$`

**Scenario.** Woodgrove Retail: A franchise loaded an "inventory sync" appliance supplied by a small vendor. You hold signed Rules of Engagement for 10.31.4.0/24. Find the host that is not in the asset inventory, fingerprint it, and confirm the insecure service without exploiting it.

**Topology**

```text
  [ scanner VLAN ] ──> fw ──> 10.31.4.0/24
      .1  gw-store
      .5  pos-db
      .10  pos-01
      .11  pos-02
      .???  (not in assets.csv)
```

**Evidence files:** `assets.csv`, `roe.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Discover live hosts on 10.31.4.0/24 with a ping sweep. | Command |
| 2 | Compare with assets.csv and run a service/version scan on the unregistered host. | Command |
| 3 | Submit the TCP port of the database port exposed with a default/empty administrator password. | Submit |
| 4 | Confirm the weakness with a read-only check (mysql). | Command |
| 5 | Submit the product/version string nmap reported for that port (as shown). | Submit |
| 6 | Pick the remediation in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. nmap -sn 10.31.4.0/24 then compare with cat assets.csv
2. The unknown host is 10.31.4.19. Run: nmap -sV 10.31.4.19
3. Port 3306. Confirm with: mysql -h 10.31.4.19 -u root

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `nmap -sn 10.31.4.0/24` |  |
| 2 | `cat assets.csv` |  |
| 3 | `nmap -sV 10.31.4.19` |  |
| 4 | `submit 3306` |  |
| 5 | `mysql -h 10.31.4.19 -u root` |  |
| 6 | `submit MySQL 5.5.62` |  |
| 7 | `Remediation r1 → A` | Register the asset, then replace/lock down the service: Database bound to localhost/app tier only, strong unique creds, supported version |

**Remediation r1:** What is the BEST remediation for the mysql exposure on 10.31.4.19?

Answer: **A. Register the asset, then replace/lock down the service: Database bound to localhost/app tier only, strong unique creds, supported version**

Unregistered assets with insecure services are classic attack surface. Asset management plus secure protocols (Database bound to localhost/app tier only, strong unique creds, supported version) and least-functionality configuration remove the exposure. Blocking ping or renaming is obscurity; AV does not fix a misconfigured service.

</details>

**Debrief.** You detected an unmanaged asset and an insecure service (mysql/3306). Exam tie-ins: asset inventory, secure protocols, default credentials, unnecessary services, and authorized scanning under Rules of Engagement.

---

## LAB-039

### Recon: Unregistered REDIS Service at Wide World Importers

- **Domain:** 2.0 Threats, Vulnerabilities, and Mitigations
- **Difficulty:** Incident Responder · ~16 min
- **Skills/tools:** nmap, discovery, redis, asset management
- **Prompt:** `analyst@kali:~$`

**Scenario.** Wide World Importers: Threat intel reports cryptominers abusing open caches; a cloud subnet scan is authorized. You hold signed Rules of Engagement for 10.90.2.0/24. Find the host that is not in the asset inventory, fingerprint it, and confirm the insecure service without exploiting it.

**Topology**

```text
  [ scanner VLAN ] ──> fw ──> 10.90.2.0/24
      .1  gw-cloud-lz
      .10  api-01
      .11  api-02
      .40  bastion
      .???  (not in assets.csv)
```

**Evidence files:** `assets.csv`, `roe.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Discover live hosts on 10.90.2.0/24 with a ping sweep. | Command |
| 2 | Compare with assets.csv and run a service/version scan on the unregistered host. | Command |
| 3 | Submit the TCP port of the in-memory datastore exposed with no authentication. | Submit |
| 4 | Confirm the weakness with a read-only check (redis-cli). | Command |
| 5 | Submit the product/version string nmap reported for that port (as shown). | Submit |
| 6 | Pick the remediation in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. nmap -sn 10.90.2.0/24 then compare with cat assets.csv
2. The unknown host is 10.90.2.150. Run: nmap -sV 10.90.2.150
3. Port 6379. Confirm with: redis-cli -h 10.90.2.150 INFO server

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `nmap -sn 10.90.2.0/24` |  |
| 2 | `cat assets.csv` |  |
| 3 | `nmap -sV 10.90.2.150` |  |
| 4 | `submit 6379` |  |
| 5 | `redis-cli -h 10.90.2.150 INFO server` |  |
| 6 | `submit Redis key-value store 6.0.9` |  |
| 7 | `Remediation r1 → B` | Register the asset, then replace/lock down the service: Bind to private interfaces, enable ACLs/requirepass and TLS, firewall 6379 |

**Remediation r1:** What is the BEST remediation for the redis exposure on 10.90.2.150?

Answer: **B. Register the asset, then replace/lock down the service: Bind to private interfaces, enable ACLs/requirepass and TLS, firewall 6379**

Unregistered assets with insecure services are classic attack surface. Asset management plus secure protocols (Bind to private interfaces, enable ACLs/requirepass and TLS, firewall 6379) and least-functionality configuration remove the exposure. Blocking ping or renaming is obscurity; AV does not fix a misconfigured service.

</details>

**Debrief.** You detected an unmanaged asset and an insecure service (redis/6379). Exam tie-ins: asset inventory, secure protocols, default credentials, unnecessary services, and authorized scanning under Rules of Engagement.

---

## LAB-040

### Recon: Unregistered HTTP Service at Trey Research

- **Domain:** 2.0 Threats, Vulnerabilities, and Mitigations
- **Difficulty:** Incident Responder · ~10 min
- **Skills/tools:** nmap, discovery, http, asset management
- **Prompt:** `analyst@kali:~$`

**Scenario.** Trey Research: Data scientists stood up a search cluster for a study and forgot to enable security. You hold signed Rules of Engagement for 10.55.7.0/24. Find the host that is not in the asset inventory, fingerprint it, and confirm the insecure service without exploiting it.

**Topology**

```text
  [ scanner VLAN ] ──> fw ──> 10.55.7.0/24
      .1  gw-research
      .10  lims-app
      .11  lims-db
      .30  nas-01
      .???  (not in assets.csv)
```

**Evidence files:** `assets.csv`, `roe.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Discover live hosts on 10.55.7.0/24 with a ping sweep. | Command |
| 2 | Compare with assets.csv and run a service/version scan on the unregistered host. | Command |
| 3 | Submit the TCP port of the search API exposing indices without authentication. | Submit |
| 4 | Confirm the weakness with a read-only check (curl). | Command |
| 5 | Submit the product/version string nmap reported for that port (as shown). | Submit |
| 6 | Pick the remediation in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. nmap -sn 10.55.7.0/24 then compare with cat assets.csv
2. The unknown host is 10.55.7.42. Run: nmap -sV 10.55.7.42
3. Port 9200. Confirm with: curl http://10.55.7.42:9200/_cat/indices

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `nmap -sn 10.55.7.0/24` |  |
| 2 | `cat assets.csv` |  |
| 3 | `nmap -sV 10.55.7.42` |  |
| 4 | `submit 9200` |  |
| 5 | `curl http://10.55.7.42:9200/_cat/indices` |  |
| 6 | `submit Elasticsearch REST API 7.10.2` |  |
| 7 | `Remediation r1 → C` | Register the asset, then replace/lock down the service: Enable built-in security (TLS + authn/authz), restrict to the analytics subnet |

**Remediation r1:** What is the BEST remediation for the http exposure on 10.55.7.42?

Answer: **C. Register the asset, then replace/lock down the service: Enable built-in security (TLS + authn/authz), restrict to the analytics subnet**

Unregistered assets with insecure services are classic attack surface. Asset management plus secure protocols (Enable built-in security (TLS + authn/authz), restrict to the analytics subnet) and least-functionality configuration remove the exposure. Blocking ping or renaming is obscurity; AV does not fix a misconfigured service.

</details>

**Debrief.** You detected an unmanaged asset and an insecure service (http/9200). Exam tie-ins: asset inventory, secure protocols, default credentials, unnecessary services, and authorized scanning under Rules of Engagement.

---

## LAB-041

### Web Forensics: SQL injection at Tailspin Toys

- **Domain:** 2.0 Threats, Vulnerabilities, and Mitigations
- **Difficulty:** Beginner · ~12 min
- **Skills/tools:** grep, access.log, SQL injection, OWASP
- **Prompt:** `analyst@soc-ws:~/case$`

**Scenario.** Tailspin Toys noticed suspicious behaviour on a public web application. The Apache access log covering the window has been staged. Hunt for the attack, attribute it, identify the weak parameter and choose the code-level fix.

**Topology**

```text
  Internet ──> [ CDN/WAF (log-only) ] ──> web01 (Apache + PHP) ──> db01
  Evidence: ~/case/access.log
```

**Evidence files:** `access.log`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Search access.log for the attack indicator with grep. | Command |
| 2 | Submit the attacker's IP address. | Submit |
| 3 | Submit the attack type. | Submit |
| 4 | Submit the name of the vulnerable parameter. | Submit |
| 5 | Submit the tool named in the User-Agent. | Submit |
| 6 | Choose the primary fix in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. grep -i "union" access.log  (URL-encoding: %27 = ', %20 = space, %3C = <)
2. All malicious lines share one source IP; the parameter is the key before "=" in the query string.
3. Answers: 198.51.100.23, SQL injection, id, sqlmap.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `grep -E -i "union" access.log` |  |
| 2 | `submit 198.51.100.23` |  |
| 3 | `submit SQL injection` |  |
| 4 | `submit id` |  |
| 5 | `submit sqlmap` |  |
| 6 | `Remediation r1 → A` | Parameterized queries (prepared statements) with allow-list validation of id |

**Remediation r1:** Which control MOST directly fixes the SQL injection weakness?

Answer: **A. Parameterized queries (prepared statements) with allow-list validation of id**

Fix the root cause in code/configuration (Parameterized queries (prepared statements) with allow-list validation of id). Compensating controls such as a WAF, IP blocks or hiding errors help with detection but are bypassable.

</details>

**Debrief.** Attack identified: SQL injection from 198.51.100.23. Exam tie-ins: application attacks (injection, XSS, traversal, SSRF, file upload), indicators in web logs, secure coding (input validation, output encoding, parameterization) vs compensating controls (WAF).

---

## LAB-042

### Web Forensics: SQL injection at Woodgrove Retail

- **Domain:** 2.0 Threats, Vulnerabilities, and Mitigations
- **Difficulty:** Beginner · ~15 min
- **Skills/tools:** grep, access.log, SQL injection, OWASP
- **Prompt:** `analyst@soc-ws:~/case$`

**Scenario.** Woodgrove Retail noticed suspicious behaviour on a public web application. The Apache access log covering the window has been staged. Hunt for the attack, attribute it, identify the weak parameter and choose the code-level fix.

**Topology**

```text
  Internet ──> [ CDN/WAF (log-only) ] ──> web01 (Apache + PHP) ──> db01
  Evidence: ~/case/access.log
```

**Evidence files:** `access.log`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Search access.log for the attack indicator with grep. | Command |
| 2 | Submit the attacker's IP address. | Submit |
| 3 | Submit the attack type. | Submit |
| 4 | Submit the name of the vulnerable parameter. | Submit |
| 5 | Choose the primary fix in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. grep -i "OR" access.log  (URL-encoding: %27 = ', %20 = space, %3C = <)
2. All malicious lines share one source IP; the parameter is the key before "=" in the query string.
3. Answers: 45.155.205.17, SQL injection, username.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `grep -E -i "OR" access.log` |  |
| 2 | `submit 45.155.205.17` |  |
| 3 | `submit SQL injection` |  |
| 4 | `submit username` |  |
| 5 | `Remediation r1 → B` | Parameterized login query, generic error handling and MFA on admin accounts |

**Remediation r1:** Which control MOST directly fixes the SQL injection weakness?

Answer: **B. Parameterized login query, generic error handling and MFA on admin accounts**

Fix the root cause in code/configuration (Parameterized login query, generic error handling and MFA on admin accounts). Compensating controls such as a WAF, IP blocks or hiding errors help with detection but are bypassable.

</details>

**Debrief.** Attack identified: SQL injection from 45.155.205.17. Exam tie-ins: application attacks (injection, XSS, traversal, SSRF, file upload), indicators in web logs, secure coding (input validation, output encoding, parameterization) vs compensating controls (WAF).

---

## LAB-043

### Web Forensics: Reflected XSS at Litware Labs

- **Domain:** 2.0 Threats, Vulnerabilities, and Mitigations
- **Difficulty:** Beginner · ~18 min
- **Skills/tools:** grep, access.log, Reflected XSS, OWASP
- **Prompt:** `analyst@soc-ws:~/case$`

**Scenario.** Litware Labs noticed suspicious behaviour on a public web application. The Apache access log covering the window has been staged. Hunt for the attack, attribute it, identify the weak parameter and choose the code-level fix.

**Topology**

```text
  Internet ──> [ CDN/WAF (log-only) ] ──> web01 (Apache + PHP) ──> db01
  Evidence: ~/case/access.log
```

**Evidence files:** `access.log`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Search access.log for the attack indicator with grep. | Command |
| 2 | Submit the attacker's IP address. | Submit |
| 3 | Submit the attack type. | Submit |
| 4 | Submit the name of the vulnerable parameter. | Submit |
| 5 | Choose the primary fix in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. grep -i "script" access.log  (URL-encoding: %27 = ', %20 = space, %3C = <)
2. All malicious lines share one source IP; the parameter is the key before "=" in the query string.
3. Answers: 192.0.2.88, Reflected XSS, q.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `grep -E -i "script" access.log` |  |
| 2 | `submit 192.0.2.88` |  |
| 3 | `submit Reflected XSS` |  |
| 4 | `submit q` |  |
| 5 | `Remediation r1 → C` | Context-aware output encoding, input validation, HttpOnly cookies and a Content Security Policy |

**Remediation r1:** Which control MOST directly fixes the Reflected XSS weakness?

Answer: **C. Context-aware output encoding, input validation, HttpOnly cookies and a Content Security Policy**

Fix the root cause in code/configuration (Context-aware output encoding, input validation, HttpOnly cookies and a Content Security Policy). Compensating controls such as a WAF, IP blocks or hiding errors help with detection but are bypassable.

</details>

**Debrief.** Attack identified: Reflected XSS from 192.0.2.88. Exam tie-ins: application attacks (injection, XSS, traversal, SSRF, file upload), indicators in web logs, secure coding (input validation, output encoding, parameterization) vs compensating controls (WAF).

---

## LAB-044

### Web Forensics: Directory traversal at Contoso Logistics

- **Domain:** 2.0 Threats, Vulnerabilities, and Mitigations
- **Difficulty:** Intermediate · ~12 min
- **Skills/tools:** grep, access.log, Directory traversal, OWASP
- **Prompt:** `analyst@soc-ws:~/case$`

**Scenario.** Contoso Logistics noticed suspicious behaviour on a public web application. The Apache access log covering the window has been staged. Hunt for the attack, attribute it, identify the weak parameter and choose the code-level fix.

**Topology**

```text
  Internet ──> [ CDN/WAF (log-only) ] ──> web01 (Apache + PHP) ──> db01
  Evidence: ~/case/access.log
```

**Evidence files:** `access.log`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Search access.log for the attack indicator with grep. | Command |
| 2 | Submit the attacker's IP address. | Submit |
| 3 | Submit the attack type. | Submit |
| 4 | Submit the name of the vulnerable parameter. | Submit |
| 5 | Choose the primary fix in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. grep -i "../" access.log  (URL-encoding: %27 = ', %20 = space, %3C = <)
2. All malicious lines share one source IP; the parameter is the key before "=" in the query string.
3. Answers: 185.220.100.240, Directory traversal, file.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `grep -E -i "\.\./" access.log` |  |
| 2 | `submit 185.220.100.240` |  |
| 3 | `submit Directory traversal` |  |
| 4 | `submit file` |  |
| 5 | `Remediation r1 → D` | Map downloads to IDs (indirect references), canonicalize paths and confine reads to the documents directory |

**Remediation r1:** Which control MOST directly fixes the Directory traversal weakness?

Answer: **D. Map downloads to IDs (indirect references), canonicalize paths and confine reads to the documents directory**

Fix the root cause in code/configuration (Map downloads to IDs (indirect references), canonicalize paths and confine reads to the documents directory). Compensating controls such as a WAF, IP blocks or hiding errors help with detection but are bypassable.

</details>

**Debrief.** Attack identified: Directory traversal from 185.220.100.240. Exam tie-ins: application attacks (injection, XSS, traversal, SSRF, file upload), indicators in web logs, secure coding (input validation, output encoding, parameterization) vs compensating controls (WAF).

---

## LAB-045

### Web Forensics: Command injection at Adatum Energy

- **Domain:** 2.0 Threats, Vulnerabilities, and Mitigations
- **Difficulty:** Intermediate · ~15 min
- **Skills/tools:** grep, access.log, Command injection, OWASP
- **Prompt:** `analyst@soc-ws:~/case$`

**Scenario.** Adatum Energy noticed suspicious behaviour on a public web application. The Apache access log covering the window has been staged. Hunt for the attack, attribute it, identify the weak parameter and choose the code-level fix.

**Topology**

```text
  Internet ──> [ CDN/WAF (log-only) ] ──> web01 (Apache + PHP) ──> db01
  Evidence: ~/case/access.log
```

**Evidence files:** `access.log`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Search access.log for the attack indicator with grep. | Command |
| 2 | Submit the attacker's IP address. | Submit |
| 3 | Submit the attack type. | Submit |
| 4 | Submit the name of the vulnerable parameter. | Submit |
| 5 | Choose the primary fix in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. grep -i "%3B|;" access.log  (URL-encoding: %27 = ', %20 = space, %3C = <)
2. All malicious lines share one source IP; the parameter is the key before "=" in the query string.
3. Answers: 91.92.249.30, Command injection, host.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `grep -E -i "%3B\|;" access.log` |  |
| 2 | `submit 91.92.249.30` |  |
| 3 | `submit Command injection` |  |
| 4 | `submit host` |  |
| 5 | `Remediation r1 → A` | Never pass input to a shell: use a library call with an allow-listed IP format, and run the app with least privilege |

**Remediation r1:** Which control MOST directly fixes the Command injection weakness?

Answer: **A. Never pass input to a shell: use a library call with an allow-listed IP format, and run the app with least privilege**

Fix the root cause in code/configuration (Never pass input to a shell: use a library call with an allow-listed IP format, and run the app with least privilege). Compensating controls such as a WAF, IP blocks or hiding errors help with detection but are bypassable.

</details>

**Debrief.** Attack identified: Command injection from 91.92.249.30. Exam tie-ins: application attacks (injection, XSS, traversal, SSRF, file upload), indicators in web logs, secure coding (input validation, output encoding, parameterization) vs compensating controls (WAF).

---

## LAB-046

### Web Forensics: SSRF at Wide World Importers

- **Domain:** 2.0 Threats, Vulnerabilities, and Mitigations
- **Difficulty:** Intermediate · ~18 min
- **Skills/tools:** grep, access.log, SSRF, OWASP
- **Prompt:** `analyst@soc-ws:~/case$`

**Scenario.** Wide World Importers noticed suspicious behaviour on a public web application. The Apache access log covering the window has been staged. Hunt for the attack, attribute it, identify the weak parameter and choose the code-level fix.

**Topology**

```text
  Internet ──> [ CDN/WAF (log-only) ] ──> web01 (Apache + PHP) ──> db01
  Evidence: ~/case/access.log
```

**Evidence files:** `access.log`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Search access.log for the attack indicator with grep. | Command |
| 2 | Submit the attacker's IP address. | Submit |
| 3 | Submit the attack type. | Submit |
| 4 | Submit the name of the vulnerable parameter. | Submit |
| 5 | Choose the primary fix in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. grep -i "169.254" access.log  (URL-encoding: %27 = ', %20 = space, %3C = <)
2. All malicious lines share one source IP; the parameter is the key before "=" in the query string.
3. Answers: 203.0.113.200, SSRF, url.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `grep -E -i "169\.254" access.log` |  |
| 2 | `submit 203.0.113.200` |  |
| 3 | `submit SSRF` |  |
| 4 | `submit url` |  |
| 5 | `Remediation r1 → B` | Allow-list destination hosts, block link-local/internal ranges, and enforce IMDSv2 on cloud instances |

**Remediation r1:** Which control MOST directly fixes the SSRF weakness?

Answer: **B. Allow-list destination hosts, block link-local/internal ranges, and enforce IMDSv2 on cloud instances**

Fix the root cause in code/configuration (Allow-list destination hosts, block link-local/internal ranges, and enforce IMDSv2 on cloud instances). Compensating controls such as a WAF, IP blocks or hiding errors help with detection but are bypassable.

</details>

**Debrief.** Attack identified: SSRF from 203.0.113.200. Exam tie-ins: application attacks (injection, XSS, traversal, SSRF, file upload), indicators in web logs, secure coding (input validation, output encoding, parameterization) vs compensating controls (WAF).

---

## LAB-047

### Web Forensics: Web shell at Proseware Insurance

- **Domain:** 2.0 Threats, Vulnerabilities, and Mitigations
- **Difficulty:** Intermediate · ~12 min
- **Skills/tools:** grep, access.log, Web shell, OWASP
- **Prompt:** `analyst@soc-ws:~/case$`

**Scenario.** Proseware Insurance noticed suspicious behaviour on a public web application. The Apache access log covering the window has been staged. Hunt for the attack, attribute it, identify the weak parameter and choose the code-level fix.

**Topology**

```text
  Internet ──> [ CDN/WAF (log-only) ] ──> web01 (Apache + PHP) ──> db01
  Evidence: ~/case/access.log
```

**Evidence files:** `access.log`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Search access.log for the attack indicator with grep. | Command |
| 2 | Submit the attacker's IP address. | Submit |
| 3 | Submit the attack type. | Submit |
| 4 | Submit the name of the vulnerable parameter. | Submit |
| 5 | Choose the primary fix in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. grep -i "uploads" access.log  (URL-encoding: %27 = ', %20 = space, %3C = <)
2. All malicious lines share one source IP; the parameter is the key before "=" in the query string.
3. Answers: 5.188.10.76, Web shell, cmd.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `grep -E -i "uploads" access.log` |  |
| 2 | `submit 5.188.10.76` |  |
| 3 | `submit Web shell` |  |
| 4 | `submit cmd` |  |
| 5 | `Remediation r1 → C` | Validate file type by content, store uploads outside the web root with no execute permission, and rename files server-side |

**Remediation r1:** Which control MOST directly fixes the Web shell weakness?

Answer: **C. Validate file type by content, store uploads outside the web root with no execute permission, and rename files server-side**

Fix the root cause in code/configuration (Validate file type by content, store uploads outside the web root with no execute permission, and rename files server-side). Compensating controls such as a WAF, IP blocks or hiding errors help with detection but are bypassable.

</details>

**Debrief.** Attack identified: Web shell from 5.188.10.76. Exam tie-ins: application attacks (injection, XSS, traversal, SSRF, file upload), indicators in web logs, secure coding (input validation, output encoding, parameterization) vs compensating controls (WAF).

---

## LAB-048

### Web Forensics: Directory enumeration at Fabrikam Bank

- **Domain:** 2.0 Threats, Vulnerabilities, and Mitigations
- **Difficulty:** Incident Responder · ~15 min
- **Skills/tools:** grep, access.log, Directory enumeration, OWASP
- **Prompt:** `analyst@soc-ws:~/case$`

**Scenario.** Fabrikam Bank noticed suspicious behaviour on a public web application. The Apache access log covering the window has been staged. Hunt for the attack, attribute it, identify the weak parameter and choose the code-level fix.

**Topology**

```text
  Internet ──> [ CDN/WAF (log-only) ] ──> web01 (Apache + PHP) ──> db01
  Evidence: ~/case/access.log
```

**Evidence files:** `access.log`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Search access.log for the attack indicator with grep. | Command |
| 2 | Submit the attacker's IP address. | Submit |
| 3 | Submit the attack type. | Submit |
| 4 | Submit the tool named in the User-Agent. | Submit |
| 5 | Submit how many requests the attacker IP made in total. | Submit |
| 6 | Choose the primary fix in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. grep -i " 404 " access.log  (URL-encoding: %27 = ', %20 = space, %3C = <)
2. All malicious lines share one source IP; the parameter is the key before "=" in the query string.
3. Answers: 45.95.147.12, Directory enumeration, gobuster.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `grep -E -i " 404 " access.log` |  |
| 2 | `submit 45.95.147.12` |  |
| 3 | `submit Directory enumeration` |  |
| 4 | `submit gobuster` |  |
| 5 | `grep -c "45.95.147.12" access.log` |  |
| 6 | `submit 6` |  |
| 7 | `Remediation r1 → D` | Remove exposed .git and backup files from the web root, and rate-limit/alert on 404 floods |

**Remediation r1:** Which control MOST directly fixes the Directory enumeration weakness?

Answer: **D. Remove exposed .git and backup files from the web root, and rate-limit/alert on 404 floods**

Fix the root cause in code/configuration (Remove exposed .git and backup files from the web root, and rate-limit/alert on 404 floods). Compensating controls such as a WAF, IP blocks or hiding errors help with detection but are bypassable.

</details>

**Debrief.** Attack identified: Directory enumeration from 45.95.147.12. Exam tie-ins: application attacks (injection, XSS, traversal, SSRF, file upload), indicators in web logs, secure coding (input validation, output encoding, parameterization) vs compensating controls (WAF).

---

## LAB-049

### Web Forensics: LFI at Trey Research

- **Domain:** 2.0 Threats, Vulnerabilities, and Mitigations
- **Difficulty:** Incident Responder · ~18 min
- **Skills/tools:** grep, access.log, LFI, OWASP
- **Prompt:** `analyst@soc-ws:~/case$`

**Scenario.** Trey Research noticed suspicious behaviour on a public web application. The Apache access log covering the window has been staged. Hunt for the attack, attribute it, identify the weak parameter and choose the code-level fix.

**Topology**

```text
  Internet ──> [ CDN/WAF (log-only) ] ──> web01 (Apache + PHP) ──> db01
  Evidence: ~/case/access.log
```

**Evidence files:** `access.log`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Search access.log for the attack indicator with grep. | Command |
| 2 | Submit the attacker's IP address. | Submit |
| 3 | Submit the attack type. | Submit |
| 4 | Submit the name of the vulnerable parameter. | Submit |
| 5 | Submit how many requests the attacker IP made in total. | Submit |
| 6 | Choose the primary fix in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. grep -i "php://" access.log  (URL-encoding: %27 = ', %20 = space, %3C = <)
2. All malicious lines share one source IP; the parameter is the key before "=" in the query string.
3. Answers: 146.70.199.5, LFI, page.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `grep -E -i "php://" access.log` |  |
| 2 | `submit 146.70.199.5` |  |
| 3 | `submit LFI` |  |
| 4 | `submit page` |  |
| 5 | `grep -c "146.70.199.5" access.log` |  |
| 6 | `submit 3` |  |
| 7 | `Remediation r1 → A` | Map page names to a fixed allow-list of templates and disable dangerous stream wrappers (allow_url_include off) |

**Remediation r1:** Which control MOST directly fixes the LFI weakness?

Answer: **A. Map page names to a fixed allow-list of templates and disable dangerous stream wrappers (allow_url_include off)**

Fix the root cause in code/configuration (Map page names to a fixed allow-list of templates and disable dangerous stream wrappers (allow_url_include off)). Compensating controls such as a WAF, IP blocks or hiding errors help with detection but are bypassable.

</details>

**Debrief.** Attack identified: LFI from 146.70.199.5. Exam tie-ins: application attacks (injection, XSS, traversal, SSRF, file upload), indicators in web logs, secure coding (input validation, output encoding, parameterization) vs compensating controls (WAF).

---

## LAB-050

### Web Forensics: Stored XSS at Northwind Health

- **Domain:** 2.0 Threats, Vulnerabilities, and Mitigations
- **Difficulty:** Incident Responder · ~12 min
- **Skills/tools:** grep, access.log, Stored XSS, OWASP
- **Prompt:** `analyst@soc-ws:~/case$`

**Scenario.** Northwind Health noticed suspicious behaviour on a public web application. The Apache access log covering the window has been staged. Hunt for the attack, attribute it, identify the weak parameter and choose the code-level fix.

**Topology**

```text
  Internet ──> [ CDN/WAF (log-only) ] ──> web01 (Apache + PHP) ──> db01
  Evidence: ~/case/access.log, feedback_db.txt
```

**Evidence files:** `access.log`, `feedback_db.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Search access.log for the attack indicator with grep. | Command |
| 2 | Submit the attacker's IP address. | Submit |
| 3 | Submit the attack type. | Submit |
| 4 | Submit the name of the vulnerable parameter. | Submit |
| 5 | Find the stored payload in feedback_db.txt and submit its record id. | Submit |
| 6 | Choose the primary fix in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. grep -i "onerror|script" access.log  (URL-encoding: %27 = ', %20 = space, %3C = <)
2. All malicious lines share one source IP; the parameter is the key before "=" in the query string.
3. Answers: 193.42.33.9, Stored XSS, comment.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `grep -E -i "onerror\|script" access.log` |  |
| 2 | `submit 193.42.33.9` |  |
| 3 | `submit Stored XSS` |  |
| 4 | `submit comment` |  |
| 5 | `grep onerror feedback_db.txt` |  |
| 6 | `submit 9917` |  |
| 7 | `Remediation r1 → B` | Encode output when rendering stored content, sanitize rich text with an allow-list library, set HttpOnly cookies and a CSP |

**Remediation r1:** Which control MOST directly fixes the Stored XSS weakness?

Answer: **B. Encode output when rendering stored content, sanitize rich text with an allow-list library, set HttpOnly cookies and a CSP**

Fix the root cause in code/configuration (Encode output when rendering stored content, sanitize rich text with an allow-list library, set HttpOnly cookies and a CSP). Compensating controls such as a WAF, IP blocks or hiding errors help with detection but are bypassable.

</details>

**Debrief.** Attack identified: Stored XSS from 193.42.33.9. Exam tie-ins: application attacks (injection, XSS, traversal, SSRF, file upload), indicators in web logs, secure coding (input validation, output encoding, parameterization) vs compensating controls (WAF).

---

## LAB-051

### Phishing Triage: BEC wire-transfer request at Fabrikam Bank

- **Domain:** 2.0 Threats, Vulnerabilities, and Mitigations
- **Difficulty:** Beginner · ~10 min
- **Skills/tools:** email headers, SPF, DKIM, DMARC, social engineering
- **Prompt:** `analyst@soc-ws:~/phish$`

**Scenario.** Fabrikam Bank: an employee reported an email titled "Urgent wire before 3pm - confidential" via the Report Phish button. The raw message is staged as suspicious.eml. Determine where it really came from, how it evaded or passed authentication, and how to respond.

**Topology**

```text
  185.234.218.44 ──SMTP──> mx1.fabrikam-bank.com (gateway) ──> exch01 ──> user mailbox
  DNS: fabrikam-bank.com publishes SPF + DMARC
```

**Evidence files:** `suspicious.eml`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Inspect the authentication results (SPF/DKIM/DMARC) in suspicious.eml. | Command |
| 2 | Submit the IP address of the external server that handed the message to your MX. | Submit |
| 3 | Submit the look-alike domain used in the From address. | Submit |
| 4 | Look up your organisation's DMARC record with dig. | Command |
| 5 | Submit the DMARC policy (p=) currently published for fabrikam-bank.com. | Submit |
| 6 | Choose the response in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. grep -i "Authentication-Results\|Received: from\|From:\|Reply-To" suspicious.eml
2. The bottom-most external "Received: from" line names the true sending IP in [brackets]. Then: dig +short TXT _dmarc.fabrikam-bank.com
3. Answers: 185.234.218.44, fabrikam-bnak.com, none.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `grep -i "Authentication-Results" suspicious.eml` |  |
| 2 | `grep "Received: from" suspicious.eml` |  |
| 3 | `submit 185.234.218.44` |  |
| 4 | `submit fabrikam-bnak.com` |  |
| 5 | `dig +short TXT _dmarc.fabrikam-bank.com` |  |
| 6 | `submit none` |  |
| 7 | `Remediation r1 → D` | Move DMARC from p=none to quarantine/reject after monitoring reports, and block/report the sender + purge the message tenant-wide |

**Remediation r1:** Best response for this BEC wire-transfer request?

Answer: **D. Move DMARC from p=none to quarantine/reject after monitoring reports, and block/report the sender + purge the message tenant-wide**

SPF validates the sending IP for the envelope domain, DKIM signs content, and DMARC aligns them with the visible From and tells receivers what to do (none/quarantine/reject). Response: purge, block IOCs, reset exposed credentials, verify via a known-good channel, and train.

</details>

**Debrief.** Lure type: BEC wire-transfer request. Exam tie-ins: phishing/BEC, typosquatting, SPF/DKIM/DMARC, email gateway controls, user reporting and awareness training.

---

## LAB-052

### Phishing Triage: Vendor invoice redirection at Contoso Logistics

- **Domain:** 2.0 Threats, Vulnerabilities, and Mitigations
- **Difficulty:** Beginner · ~13 min
- **Skills/tools:** email headers, SPF, DKIM, DMARC, social engineering
- **Prompt:** `analyst@soc-ws:~/phish$`

**Scenario.** Contoso Logistics: an employee reported an email titled "Updated bank details for invoice INV-88213" via the Report Phish button. The raw message is staged as suspicious.eml. Determine where it really came from, how it evaded or passed authentication, and how to respond.

**Topology**

```text
  91.215.85.12 ──SMTP──> mx1.contoso-logistics.com (gateway) ──> exch01 ──> user mailbox
  DNS: contoso-logistics.com publishes SPF + DMARC
```

**Evidence files:** `suspicious.eml`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Inspect the authentication results (SPF/DKIM/DMARC) in suspicious.eml. | Command |
| 2 | Submit the IP address of the external server that handed the message to your MX. | Submit |
| 3 | Submit the look-alike domain used in the From address. | Submit |
| 4 | Look up your organisation's DMARC record with dig. | Command |
| 5 | Submit the DMARC policy (p=) currently published for contoso-logistics.com. | Submit |
| 6 | Choose the response in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. grep -i "Authentication-Results\|Received: from\|From:\|Reply-To" suspicious.eml
2. The bottom-most external "Received: from" line names the true sending IP in [brackets]. Then: dig +short TXT _dmarc.contoso-logistics.com
3. Answers: 91.215.85.12, contoso-logistics.co, quarantine.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `grep -i "Authentication-Results" suspicious.eml` |  |
| 2 | `grep "Received: from" suspicious.eml` |  |
| 3 | `submit 91.215.85.12` |  |
| 4 | `submit contoso-logistics.co` |  |
| 5 | `dig +short TXT _dmarc.contoso-logistics.com` |  |
| 6 | `submit quarantine` |  |
| 7 | `Remediation r1 → A` | Purge the message from all mailboxes, block the sender domain/IP and URLs, reset any credentials entered, and run targeted awareness |

**Remediation r1:** Best response for this vendor invoice redirection?

Answer: **A. Purge the message from all mailboxes, block the sender domain/IP and URLs, reset any credentials entered, and run targeted awareness**

SPF validates the sending IP for the envelope domain, DKIM signs content, and DMARC aligns them with the visible From and tells receivers what to do (none/quarantine/reject). Response: purge, block IOCs, reset exposed credentials, verify via a known-good channel, and train.

</details>

**Debrief.** Lure type: vendor invoice redirection. Exam tie-ins: phishing/BEC, typosquatting, SPF/DKIM/DMARC, email gateway controls, user reporting and awareness training.

---

## LAB-053

### Phishing Triage: Credential harvesting at Northwind Health

- **Domain:** 2.0 Threats, Vulnerabilities, and Mitigations
- **Difficulty:** Beginner · ~16 min
- **Skills/tools:** email headers, SPF, DKIM, DMARC, social engineering
- **Prompt:** `analyst@soc-ws:~/phish$`

**Scenario.** Northwind Health: an employee reported an email titled "Action required: Mailbox storage 99% full" via the Report Phish button. The raw message is staged as suspicious.eml. Determine where it really came from, how it evaded or passed authentication, and how to respond.

**Topology**

```text
  45.137.21.88 ──SMTP──> mx1.northwind-health.org (gateway) ──> exch01 ──> user mailbox
  DNS: northwind-health.org publishes SPF + DMARC
```

**Evidence files:** `suspicious.eml`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Inspect the authentication results (SPF/DKIM/DMARC) in suspicious.eml. | Command |
| 2 | Submit the IP address of the external server that handed the message to your MX. | Submit |
| 3 | Submit the look-alike domain used in the From address. | Submit |
| 4 | Look up your organisation's DMARC record with dig. | Command |
| 5 | Submit the DMARC policy (p=) currently published for northwind-health.org. | Submit |
| 6 | Choose the response in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. grep -i "Authentication-Results\|Received: from\|From:\|Reply-To" suspicious.eml
2. The bottom-most external "Received: from" line names the true sending IP in [brackets]. Then: dig +short TXT _dmarc.northwind-health.org
3. Answers: 45.137.21.88, northwind-heaIth.org, none.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `grep -i "Authentication-Results" suspicious.eml` |  |
| 2 | `grep "Received: from" suspicious.eml` |  |
| 3 | `submit 45.137.21.88` |  |
| 4 | `submit northwind-heaIth.org` |  |
| 5 | `dig +short TXT _dmarc.northwind-health.org` |  |
| 6 | `submit none` |  |
| 7 | `Remediation r1 → B` | Move DMARC from p=none to quarantine/reject after monitoring reports, and block/report the sender + purge the message tenant-wide |

**Remediation r1:** Best response for this credential harvesting?

Answer: **B. Move DMARC from p=none to quarantine/reject after monitoring reports, and block/report the sender + purge the message tenant-wide**

SPF validates the sending IP for the envelope domain, DKIM signs content, and DMARC aligns them with the visible From and tells receivers what to do (none/quarantine/reject). Response: purge, block IOCs, reset exposed credentials, verify via a known-good channel, and train.

</details>

**Debrief.** Lure type: credential harvesting. Exam tie-ins: phishing/BEC, typosquatting, SPF/DKIM/DMARC, email gateway controls, user reporting and awareness training.

---

## LAB-054

### Phishing Triage: Payroll diversion at Woodgrove Retail

- **Domain:** 2.0 Threats, Vulnerabilities, and Mitigations
- **Difficulty:** Intermediate · ~10 min
- **Skills/tools:** email headers, SPF, DKIM, DMARC, social engineering
- **Prompt:** `analyst@soc-ws:~/phish$`

**Scenario.** Woodgrove Retail: an employee reported an email titled "Your December payslip is ready" via the Report Phish button. The raw message is staged as suspicious.eml. Determine where it really came from, how it evaded or passed authentication, and how to respond.

**Topology**

```text
  194.26.29.101 ──SMTP──> mx1.woodgrove.shop (gateway) ──> exch01 ──> user mailbox
  DNS: woodgrove.shop publishes SPF + DMARC
```

**Evidence files:** `suspicious.eml`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Inspect the authentication results (SPF/DKIM/DMARC) in suspicious.eml. | Command |
| 2 | Submit the IP address of the external server that handed the message to your MX. | Submit |
| 3 | Submit the look-alike domain used in the From address. | Submit |
| 4 | Look up your organisation's DMARC record with dig. | Command |
| 5 | Submit the DMARC policy (p=) currently published for woodgrove.shop. | Submit |
| 6 | Submit the Reply-To address the attacker wants responses sent to. | Submit |
| 7 | Choose the response in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. grep -i "Authentication-Results\|Received: from\|From:\|Reply-To" suspicious.eml
2. The bottom-most external "Received: from" line names the true sending IP in [brackets]. Then: dig +short TXT _dmarc.woodgrove.shop
3. Answers: 194.26.29.101, woodgrove-hr.com, none, notice@woodgrove-hr.com.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `grep -i "Authentication-Results" suspicious.eml` |  |
| 2 | `grep "Received: from" suspicious.eml` |  |
| 3 | `submit 194.26.29.101` |  |
| 4 | `submit woodgrove-hr.com` |  |
| 5 | `dig +short TXT _dmarc.woodgrove.shop` |  |
| 6 | `submit none` |  |
| 7 | `submit notice@woodgrove-hr.com` |  |
| 8 | `Remediation r1 → C` | Move DMARC from p=none to quarantine/reject after monitoring reports, and block/report the sender + purge the message tenant-wide |

**Remediation r1:** Best response for this payroll diversion?

Answer: **C. Move DMARC from p=none to quarantine/reject after monitoring reports, and block/report the sender + purge the message tenant-wide**

SPF validates the sending IP for the envelope domain, DKIM signs content, and DMARC aligns them with the visible From and tells receivers what to do (none/quarantine/reject). Response: purge, block IOCs, reset exposed credentials, verify via a known-good channel, and train. SPF passes for the attacker's own domain, which is why the From domain matters.

</details>

**Debrief.** Lure type: payroll diversion. Exam tie-ins: phishing/BEC, typosquatting, SPF/DKIM/DMARC, email gateway controls, user reporting and awareness training.

---

## LAB-055

### Phishing Triage: Fake file-share notification at Litware Labs

- **Domain:** 2.0 Threats, Vulnerabilities, and Mitigations
- **Difficulty:** Intermediate · ~13 min
- **Skills/tools:** email headers, SPF, DKIM, DMARC, social engineering
- **Prompt:** `analyst@soc-ws:~/phish$`

**Scenario.** Litware Labs: an employee reported an email titled "M. Chen shared "Q4 Board Deck.pdf" with you" via the Report Phish button. The raw message is staged as suspicious.eml. Determine where it really came from, how it evaded or passed authentication, and how to respond.

**Topology**

```text
  23.94.52.7 ──SMTP──> mx1.litware.io (gateway) ──> exch01 ──> user mailbox
  DNS: litware.io publishes SPF + DMARC
```

**Evidence files:** `suspicious.eml`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Inspect the authentication results (SPF/DKIM/DMARC) in suspicious.eml. | Command |
| 2 | Submit the IP address of the external server that handed the message to your MX. | Submit |
| 3 | Submit the look-alike domain used in the From address. | Submit |
| 4 | Look up your organisation's DMARC record with dig. | Command |
| 5 | Submit the DMARC policy (p=) currently published for litware.io. | Submit |
| 6 | Submit the Reply-To address the attacker wants responses sent to. | Submit |
| 7 | Choose the response in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. grep -i "Authentication-Results\|Received: from\|From:\|Reply-To" suspicious.eml
2. The bottom-most external "Received: from" line names the true sending IP in [brackets]. Then: dig +short TXT _dmarc.litware.io
3. Answers: 23.94.52.7, litware-io.sharepoint-docs.net, reject, notice@litware-io.sharepoint-docs.net.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `grep -i "Authentication-Results" suspicious.eml` |  |
| 2 | `grep "Received: from" suspicious.eml` |  |
| 3 | `submit 23.94.52.7` |  |
| 4 | `submit litware-io.sharepoint-docs.net` |  |
| 5 | `dig +short TXT _dmarc.litware.io` |  |
| 6 | `submit reject` |  |
| 7 | `submit notice@litware-io.sharepoint-docs.net` |  |
| 8 | `Remediation r1 → D` | Purge the message, block indicators, and verify out-of-band with the vendor/user through a known-good contact; DMARC reject is already in place |

**Remediation r1:** Best response for this fake file-share notification?

Answer: **D. Purge the message, block indicators, and verify out-of-band with the vendor/user through a known-good contact; DMARC reject is already in place**

SPF validates the sending IP for the envelope domain, DKIM signs content, and DMARC aligns them with the visible From and tells receivers what to do (none/quarantine/reject). Response: purge, block IOCs, reset exposed credentials, verify via a known-good channel, and train.

</details>

**Debrief.** Lure type: fake file-share notification. Exam tie-ins: phishing/BEC, typosquatting, SPF/DKIM/DMARC, email gateway controls, user reporting and awareness training.

---

## LAB-056

### Phishing Triage: MFA fatigue / credential harvesting at Adatum Energy

- **Domain:** 2.0 Threats, Vulnerabilities, and Mitigations
- **Difficulty:** Intermediate · ~16 min
- **Skills/tools:** email headers, SPF, DKIM, DMARC, social engineering
- **Prompt:** `analyst@soc-ws:~/phish$`

**Scenario.** Adatum Energy: an employee reported an email titled "Unusual sign-in activity detected" via the Report Phish button. The raw message is staged as suspicious.eml. Determine where it really came from, how it evaded or passed authentication, and how to respond.

**Topology**

```text
  103.145.13.90 ──SMTP──> mx1.adatum-energy.net (gateway) ──> exch01 ──> user mailbox
  DNS: adatum-energy.net publishes SPF + DMARC
```

**Evidence files:** `suspicious.eml`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Inspect the authentication results (SPF/DKIM/DMARC) in suspicious.eml. | Command |
| 2 | Submit the IP address of the external server that handed the message to your MX. | Submit |
| 3 | Submit the look-alike domain used in the From address. | Submit |
| 4 | Look up your organisation's DMARC record with dig. | Command |
| 5 | Submit the DMARC policy (p=) currently published for adatum-energy.net. | Submit |
| 6 | Submit the Reply-To address the attacker wants responses sent to. | Submit |
| 7 | Choose the response in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. grep -i "Authentication-Results\|Received: from\|From:\|Reply-To" suspicious.eml
2. The bottom-most external "Received: from" line names the true sending IP in [brackets]. Then: dig +short TXT _dmarc.adatum-energy.net
3. Answers: 103.145.13.90, adatum-energy.net.verify-login.top, quarantine, notice@adatum-energy.net.verify-login.top.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `grep -i "Authentication-Results" suspicious.eml` |  |
| 2 | `grep "Received: from" suspicious.eml` |  |
| 3 | `submit 103.145.13.90` |  |
| 4 | `submit adatum-energy.net.verify-login.top` |  |
| 5 | `dig +short TXT _dmarc.adatum-energy.net` |  |
| 6 | `submit quarantine` |  |
| 7 | `submit notice@adatum-energy.net.verify-login.top` |  |
| 8 | `Remediation r1 → A` | Purge the message from all mailboxes, block the sender domain/IP and URLs, reset any credentials entered, and run targeted awareness |

**Remediation r1:** Best response for this MFA fatigue / credential harvesting?

Answer: **A. Purge the message from all mailboxes, block the sender domain/IP and URLs, reset any credentials entered, and run targeted awareness**

SPF validates the sending IP for the envelope domain, DKIM signs content, and DMARC aligns them with the visible From and tells receivers what to do (none/quarantine/reject). Response: purge, block IOCs, reset exposed credentials, verify via a known-good channel, and train.

</details>

**Debrief.** Lure type: MFA fatigue / credential harvesting. Exam tie-ins: phishing/BEC, typosquatting, SPF/DKIM/DMARC, email gateway controls, user reporting and awareness training.

---

## LAB-057

### Phishing Triage: Gift-card BEC with spoofed From at Tailspin Toys

- **Domain:** 2.0 Threats, Vulnerabilities, and Mitigations
- **Difficulty:** Intermediate · ~10 min
- **Skills/tools:** email headers, SPF, DKIM, DMARC, social engineering
- **Prompt:** `analyst@soc-ws:~/phish$`

**Scenario.** Tailspin Toys: an employee reported an email titled "Gift cards for the team - keep it a surprise" via the Report Phish button. The raw message is staged as suspicious.eml. Determine where it really came from, how it evaded or passed authentication, and how to respond.

**Topology**

```text
  77.91.124.30 ──SMTP──> mx1.tailspintoys.com (gateway) ──> exch01 ──> user mailbox
  DNS: tailspintoys.com publishes SPF + DMARC
```

**Evidence files:** `suspicious.eml`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Inspect the authentication results (SPF/DKIM/DMARC) in suspicious.eml. | Command |
| 2 | Submit the IP address of the external server that handed the message to your MX. | Submit |
| 3 | The From domain is your own. Submit the domain that actually appears in smtp.mailfrom. | Submit |
| 4 | Look up your organisation's DMARC record with dig. | Command |
| 5 | Submit the DMARC policy (p=) currently published for tailspintoys.com. | Submit |
| 6 | Submit the Reply-To address the attacker wants responses sent to. | Submit |
| 7 | Choose the response in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. grep -i "Authentication-Results\|Received: from\|From:\|Reply-To" suspicious.eml
2. The bottom-most external "Received: from" line names the true sending IP in [brackets]. Then: dig +short TXT _dmarc.tailspintoys.com
3. Answers: 77.91.124.30, mailer-6.ru, none, ceo.office.private@gmail.com.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `grep -i "Authentication-Results" suspicious.eml` |  |
| 2 | `grep "Received: from" suspicious.eml` |  |
| 3 | `submit 77.91.124.30` |  |
| 4 | `submit mailer-6.ru` |  |
| 5 | `dig +short TXT _dmarc.tailspintoys.com` |  |
| 6 | `submit none` |  |
| 7 | `submit ceo.office.private@gmail.com` |  |
| 8 | `Remediation r1 → B` | Move DMARC from p=none to quarantine/reject after monitoring reports, and block/report the sender + purge the message tenant-wide |

**Remediation r1:** Best response for this gift-card BEC with spoofed From?

Answer: **B. Move DMARC from p=none to quarantine/reject after monitoring reports, and block/report the sender + purge the message tenant-wide**

SPF validates the sending IP for the envelope domain, DKIM signs content, and DMARC aligns them with the visible From and tells receivers what to do (none/quarantine/reject). Response: purge, block IOCs, reset exposed credentials, verify via a known-good channel, and train.

</details>

**Debrief.** Lure type: gift-card BEC with spoofed From. Exam tie-ins: phishing/BEC, typosquatting, SPF/DKIM/DMARC, email gateway controls, user reporting and awareness training.

---

## LAB-058

### Phishing Triage: Malicious attachment (HTML smuggling) at Proseware Insurance

- **Domain:** 2.0 Threats, Vulnerabilities, and Mitigations
- **Difficulty:** Incident Responder · ~13 min
- **Skills/tools:** email headers, SPF, DKIM, DMARC, social engineering
- **Prompt:** `analyst@soc-ws:~/phish$`

**Scenario.** Proseware Insurance: an employee reported an email titled "Claim #44213 documents attached" via the Report Phish button. The raw message is staged as suspicious.eml. Determine where it really came from, how it evaded or passed authentication, and how to respond.

**Topology**

```text
  212.193.30.21 ──SMTP──> mx1.proseware.co (gateway) ──> exch01 ──> user mailbox
  DNS: proseware.co publishes SPF + DMARC
```

**Evidence files:** `suspicious.eml`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Inspect the authentication results (SPF/DKIM/DMARC) in suspicious.eml. | Command |
| 2 | Submit the IP address of the external server that handed the message to your MX. | Submit |
| 3 | Submit the look-alike domain used in the From address. | Submit |
| 4 | Look up your organisation's DMARC record with dig. | Command |
| 5 | Submit the DMARC policy (p=) currently published for proseware.co. | Submit |
| 6 | Submit the Reply-To address the attacker wants responses sent to. | Submit |
| 7 | Choose the response in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. grep -i "Authentication-Results\|Received: from\|From:\|Reply-To" suspicious.eml
2. The bottom-most external "Received: from" line names the true sending IP in [brackets]. Then: dig +short TXT _dmarc.proseware.co
3. Answers: 212.193.30.21, prosevvare.co, none, notice@prosevvare.co.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `grep -i "Authentication-Results" suspicious.eml` |  |
| 2 | `grep "Received: from" suspicious.eml` |  |
| 3 | `submit 212.193.30.21` |  |
| 4 | `submit prosevvare.co` |  |
| 5 | `dig +short TXT _dmarc.proseware.co` |  |
| 6 | `submit none` |  |
| 7 | `submit notice@prosevvare.co` |  |
| 8 | `Remediation r1 → C` | Move DMARC from p=none to quarantine/reject after monitoring reports, and block/report the sender + purge the message tenant-wide |

**Remediation r1:** Best response for this malicious attachment (HTML smuggling)?

Answer: **C. Move DMARC from p=none to quarantine/reject after monitoring reports, and block/report the sender + purge the message tenant-wide**

SPF validates the sending IP for the envelope domain, DKIM signs content, and DMARC aligns them with the visible From and tells receivers what to do (none/quarantine/reject). Response: purge, block IOCs, reset exposed credentials, verify via a known-good channel, and train.

</details>

**Debrief.** Lure type: malicious attachment (HTML smuggling). Exam tie-ins: phishing/BEC, typosquatting, SPF/DKIM/DMARC, email gateway controls, user reporting and awareness training.

---

## LAB-059

### Phishing Triage: Thread hijack from compromised vendor at Wide World Importers

- **Domain:** 2.0 Threats, Vulnerabilities, and Mitigations
- **Difficulty:** Incident Responder · ~16 min
- **Skills/tools:** email headers, SPF, DKIM, DMARC, social engineering
- **Prompt:** `analyst@soc-ws:~/phish$`

**Scenario.** Wide World Importers: an employee reported an email titled "RE: Container MSKU 812233 customs fee" via the Report Phish button. The raw message is staged as suspicious.eml. Determine where it really came from, how it evaded or passed authentication, and how to respond.

**Topology**

```text
  41.216.183.50 ──SMTP──> mx1.wwimporters.com (gateway) ──> exch01 ──> user mailbox
  DNS: wwimporters.com publishes SPF + DMARC
```

**Evidence files:** `suspicious.eml`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Inspect the authentication results (SPF/DKIM/DMARC) in suspicious.eml. | Command |
| 2 | Submit the IP address of the external server that handed the message to your MX. | Submit |
| 3 | The message passed SPF/DKIM. Submit the legitimate-looking sender domain it came from. | Submit |
| 4 | Look up your organisation's DMARC record with dig. | Command |
| 5 | Submit the DMARC policy (p=) currently published for wwimporters.com. | Submit |
| 6 | Submit the Reply-To address the attacker wants responses sent to. | Submit |
| 7 | Choose the response in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. grep -i "Authentication-Results\|Received: from\|From:\|Reply-To" suspicious.eml
2. The bottom-most external "Received: from" line names the true sending IP in [brackets]. Then: dig +short TXT _dmarc.wwimporters.com
3. Answers: 41.216.183.50, northgatefreight.com, reject, ops.northgate@protonmail.com.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `grep -i "Authentication-Results" suspicious.eml` |  |
| 2 | `grep "Received: from" suspicious.eml` |  |
| 3 | `submit 41.216.183.50` |  |
| 4 | `submit northgatefreight.com` |  |
| 5 | `dig +short TXT _dmarc.wwimporters.com` |  |
| 6 | `submit reject` |  |
| 7 | `submit ops.northgate@protonmail.com` |  |
| 8 | `Remediation r1 → D` | Purge the message, block indicators, and verify out-of-band with the vendor/user through a known-good contact; DMARC reject is already in place |

**Remediation r1:** Best response for this thread hijack from compromised vendor?

Answer: **D. Purge the message, block indicators, and verify out-of-band with the vendor/user through a known-good contact; DMARC reject is already in place**

SPF validates the sending IP for the envelope domain, DKIM signs content, and DMARC aligns them with the visible From and tells receivers what to do (none/quarantine/reject). Response: purge, block IOCs, reset exposed credentials, verify via a known-good channel, and train.

</details>

**Debrief.** Lure type: thread hijack from compromised vendor. Exam tie-ins: phishing/BEC, typosquatting, SPF/DKIM/DMARC, email gateway controls, user reporting and awareness training.

---

## LAB-060

### Phishing Triage: DocuSign-style e-signature lure at Trey Research

- **Domain:** 2.0 Threats, Vulnerabilities, and Mitigations
- **Difficulty:** Incident Responder · ~10 min
- **Skills/tools:** email headers, SPF, DKIM, DMARC, social engineering
- **Prompt:** `analyst@soc-ws:~/phish$`

**Scenario.** Trey Research: an employee reported an email titled "Grant R01-55821 award letter - sign by Friday" via the Report Phish button. The raw message is staged as suspicious.eml. Determine where it really came from, how it evaded or passed authentication, and how to respond.

**Topology**

```text
  146.0.77.60 ──SMTP──> mx1.treyresearch.net (gateway) ──> exch01 ──> user mailbox
  DNS: treyresearch.net publishes SPF + DMARC
```

**Evidence files:** `suspicious.eml`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Inspect the authentication results (SPF/DKIM/DMARC) in suspicious.eml. | Command |
| 2 | Submit the IP address of the external server that handed the message to your MX. | Submit |
| 3 | Submit the look-alike domain used in the From address. | Submit |
| 4 | Look up your organisation's DMARC record with dig. | Command |
| 5 | Submit the DMARC policy (p=) currently published for treyresearch.net. | Submit |
| 6 | Submit the Reply-To address the attacker wants responses sent to. | Submit |
| 7 | Choose the response in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. grep -i "Authentication-Results\|Received: from\|From:\|Reply-To" suspicious.eml
2. The bottom-most external "Received: from" line names the true sending IP in [brackets]. Then: dig +short TXT _dmarc.treyresearch.net
3. Answers: 146.0.77.60, treyresearch-grants.org, none, notice@treyresearch-grants.org.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `grep -i "Authentication-Results" suspicious.eml` |  |
| 2 | `grep "Received: from" suspicious.eml` |  |
| 3 | `submit 146.0.77.60` |  |
| 4 | `submit treyresearch-grants.org` |  |
| 5 | `dig +short TXT _dmarc.treyresearch.net` |  |
| 6 | `submit none` |  |
| 7 | `submit notice@treyresearch-grants.org` |  |
| 8 | `Remediation r1 → A` | Move DMARC from p=none to quarantine/reject after monitoring reports, and block/report the sender + purge the message tenant-wide |

**Remediation r1:** Best response for this DocuSign-style e-signature lure?

Answer: **A. Move DMARC from p=none to quarantine/reject after monitoring reports, and block/report the sender + purge the message tenant-wide**

SPF validates the sending IP for the envelope domain, DKIM signs content, and DMARC aligns them with the visible From and tells receivers what to do (none/quarantine/reject). Response: purge, block IOCs, reset exposed credentials, verify via a known-good channel, and train.

</details>

**Debrief.** Lure type: DocuSign-style e-signature lure. Exam tie-ins: phishing/BEC, typosquatting, SPF/DKIM/DMARC, email gateway controls, user reporting and awareness training.

---

## LAB-061

### Wireless Assessment: Evil twin (open) at Northwind Health

- **Domain:** 2.0 Threats, Vulnerabilities, and Mitigations
- **Difficulty:** Beginner · ~10 min
- **Skills/tools:** airodump-ng, wireless, rogue AP, evil twin (open)
- **Prompt:** `analyst@wifi-kit:~$`

**Scenario.** Northwind Health authorized a wireless walk-through after users reported odd connection prompts around the "NW-Staff" network. Using a monitor-mode adapter, survey the airspace, identify the rogue or weak access point, and recommend the correct mitigation.

**Topology**

```text
  [ analyst laptop + Alfa adapter (wlan0) ] ~~~ 2.4/5 GHz ~~~ APs on site
  Approved vendor OUI: 3C:84:6A   Corporate SSID: NW-Staff
```

**Evidence files:** `site-survey.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Put the adapter in monitor mode and capture beacons with airodump-ng on wlan0mon. | Command |
| 2 | Submit the BSSID of the rogue / weak access point. | Submit |
| 3 | Submit the encryption shown for the rogue network. | Submit |
| 4 | Choose the mitigation in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. airmon-ng start wlan0  then  airodump-ng wlan0mon
2. Compare BSSIDs/OUIs, encryption (ENC/CIPHER/AUTH) and ESSIDs against site-survey.txt.
3. Answers: DE:AD:00:12:7F:9A and OPN.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `airmon-ng start wlan0` |  |
| 2 | `airodump-ng wlan0mon` |  |
| 3 | `submit DE:AD:00:12:7F:9A` |  |
| 4 | `submit OPN` |  |
| 5 | `Remediation r1 → C` | Enforce 802.1X/EAP-TLS with server-certificate validation on clients and deploy WIPS to detect/contain SSID impersonation |

**Remediation r1:** Best mitigation for the evil twin (open)?

Answer: **C. Enforce 802.1X/EAP-TLS with server-certificate validation on clients and deploy WIPS to detect/contain SSID impersonation**

Hidden SSIDs and MAC filtering are trivially bypassed (SSIDs leak in probe requests, MACs can be spoofed). Strong authentication (WPA3/802.1X with certificate validation), PMF and WIPS address wireless threats.

</details>

**Debrief.** Threat: evil twin (open). Exam tie-ins: rogue APs, evil twins, WEP/WPA/TKIP weaknesses, WPS, deauthentication, WPA3/SAE, 802.1X, PMF and WIPS.

---

## LAB-062

### Wireless Assessment: Legacy WEP at Contoso Logistics

- **Domain:** 2.0 Threats, Vulnerabilities, and Mitigations
- **Difficulty:** Beginner · ~13 min
- **Skills/tools:** airodump-ng, wireless, rogue AP, legacy WEP
- **Prompt:** `analyst@wifi-kit:~$`

**Scenario.** Contoso Logistics authorized a wireless walk-through after users reported odd connection prompts around the "CL-Scanners" network. Using a monitor-mode adapter, survey the airspace, identify the rogue or weak access point, and recommend the correct mitigation.

**Topology**

```text
  [ analyst laptop + Alfa adapter (wlan0) ] ~~~ 2.4/5 GHz ~~~ APs on site
  Approved vendor OUI: 00:1A:2B   Corporate SSID: CL-Scanners
```

**Evidence files:** `site-survey.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Put the adapter in monitor mode and capture beacons with airodump-ng on wlan0mon. | Command |
| 2 | Submit the BSSID of the rogue / weak access point. | Submit |
| 3 | Submit the encryption protocol the scanner network uses. | Submit |
| 4 | Choose the mitigation in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. airmon-ng start wlan0  then  airodump-ng wlan0mon
2. Compare BSSIDs/OUIs, encryption (ENC/CIPHER/AUTH) and ESSIDs against site-survey.txt.
3. Answers: 00:1A:2B:30:00:10 and WEP.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `airmon-ng start wlan0` |  |
| 2 | `airodump-ng wlan0mon` |  |
| 3 | `submit 00:1A:2B:30:00:10` |  |
| 4 | `submit WEP` |  |
| 5 | `Remediation r1 → D` | Replace or upgrade the handheld scanners to WPA2/WPA3-Enterprise and decommission the WEP SSID |

**Remediation r1:** Best mitigation for the legacy WEP?

Answer: **D. Replace or upgrade the handheld scanners to WPA2/WPA3-Enterprise and decommission the WEP SSID**

Hidden SSIDs and MAC filtering are trivially bypassed (SSIDs leak in probe requests, MACs can be spoofed). Strong authentication (WPA3/802.1X with certificate validation), PMF and WIPS address wireless threats.

</details>

**Debrief.** Threat: legacy WEP. Exam tie-ins: rogue APs, evil twins, WEP/WPA/TKIP weaknesses, WPS, deauthentication, WPA3/SAE, 802.1X, PMF and WIPS.

---

## LAB-063

### Wireless Assessment: WPS enabled at Fabrikam Bank

- **Domain:** 2.0 Threats, Vulnerabilities, and Mitigations
- **Difficulty:** Beginner · ~16 min
- **Skills/tools:** airodump-ng, wireless, rogue AP, WPS enabled
- **Prompt:** `analyst@wifi-kit:~$`

**Scenario.** Fabrikam Bank authorized a wireless walk-through after users reported odd connection prompts around the "FB-Branch" network. Using a monitor-mode adapter, survey the airspace, identify the rogue or weak access point, and recommend the correct mitigation.

**Topology**

```text
  [ analyst laptop + Alfa adapter (wlan0) ] ~~~ 2.4/5 GHz ~~~ APs on site
  Approved vendor OUI: A0:63:91   Corporate SSID: FB-Branch
```

**Evidence files:** `site-survey.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Put the adapter in monitor mode and capture beacons with airodump-ng on wlan0mon. | Command |
| 2 | Submit the BSSID of the rogue / weak access point. | Submit |
| 3 | Submit the WPS version advertised by the vulnerable AP. | Submit |
| 4 | Scan for WPS-enabled APs with wash. | Command |
| 5 | Choose the mitigation in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. airmon-ng start wlan0  then  airodump-ng wlan0mon
2. Compare BSSIDs/OUIs, encryption (ENC/CIPHER/AUTH) and ESSIDs against site-survey.txt.
3. Answers: A0:63:91:44:01:02 and 2.0.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `airmon-ng start wlan0` |  |
| 2 | `airodump-ng wlan0mon` |  |
| 3 | `submit A0:63:91:44:01:02` |  |
| 4 | `wash -i wlan0mon` |  |
| 5 | `submit 2.0` |  |
| 6 | `Remediation r1 → A` | Disable WPS on all access points (PIN brute force exposes the PSK) and move IoT to a segmented network with unique PSKs/802.1X |

**Remediation r1:** Best mitigation for the WPS enabled?

Answer: **A. Disable WPS on all access points (PIN brute force exposes the PSK) and move IoT to a segmented network with unique PSKs/802.1X**

Hidden SSIDs and MAC filtering are trivially bypassed (SSIDs leak in probe requests, MACs can be spoofed). Strong authentication (WPA3/802.1X with certificate validation), PMF and WIPS address wireless threats.

</details>

**Debrief.** Threat: WPS enabled. Exam tie-ins: rogue APs, evil twins, WEP/WPA/TKIP weaknesses, WPS, deauthentication, WPA3/SAE, 802.1X, PMF and WIPS.

---

## LAB-064

### Wireless Assessment: Deauthentication flood at Tailspin Toys

- **Domain:** 2.0 Threats, Vulnerabilities, and Mitigations
- **Difficulty:** Intermediate · ~10 min
- **Skills/tools:** airodump-ng, wireless, rogue AP, deauthentication flood
- **Prompt:** `analyst@wifi-kit:~$`

**Scenario.** Tailspin Toys authorized a wireless walk-through after users reported odd connection prompts around the "TT-Store" network. Using a monitor-mode adapter, survey the airspace, identify the rogue or weak access point, and recommend the correct mitigation.

**Topology**

```text
  [ analyst laptop + Alfa adapter (wlan0) ] ~~~ 2.4/5 GHz ~~~ APs on site
  Approved vendor OUI: F0:9F:C2   Corporate SSID: TT-Store
```

**Evidence files:** `site-survey.txt`, `wids.log`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Put the adapter in monitor mode and capture beacons with airodump-ng on wlan0mon. | Command |
| 2 | Read wids.log and submit the MAC address of the attacking transmitter. | Submit |
| 3 | Submit the 802.11 management frame type being flooded. | Submit |
| 4 | Choose the mitigation in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. airmon-ng start wlan0  then  airodump-ng wlan0mon
2. Compare BSSIDs/OUIs, encryption (ENC/CIPHER/AUTH) and ESSIDs against site-survey.txt.
3. Answers: 66:12:9C:00:AB:CD and deauthentication.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `airmon-ng start wlan0` |  |
| 2 | `airodump-ng wlan0mon` |  |
| 3 | `cat wids.log` |  |
| 4 | `submit 66:12:9C:00:AB:CD` |  |
| 5 | `submit deauthentication` |  |
| 6 | `Remediation r1 → B` | Enable 802.11w Protected Management Frames (mandatory in WPA3), and locate the transmitter with WIPS triangulation |

**Remediation r1:** Best mitigation for the deauthentication flood?

Answer: **B. Enable 802.11w Protected Management Frames (mandatory in WPA3), and locate the transmitter with WIPS triangulation**

Hidden SSIDs and MAC filtering are trivially bypassed (SSIDs leak in probe requests, MACs can be spoofed). Strong authentication (WPA3/802.1X with certificate validation), PMF and WIPS address wireless threats.

</details>

**Debrief.** Threat: deauthentication flood. Exam tie-ins: rogue APs, evil twins, WEP/WPA/TKIP weaknesses, WPS, deauthentication, WPA3/SAE, 802.1X, PMF and WIPS.

---

## LAB-065

### Wireless Assessment: Rogue AP on the LAN at Adatum Energy

- **Domain:** 2.0 Threats, Vulnerabilities, and Mitigations
- **Difficulty:** Intermediate · ~13 min
- **Skills/tools:** airodump-ng, wireless, rogue AP, rogue AP on the LAN
- **Prompt:** `analyst@wifi-kit:~$`

**Scenario.** Adatum Energy authorized a wireless walk-through after users reported odd connection prompts around the "AE-Corp" network. Using a monitor-mode adapter, survey the airspace, identify the rogue or weak access point, and recommend the correct mitigation.

**Topology**

```text
  [ analyst laptop + Alfa adapter (wlan0) ] ~~~ 2.4/5 GHz ~~~ APs on site
  Approved vendor OUI: 70:3A:CB   Corporate SSID: AE-Corp
```

**Evidence files:** `site-survey.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Put the adapter in monitor mode and capture beacons with airodump-ng on wlan0mon. | Command |
| 2 | Submit the BSSID of the rogue / weak access point. | Submit |
| 3 | Submit the switch port where the rogue AP's wired MAC was learned. | Submit |
| 4 | On the access switch, look up the MAC address table (show mac address-table). | Command |
| 5 | Choose the mitigation in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. airmon-ng start wlan0  then  airodump-ng wlan0mon
2. Compare BSSIDs/OUIs, encryption (ENC/CIPHER/AUTH) and ESSIDs against site-survey.txt.
3. Answers: B8:27:EB:9C:44:12 and Gi1/0/37.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `airmon-ng start wlan0` |  |
| 2 | `airodump-ng wlan0mon` |  |
| 3 | `submit B8:27:EB:9C:44:12` |  |
| 4 | `show mac address-table` |  |
| 5 | `submit Gi1/0/37` |  |
| 6 | `Remediation r1 → C` | Shut the port, enable 802.1X/NAC port authentication, and run continuous rogue-AP detection correlating wireless and wired MACs |

**Remediation r1:** Best mitigation for the rogue AP on the LAN?

Answer: **C. Shut the port, enable 802.1X/NAC port authentication, and run continuous rogue-AP detection correlating wireless and wired MACs**

Hidden SSIDs and MAC filtering are trivially bypassed (SSIDs leak in probe requests, MACs can be spoofed). Strong authentication (WPA3/802.1X with certificate validation), PMF and WIPS address wireless threats.

</details>

**Debrief.** Threat: rogue AP on the LAN. Exam tie-ins: rogue APs, evil twins, WEP/WPA/TKIP weaknesses, WPS, deauthentication, WPA3/SAE, 802.1X, PMF and WIPS.

---

## LAB-066

### Wireless Assessment: WPA/TKIP downgrade at Litware Labs

- **Domain:** 2.0 Threats, Vulnerabilities, and Mitigations
- **Difficulty:** Intermediate · ~16 min
- **Skills/tools:** airodump-ng, wireless, rogue AP, WPA/TKIP downgrade
- **Prompt:** `analyst@wifi-kit:~$`

**Scenario.** Litware Labs authorized a wireless walk-through after users reported odd connection prompts around the "LW-Lab" network. Using a monitor-mode adapter, survey the airspace, identify the rogue or weak access point, and recommend the correct mitigation.

**Topology**

```text
  [ analyst laptop + Alfa adapter (wlan0) ] ~~~ 2.4/5 GHz ~~~ APs on site
  Approved vendor OUI: 40:B0:76   Corporate SSID: LW-Lab
```

**Evidence files:** `site-survey.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Put the adapter in monitor mode and capture beacons with airodump-ng on wlan0mon. | Command |
| 2 | Submit the BSSID of the rogue / weak access point. | Submit |
| 3 | Submit the cipher used by the weak network. | Submit |
| 4 | Choose the mitigation in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. airmon-ng start wlan0  then  airodump-ng wlan0mon
2. Compare BSSIDs/OUIs, encryption (ENC/CIPHER/AUTH) and ESSIDs against site-survey.txt.
3. Answers: 40:B0:76:01:01:05 and TKIP.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `airmon-ng start wlan0` |  |
| 2 | `airodump-ng wlan0mon` |  |
| 3 | `submit 40:B0:76:01:01:05` |  |
| 4 | `submit TKIP` |  |
| 5 | `Remediation r1 → D` | Disable WPA/TKIP and mixed mode; require WPA2-CCMP (AES) or WPA3-SAE |

**Remediation r1:** Best mitigation for the WPA/TKIP downgrade?

Answer: **D. Disable WPA/TKIP and mixed mode; require WPA2-CCMP (AES) or WPA3-SAE**

Hidden SSIDs and MAC filtering are trivially bypassed (SSIDs leak in probe requests, MACs can be spoofed). Strong authentication (WPA3/802.1X with certificate validation), PMF and WIPS address wireless threats.

</details>

**Debrief.** Threat: WPA/TKIP downgrade. Exam tie-ins: rogue APs, evil twins, WEP/WPA/TKIP weaknesses, WPS, deauthentication, WPA3/SAE, 802.1X, PMF and WIPS.

---

## LAB-067

### Wireless Assessment: Evil twin with captive portal at Proseware Insurance

- **Domain:** 2.0 Threats, Vulnerabilities, and Mitigations
- **Difficulty:** Intermediate · ~10 min
- **Skills/tools:** airodump-ng, wireless, rogue AP, evil twin with captive portal
- **Prompt:** `analyst@wifi-kit:~$`

**Scenario.** Proseware Insurance authorized a wireless walk-through after users reported odd connection prompts around the "Proseware-Guest" network. Using a monitor-mode adapter, survey the airspace, identify the rogue or weak access point, and recommend the correct mitigation.

**Topology**

```text
  [ analyst laptop + Alfa adapter (wlan0) ] ~~~ 2.4/5 GHz ~~~ APs on site
  Approved vendor OUI: 0C:8D:DB   Corporate SSID: Proseware-Guest
```

**Evidence files:** `site-survey.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Put the adapter in monitor mode and capture beacons with airodump-ng on wlan0mon. | Command |
| 2 | Submit the BSSID of the rogue / weak access point. | Submit |
| 3 | Submit the signal strength (PWR) of the impostor AP. | Submit |
| 4 | Choose the mitigation in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. airmon-ng start wlan0  then  airodump-ng wlan0mon
2. Compare BSSIDs/OUIs, encryption (ENC/CIPHER/AUTH) and ESSIDs against site-survey.txt.
3. Answers: 16:8D:DB:70:00:99 and -33.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `airmon-ng start wlan0` |  |
| 2 | `airodump-ng wlan0mon` |  |
| 3 | `submit 16:8D:DB:70:00:99` |  |
| 4 | `submit -33` |  |
| 5 | `Remediation r1 → A` | Replace the open guest SSID with OWE/WPA3 or a PSK, train users not to enter corporate creds on portals, and use WIPS to contain the twin |

**Remediation r1:** Best mitigation for the evil twin with captive portal?

Answer: **A. Replace the open guest SSID with OWE/WPA3 or a PSK, train users not to enter corporate creds on portals, and use WIPS to contain the twin**

Hidden SSIDs and MAC filtering are trivially bypassed (SSIDs leak in probe requests, MACs can be spoofed). Strong authentication (WPA3/802.1X with certificate validation), PMF and WIPS address wireless threats.

</details>

**Debrief.** Threat: evil twin with captive portal. Exam tie-ins: rogue APs, evil twins, WEP/WPA/TKIP weaknesses, WPS, deauthentication, WPA3/SAE, 802.1X, PMF and WIPS.

---

## LAB-068

### Wireless Assessment: Default-configured consumer AP at Woodgrove Retail

- **Domain:** 2.0 Threats, Vulnerabilities, and Mitigations
- **Difficulty:** Incident Responder · ~13 min
- **Skills/tools:** airodump-ng, wireless, rogue AP, default-configured consumer AP
- **Prompt:** `analyst@wifi-kit:~$`

**Scenario.** Woodgrove Retail authorized a wireless walk-through after users reported odd connection prompts around the "WG-Corp" network. Using a monitor-mode adapter, survey the airspace, identify the rogue or weak access point, and recommend the correct mitigation.

**Topology**

```text
  [ analyst laptop + Alfa adapter (wlan0) ] ~~~ 2.4/5 GHz ~~~ APs on site
  Approved vendor OUI: 10:7B:44   Corporate SSID: WG-Corp
```

**Evidence files:** `site-survey.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Put the adapter in monitor mode and capture beacons with airodump-ng on wlan0mon. | Command |
| 2 | Submit the BSSID of the rogue / weak access point. | Submit |
| 3 | Submit the default SSID it broadcasts. | Submit |
| 4 | Choose the mitigation in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. airmon-ng start wlan0  then  airodump-ng wlan0mon
2. Compare BSSIDs/OUIs, encryption (ENC/CIPHER/AUTH) and ESSIDs against site-survey.txt.
3. Answers: C0:56:27:11:22:33 and linksys.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `airmon-ng start wlan0` |  |
| 2 | `airodump-ng wlan0mon` |  |
| 3 | `submit C0:56:27:11:22:33` |  |
| 4 | `submit linksys` |  |
| 5 | `Remediation r1 → B` | Remove the unauthorised device, enforce a wireless policy, and detect unapproved SSIDs/vendors with WIPS |

**Remediation r1:** Best mitigation for the default-configured consumer AP?

Answer: **B. Remove the unauthorised device, enforce a wireless policy, and detect unapproved SSIDs/vendors with WIPS**

Hidden SSIDs and MAC filtering are trivially bypassed (SSIDs leak in probe requests, MACs can be spoofed). Strong authentication (WPA3/802.1X with certificate validation), PMF and WIPS address wireless threats.

</details>

**Debrief.** Threat: default-configured consumer AP. Exam tie-ins: rogue APs, evil twins, WEP/WPA/TKIP weaknesses, WPS, deauthentication, WPA3/SAE, 802.1X, PMF and WIPS.

---

## LAB-069

### Wireless Assessment: KARMA / probe-response attack at Wide World Importers

- **Domain:** 2.0 Threats, Vulnerabilities, and Mitigations
- **Difficulty:** Incident Responder · ~16 min
- **Skills/tools:** airodump-ng, wireless, rogue AP, KARMA / probe-response attack
- **Prompt:** `analyst@wifi-kit:~$`

**Scenario.** Wide World Importers authorized a wireless walk-through after users reported odd connection prompts around the "WWI-Corp" network. Using a monitor-mode adapter, survey the airspace, identify the rogue or weak access point, and recommend the correct mitigation.

**Topology**

```text
  [ analyst laptop + Alfa adapter (wlan0) ] ~~~ 2.4/5 GHz ~~~ APs on site
  Approved vendor OUI: 54:EC:2F   Corporate SSID: WWI-Corp
```

**Evidence files:** `site-survey.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Put the adapter in monitor mode and capture beacons with airodump-ng on wlan0mon. | Command |
| 2 | Submit the BSSID of the rogue / weak access point. | Submit |
| 3 | Submit how many different ESSIDs that single BSSID answers to. | Submit |
| 4 | Choose the mitigation in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. airmon-ng start wlan0  then  airodump-ng wlan0mon
2. Compare BSSIDs/OUIs, encryption (ENC/CIPHER/AUTH) and ESSIDs against site-survey.txt.
3. Answers: 02:13:37:BE:EF:01 and 3.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `airmon-ng start wlan0` |  |
| 2 | `airodump-ng wlan0mon` |  |
| 3 | `submit 02:13:37:BE:EF:01` |  |
| 4 | `submit 3` |  |
| 5 | `Remediation r1 → C` | Disable auto-join for open networks on managed laptops via MDM, prune saved-network lists, and require VPN on untrusted Wi-Fi |

**Remediation r1:** Best mitigation for the KARMA / probe-response attack?

Answer: **C. Disable auto-join for open networks on managed laptops via MDM, prune saved-network lists, and require VPN on untrusted Wi-Fi**

Hidden SSIDs and MAC filtering are trivially bypassed (SSIDs leak in probe requests, MACs can be spoofed). Strong authentication (WPA3/802.1X with certificate validation), PMF and WIPS address wireless threats.

</details>

**Debrief.** Threat: KARMA / probe-response attack. Exam tie-ins: rogue APs, evil twins, WEP/WPA/TKIP weaknesses, WPS, deauthentication, WPA3/SAE, 802.1X, PMF and WIPS.

---

## LAB-070

### Wireless Assessment: PMKID / weak PSK exposure at Trey Research

- **Domain:** 2.0 Threats, Vulnerabilities, and Mitigations
- **Difficulty:** Incident Responder · ~10 min
- **Skills/tools:** airodump-ng, wireless, rogue AP, PMKID / weak PSK exposure
- **Prompt:** `analyst@wifi-kit:~$`

**Scenario.** Trey Research authorized a wireless walk-through after users reported odd connection prompts around the "TR-Lab" network. Using a monitor-mode adapter, survey the airspace, identify the rogue or weak access point, and recommend the correct mitigation.

**Topology**

```text
  [ analyst laptop + Alfa adapter (wlan0) ] ~~~ 2.4/5 GHz ~~~ APs on site
  Approved vendor OUI: E4:5F:01   Corporate SSID: TR-Lab
```

**Evidence files:** `site-survey.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Put the adapter in monitor mode and capture beacons with airodump-ng on wlan0mon. | Command |
| 2 | Submit the BSSID of the rogue / weak access point. | Submit |
| 3 | Submit the AUTH method of the network vulnerable to offline PSK cracking. | Submit |
| 4 | Choose the mitigation in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. airmon-ng start wlan0  then  airodump-ng wlan0mon
2. Compare BSSIDs/OUIs, encryption (ENC/CIPHER/AUTH) and ESSIDs against site-survey.txt.
3. Answers: E4:5F:01:00:00:07 and PSK.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `airmon-ng start wlan0` |  |
| 2 | `airodump-ng wlan0mon` |  |
| 3 | `submit E4:5F:01:00:00:07` |  |
| 4 | `submit PSK` |  |
| 5 | `Remediation r1 → D` | Move the lab network to WPA3-SAE or WPA2-Enterprise and replace the shared passphrase with per-user credentials |

**Remediation r1:** Best mitigation for the PMKID / weak PSK exposure?

Answer: **D. Move the lab network to WPA3-SAE or WPA2-Enterprise and replace the shared passphrase with per-user credentials**

Hidden SSIDs and MAC filtering are trivially bypassed (SSIDs leak in probe requests, MACs can be spoofed). Strong authentication (WPA3/802.1X with certificate validation), PMF and WIPS address wireless threats.

</details>

**Debrief.** Threat: PMKID / weak PSK exposure. Exam tie-ins: rogue APs, evil twins, WEP/WPA/TKIP weaknesses, WPS, deauthentication, WPA3/SAE, 802.1X, PMF and WIPS.
