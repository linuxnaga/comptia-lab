# Labs: 3.0 Security Architecture

32 labs. Back to the [Lab Guide](../LABS.md).

> **Spoiler warning:** each lab ends with a full solution walkthrough.

- [LAB-004](#lab-004) Hardening a Linux Jump Box (Intermediate)
- [LAB-008](#lab-008) Perimeter Policy: Build a Default-Deny Host Firewall (Intermediate)
- [LAB-071](#lab-071) Hardening: ehr-jump01 vs CIS Ubuntu 22.04 L1 (Beginner)
- [LAB-072](#lab-072) Hardening: wms-app02 vs Internal Linux Baseline v4 (Beginner)
- [LAB-073](#lab-073) Hardening: atm-gw01 vs PCI Hardening Standard (Beginner)
- [LAB-074](#lab-074) Hardening: shop-web03 vs Web Tier Baseline (Intermediate)
- [LAB-075](#lab-075) Hardening: hist-gw vs OT Linux Baseline (Intermediate)
- [LAB-076](#lab-076) Hardening: ci-runner07 vs Build Infrastructure Standard (Intermediate)
- [LAB-077](#lab-077) Hardening: claims-db02 vs Database Server Baseline (Intermediate)
- [LAB-078](#lab-078) Hardening: pos-hub01 vs PCI DSS 4.0 Req. 2 (Incident Responder)
- [LAB-079](#lab-079) Hardening: edi-gw vs Internet-Facing Host Standard (Incident Responder)
- [LAB-080](#lab-080) Hardening: lims-web vs NIST 800-53 CM-7 Least Functionality (Incident Responder)
- [LAB-081](#lab-081) Firewall Build: Default-Deny for the Mail relay (Beginner)
- [LAB-082](#lab-082) Firewall Build: Default-Deny for the Internal DNS resolver (Beginner)
- [LAB-083](#lab-083) Firewall Build: Default-Deny for the PostgreSQL database (Beginner)
- [LAB-084](#lab-084) Firewall Build: Default-Deny for the Public web server (Intermediate)
- [LAB-085](#lab-085) Firewall Build: Default-Deny for the WireGuard VPN gateway (Intermediate)
- [LAB-086](#lab-086) Firewall Build: Default-Deny for the Domain controller (Intermediate)
- [LAB-087](#lab-087) Firewall Build: Default-Deny for the Central log collector (Intermediate)
- [LAB-088](#lab-088) Firewall Build: Default-Deny for the Internal NTP server (Incident Responder)
- [LAB-089](#lab-089) Firewall Build: Default-Deny for the SMB file server (Incident Responder)
- [LAB-090](#lab-090) Firewall Build: Default-Deny for the Monitored appliance (SNMPv3) (Incident Responder)
- [LAB-091](#lab-091) Cloud Review: Public S3 Bucket with Patient Exports (Beginner)
- [LAB-092](#lab-092) Cloud Review: SSH Open to the Internet in a Security Group (Beginner)
- [LAB-093](#lab-093) Cloud Review: Root Account Without MFA (Beginner)
- [LAB-094](#lab-094) Cloud Review: Over-Privileged CI User (Intermediate)
- [LAB-095](#lab-095) Cloud Review: CloudTrail Logging Stopped (Intermediate)
- [LAB-096](#lab-096) Cloud Review: Unencrypted EBS Volumes (Intermediate)
- [LAB-097](#lab-097) Cloud Review: IMDSv1 Allowed on Web Instances (Intermediate)
- [LAB-098](#lab-098) Cloud Review: Stale Access Keys (Incident Responder)
- [LAB-099](#lab-099) Cloud Review: KMS Key Policy Allows Any Account (Incident Responder)
- [LAB-100](#lab-100) Cloud Review: RDS Snapshot Shared Publicly (Incident Responder)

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

| Step | Command / action | Notes |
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

| Step | Command / action | Notes |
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

## LAB-071

### Hardening: ehr-jump01 vs CIS Ubuntu 22.04 L1

- **Domain:** 3.0 Security Architecture
- **Difficulty:** Beginner · ~20 min
- **Skills/tools:** hardening, baseline, least privilege, chmod, sed
- **Prompt:** `root@ehr-jump01:~#`

**Scenario.** Northwind Health is onboarding ehr-jump01 to the "CIS Ubuntu 22.04 L1" baseline. The pre-audit scan reported 2 failure(s). Inspect each finding, fix it in place, and re-run the inspection to verify. Changes are pre-approved under the current change window.

**Topology**

```text
  Admins (mgmt VLAN) ──ssh──> ehr-jump01
  Baseline: CIS Ubuntu 22.04 L1
```

**Artifact: Pre-audit findings**

```text
[FAIL] SSH private key readable by others
[FAIL] Password authentication enabled for SSH
```

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Inspect: SSH private key readable by others. | Command |
| 2 | Fix: SSH private key readable by others. | Command |
| 3 | Inspect: Password authentication enabled for SSH. | Command |
| 4 | Fix: Password authentication enabled for SSH. | Command |
| 5 | Choose the sustainment control in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. Finding 1: inspect with "ls -l /home/svc_sync/.ssh/id_ed25519" and fix with "chmod 600 /home/svc_sync/.ssh/id_ed25519".
2. Finding 2: inspect with "grep PasswordAuthentication /etc/ssh/sshd_config" and fix with "sed -i 's/^PasswordAuthentication yes/PasswordAuthentication no/' /etc/ssh/sshd_config".
3. Re-run each inspect command after fixing to see the compliant state.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `ls -l /home/svc_sync/.ssh/id_ed25519` |  |
| 2 | `chmod 600 /home/svc_sync/.ssh/id_ed25519` |  |
| 3 | `grep PasswordAuthentication /etc/ssh/sshd_config` |  |
| 4 | `sed -i 's/^PasswordAuthentication yes/PasswordAuthentication no/' /etc/ssh/sshd_config` |  |
| 5 | `Remediation r1 → B` | Apply the baseline through configuration management (e.g., Ansible/Puppet/GPO) with scheduled compliance scans and change control |

**Remediation r1:** How do you keep ehr-jump01 from drifting back to an insecure state?

Answer: **B. Apply the baseline through configuration management (e.g., Ansible/Puppet/GPO) with scheduled compliance scans and change control**

Secure baselines must be enforced and monitored continuously: configuration management re-applies the desired state and compliance scanning detects drift; changes go through change management.

</details>

**Debrief.** You remediated: SSH private key readable by others; Password authentication enabled for SSH. Exam tie-ins: secure baselines, hardening, least privilege, configuration enforcement and drift detection.

---

## LAB-072

### Hardening: wms-app02 vs Internal Linux Baseline v4

- **Domain:** 3.0 Security Architecture
- **Difficulty:** Beginner · ~20 min
- **Skills/tools:** hardening, baseline, least privilege, chmod, chmod
- **Prompt:** `root@wms-app02:~#`

**Scenario.** Contoso Logistics is onboarding wms-app02 to the "Internal Linux Baseline v4" baseline. The pre-audit scan reported 2 failure(s). Inspect each finding, fix it in place, and re-run the inspection to verify. Changes are pre-approved under the current change window.

**Topology**

```text
  Admins (mgmt VLAN) ──ssh──> wms-app02
  Baseline: Internal Linux Baseline v4
```

**Artifact: Pre-audit findings**

```text
[FAIL] World-writable root cron script
[FAIL] /tmp missing sticky bit
```

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Inspect: World-writable root cron script. | Command |
| 2 | Submit the octal mode the script had before your fix. | Submit |
| 3 | Fix: World-writable root cron script. | Command |
| 4 | Inspect: /tmp missing sticky bit. | Command |
| 5 | Fix: /tmp missing sticky bit. | Command |
| 6 | Choose the sustainment control in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. Finding 1: inspect with "ls -l /etc/cron.daily/rotate-wms" and fix with "chmod 755 /etc/cron.daily/rotate-wms".
2. Finding 2: inspect with "ls -ld /tmp" and fix with "chmod 1777 /tmp".
3. Re-run each inspect command after fixing to see the compliant state.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `ls -l /etc/cron.daily/rotate-wms` |  |
| 2 | `submit 777` |  |
| 3 | `chmod 755 /etc/cron.daily/rotate-wms` |  |
| 4 | `ls -ld /tmp` |  |
| 5 | `chmod 1777 /tmp` |  |
| 6 | `Remediation r1 → C` | Apply the baseline through configuration management (e.g., Ansible/Puppet/GPO) with scheduled compliance scans and change control |

**Remediation r1:** How do you keep wms-app02 from drifting back to an insecure state?

Answer: **C. Apply the baseline through configuration management (e.g., Ansible/Puppet/GPO) with scheduled compliance scans and change control**

Secure baselines must be enforced and monitored continuously: configuration management re-applies the desired state and compliance scanning detects drift; changes go through change management.

</details>

**Debrief.** You remediated: World-writable root cron script; /tmp missing sticky bit. Exam tie-ins: secure baselines, hardening, least privilege, configuration enforcement and drift detection.

---

## LAB-073

### Hardening: atm-gw01 vs PCI Hardening Standard

- **Domain:** 3.0 Security Architecture
- **Difficulty:** Beginner · ~16 min
- **Skills/tools:** hardening, baseline, least privilege, chmod
- **Prompt:** `root@atm-gw01:~#`

**Scenario.** Fabrikam Bank is onboarding atm-gw01 to the "PCI Hardening Standard" baseline. The pre-audit scan reported 1 failure(s). Inspect each finding, fix it in place, and re-run the inspection to verify. Changes are pre-approved under the current change window.

**Topology**

```text
  Admins (mgmt VLAN) ──ssh──> atm-gw01
  Baseline: PCI Hardening Standard
```

**Artifact: Pre-audit findings**

```text
[FAIL] GTFOBins SUID on find
```

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Inspect: GTFOBins SUID on find. | Command |
| 2 | Submit the full path of the binary that should not be SUID (it allows a root shell via -exec). | Submit |
| 3 | Fix: GTFOBins SUID on find. | Command |
| 4 | Choose the sustainment control in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. Finding 1: inspect with "find / -perm -4000 -type f 2>/dev/null" and fix with "chmod u-s /usr/bin/find".
2. Re-run each inspect command after fixing to see the compliant state.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `find / -perm -4000 -type f 2>/dev/null` |  |
| 2 | `submit /usr/bin/find` |  |
| 3 | `chmod u-s /usr/bin/find` |  |
| 4 | `Remediation r1 → D` | Apply the baseline through configuration management (e.g., Ansible/Puppet/GPO) with scheduled compliance scans and change control |

**Remediation r1:** How do you keep atm-gw01 from drifting back to an insecure state?

Answer: **D. Apply the baseline through configuration management (e.g., Ansible/Puppet/GPO) with scheduled compliance scans and change control**

Secure baselines must be enforced and monitored continuously: configuration management re-applies the desired state and compliance scanning detects drift; changes go through change management.

</details>

**Debrief.** You remediated: GTFOBins SUID on find. Exam tie-ins: secure baselines, hardening, least privilege, configuration enforcement and drift detection.

---

## LAB-074

### Hardening: shop-web03 vs Web Tier Baseline

- **Domain:** 3.0 Security Architecture
- **Difficulty:** Intermediate · ~20 min
- **Skills/tools:** hardening, baseline, least privilege, echo, chown
- **Prompt:** `root@shop-web03:~#`

**Scenario.** Tailspin Toys is onboarding shop-web03 to the "Web Tier Baseline" baseline. The pre-audit scan reported 2 failure(s). Inspect each finding, fix it in place, and re-run the inspection to verify. Changes are pre-approved under the current change window.

**Topology**

```text
  Admins (mgmt VLAN) ──ssh──> shop-web03
  Baseline: Web Tier Baseline
```

**Artifact: Pre-audit findings**

```text
[FAIL] Over-broad sudo rule
[FAIL] Web root writable by the web server user
```

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Inspect: Over-broad sudo rule. | Command |
| 2 | Submit the user that currently has unrestricted passwordless sudo. | Submit |
| 3 | Fix: Over-broad sudo rule. | Command |
| 4 | Inspect: Web root writable by the web server user. | Command |
| 5 | Fix: Web root writable by the web server user. | Command |
| 6 | Choose the sustainment control in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. Finding 1: inspect with "cat /etc/sudoers.d/deploy" and fix with "echo 'deploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart shop-web' > /etc/sudoers.d/deploy".
2. Finding 2: inspect with "ls -ld /var/www/shop" and fix with "chown -R root:root /var/www/shop".
3. Re-run each inspect command after fixing to see the compliant state.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `cat /etc/sudoers.d/deploy` |  |
| 2 | `submit deploy` |  |
| 3 | `echo 'deploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart shop-web' > /etc/sudoers.d/deploy` |  |
| 4 | `ls -ld /var/www/shop` |  |
| 5 | `chown -R root:root /var/www/shop` |  |
| 6 | `Remediation r1 → A` | Apply the baseline through configuration management (e.g., Ansible/Puppet/GPO) with scheduled compliance scans and change control |

**Remediation r1:** How do you keep shop-web03 from drifting back to an insecure state?

Answer: **A. Apply the baseline through configuration management (e.g., Ansible/Puppet/GPO) with scheduled compliance scans and change control**

Secure baselines must be enforced and monitored continuously: configuration management re-applies the desired state and compliance scanning detects drift; changes go through change management.

</details>

**Debrief.** You remediated: Over-broad sudo rule; Web root writable by the web server user. Exam tie-ins: secure baselines, hardening, least privilege, configuration enforcement and drift detection.

---

## LAB-075

### Hardening: hist-gw vs OT Linux Baseline

- **Domain:** 3.0 Security Architecture
- **Difficulty:** Intermediate · ~20 min
- **Skills/tools:** hardening, baseline, least privilege, sed, passwd
- **Prompt:** `root@hist-gw:~#`

**Scenario.** Adatum Energy is onboarding hist-gw to the "OT Linux Baseline" baseline. The pre-audit scan reported 2 failure(s). Inspect each finding, fix it in place, and re-run the inspection to verify. Changes are pre-approved under the current change window.

**Topology**

```text
  Admins (mgmt VLAN) ──ssh──> hist-gw
  Baseline: OT Linux Baseline
```

**Artifact: Pre-audit findings**

```text
[FAIL] Empty passwords allowed over SSH
[FAIL] Account with an empty password
```

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Inspect: Empty passwords allowed over SSH. | Command |
| 2 | Fix: Empty passwords allowed over SSH. | Command |
| 3 | Inspect: Account with an empty password. | Command |
| 4 | Submit the account that has no password set. | Submit |
| 5 | Fix: Account with an empty password. | Command |
| 6 | Choose the sustainment control in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. Finding 1: inspect with "grep PermitEmptyPasswords /etc/ssh/sshd_config" and fix with "sed -i 's/^PermitEmptyPasswords yes/PermitEmptyPasswords no/' /etc/ssh/sshd_config".
2. Finding 2: inspect with "awk -F: '($2 == "") {print $1}' /etc/shadow" and fix with "passwd -l opsview".
3. Re-run each inspect command after fixing to see the compliant state.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `grep PermitEmptyPasswords /etc/ssh/sshd_config` |  |
| 2 | `sed -i 's/^PermitEmptyPasswords yes/PermitEmptyPasswords no/' /etc/ssh/sshd_config` |  |
| 3 | `awk -F: '($2 == "") {print $1}' /etc/shadow` |  |
| 4 | `submit opsview` |  |
| 5 | `passwd -l opsview` |  |
| 6 | `Remediation r1 → B` | Apply the baseline through configuration management (e.g., Ansible/Puppet/GPO) with scheduled compliance scans and change control |

**Remediation r1:** How do you keep hist-gw from drifting back to an insecure state?

Answer: **B. Apply the baseline through configuration management (e.g., Ansible/Puppet/GPO) with scheduled compliance scans and change control**

Secure baselines must be enforced and monitored continuously: configuration management re-applies the desired state and compliance scanning detects drift; changes go through change management.

</details>

**Debrief.** You remediated: Empty passwords allowed over SSH; Account with an empty password. Exam tie-ins: secure baselines, hardening, least privilege, configuration enforcement and drift detection.

---

## LAB-076

### Hardening: ci-runner07 vs Build Infrastructure Standard

- **Domain:** 3.0 Security Architecture
- **Difficulty:** Intermediate · ~20 min
- **Skills/tools:** hardening, baseline, least privilege, chmod, sed
- **Prompt:** `root@ci-runner07:~#`

**Scenario.** Litware Labs is onboarding ci-runner07 to the "Build Infrastructure Standard" baseline. The pre-audit scan reported 2 failure(s). Inspect each finding, fix it in place, and re-run the inspection to verify. Changes are pre-approved under the current change window.

**Topology**

```text
  Admins (mgmt VLAN) ──ssh──> ci-runner07
  Baseline: Build Infrastructure Standard
```

**Artifact: Pre-audit findings**

```text
[FAIL] Docker socket exposed to all users
[FAIL] Unneeded service listening
```

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Inspect: Docker socket exposed to all users. | Command |
| 2 | Submit the group that should be the only non-root group with socket access. | Submit |
| 3 | Fix: Docker socket exposed to all users. | Command |
| 4 | Inspect: Unneeded service listening. | Command |
| 5 | Submit the TCP port of the unauthenticated Docker API. | Submit |
| 6 | Fix: Unneeded service listening. | Command |
| 7 | Choose the sustainment control in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. Finding 1: inspect with "ls -l /var/run/docker.sock" and fix with "chmod 660 /var/run/docker.sock".
2. Finding 2: inspect with "ss -tlnp" and fix with "sed -i 's/ -H tcp:\/\/0.0.0.0:2375//' /lib/systemd/system/docker.service".
3. Re-run each inspect command after fixing to see the compliant state.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `ls -l /var/run/docker.sock` |  |
| 2 | `submit docker` |  |
| 3 | `chmod 660 /var/run/docker.sock` |  |
| 4 | `ss -tlnp` |  |
| 5 | `submit 2375` |  |
| 6 | `sed -i 's/ -H tcp:\/\/0.0.0.0:2375//' /lib/systemd/system/docker.service` |  |
| 7 | `Remediation r1 → C` | Apply the baseline through configuration management (e.g., Ansible/Puppet/GPO) with scheduled compliance scans and change control |

**Remediation r1:** How do you keep ci-runner07 from drifting back to an insecure state?

Answer: **C. Apply the baseline through configuration management (e.g., Ansible/Puppet/GPO) with scheduled compliance scans and change control**

Secure baselines must be enforced and monitored continuously: configuration management re-applies the desired state and compliance scanning detects drift; changes go through change management.

</details>

**Debrief.** You remediated: Docker socket exposed to all users; Unneeded service listening. Exam tie-ins: secure baselines, hardening, least privilege, configuration enforcement and drift detection.

---

## LAB-077

### Hardening: claims-db02 vs Database Server Baseline

- **Domain:** 3.0 Security Architecture
- **Difficulty:** Intermediate · ~20 min
- **Skills/tools:** hardening, baseline, least privilege, systemctl, auditctl
- **Prompt:** `root@claims-db02:~#`

**Scenario.** Proseware Insurance is onboarding claims-db02 to the "Database Server Baseline" baseline. The pre-audit scan reported 2 failure(s). Inspect each finding, fix it in place, and re-run the inspection to verify. Changes are pre-approved under the current change window.

**Topology**

```text
  Admins (mgmt VLAN) ──ssh──> claims-db02
  Baseline: Database Server Baseline
```

**Artifact: Pre-audit findings**

```text
[FAIL] Audit daemon disabled
[FAIL] No audit rule for /etc/passwd changes
```

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Inspect: Audit daemon disabled. | Command |
| 2 | Fix: Audit daemon disabled. | Command |
| 3 | Inspect: No audit rule for /etc/passwd changes. | Command |
| 4 | Fix: No audit rule for /etc/passwd changes. | Command |
| 5 | Choose the sustainment control in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. Finding 1: inspect with "systemctl is-enabled auditd" and fix with "systemctl enable --now auditd".
2. Finding 2: inspect with "auditctl -l" and fix with "auditctl -w /etc/passwd -p wa -k identity".
3. Re-run each inspect command after fixing to see the compliant state.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `systemctl is-enabled auditd` |  |
| 2 | `systemctl enable --now auditd` |  |
| 3 | `auditctl -l` |  |
| 4 | `auditctl -w /etc/passwd -p wa -k identity` |  |
| 5 | `Remediation r1 → D` | Apply the baseline through configuration management (e.g., Ansible/Puppet/GPO) with scheduled compliance scans and change control |

**Remediation r1:** How do you keep claims-db02 from drifting back to an insecure state?

Answer: **D. Apply the baseline through configuration management (e.g., Ansible/Puppet/GPO) with scheduled compliance scans and change control**

Secure baselines must be enforced and monitored continuously: configuration management re-applies the desired state and compliance scanning detects drift; changes go through change management.

</details>

**Debrief.** You remediated: Audit daemon disabled; No audit rule for /etc/passwd changes. Exam tie-ins: secure baselines, hardening, least privilege, configuration enforcement and drift detection.

---

## LAB-078

### Hardening: pos-hub01 vs PCI DSS 4.0 Req. 2

- **Domain:** 3.0 Security Architecture
- **Difficulty:** Incident Responder · ~20 min
- **Skills/tools:** hardening, baseline, least privilege, usermod, sed
- **Prompt:** `root@pos-hub01:~#`

**Scenario.** Woodgrove Retail is onboarding pos-hub01 to the "PCI DSS 4.0 Req. 2" baseline. The pre-audit scan reported 2 failure(s). Inspect each finding, fix it in place, and re-run the inspection to verify. Changes are pre-approved under the current change window.

**Topology**

```text
  Admins (mgmt VLAN) ──ssh──> pos-hub01
  Baseline: PCI DSS 4.0 Req. 2
```

**Artifact: Pre-audit findings**

```text
[FAIL] Default vendor account still active
[FAIL] Insecure umask
```

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Inspect: Default vendor account still active. | Command |
| 2 | Submit the default vendor account name. | Submit |
| 3 | Fix: Default vendor account still active. | Command |
| 4 | Inspect: Insecure umask. | Command |
| 5 | Fix: Insecure umask. | Command |
| 6 | Choose the sustainment control in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. Finding 1: inspect with "grep -E "^(pi|admin|vendor):" /etc/passwd" and fix with "usermod -L -s /usr/sbin/nologin vendor".
2. Finding 2: inspect with "grep -i umask /etc/login.defs" and fix with "sed -i 's/^UMASK.*/UMASK 027/' /etc/login.defs".
3. Re-run each inspect command after fixing to see the compliant state.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `grep -E "^(pi\|admin\|vendor):" /etc/passwd` |  |
| 2 | `submit vendor` |  |
| 3 | `usermod -L -s /usr/sbin/nologin vendor` |  |
| 4 | `grep -i umask /etc/login.defs` |  |
| 5 | `sed -i 's/^UMASK.*/UMASK 027/' /etc/login.defs` |  |
| 6 | `Remediation r1 → A` | Apply the baseline through configuration management (e.g., Ansible/Puppet/GPO) with scheduled compliance scans and change control |

**Remediation r1:** How do you keep pos-hub01 from drifting back to an insecure state?

Answer: **A. Apply the baseline through configuration management (e.g., Ansible/Puppet/GPO) with scheduled compliance scans and change control**

Secure baselines must be enforced and monitored continuously: configuration management re-applies the desired state and compliance scanning detects drift; changes go through change management.

</details>

**Debrief.** You remediated: Default vendor account still active; Insecure umask. Exam tie-ins: secure baselines, hardening, least privilege, configuration enforcement and drift detection.

---

## LAB-079

### Hardening: edi-gw vs Internet-Facing Host Standard

- **Domain:** 3.0 Security Architecture
- **Difficulty:** Incident Responder · ~24 min
- **Skills/tools:** hardening, baseline, least privilege, sysctl, sysctl, apt-get
- **Prompt:** `root@edi-gw:~#`

**Scenario.** Wide World Importers is onboarding edi-gw to the "Internet-Facing Host Standard" baseline. The pre-audit scan reported 3 failure(s). Inspect each finding, fix it in place, and re-run the inspection to verify. Changes are pre-approved under the current change window.

**Topology**

```text
  Admins (mgmt VLAN) ──ssh──> edi-gw
  Baseline: Internet-Facing Host Standard
```

**Artifact: Pre-audit findings**

```text
[FAIL] IPv4 forwarding enabled on a non-router
[FAIL] Source-routed packets accepted
[FAIL] Kernel not patched
```

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Inspect: IPv4 forwarding enabled on a non-router. | Command |
| 2 | Fix: IPv4 forwarding enabled on a non-router. | Command |
| 3 | Inspect: Source-routed packets accepted. | Command |
| 4 | Fix: Source-routed packets accepted. | Command |
| 5 | Inspect: Kernel not patched. | Command |
| 6 | Submit the running kernel version before patching. | Submit |
| 7 | Fix: Kernel not patched. | Command |
| 8 | Choose the sustainment control in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. Finding 1: inspect with "sysctl net.ipv4.ip_forward" and fix with "sysctl -w net.ipv4.ip_forward=0".
2. Finding 2: inspect with "sysctl net.ipv4.conf.all.accept_source_route" and fix with "sysctl -w net.ipv4.conf.all.accept_source_route=0".
3. Finding 3: inspect with "uname -r" and fix with "apt-get install --only-upgrade linux-image-generic".
4. Re-run each inspect command after fixing to see the compliant state.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `sysctl net.ipv4.ip_forward` |  |
| 2 | `sysctl -w net.ipv4.ip_forward=0` |  |
| 3 | `sysctl net.ipv4.conf.all.accept_source_route` |  |
| 4 | `sysctl -w net.ipv4.conf.all.accept_source_route=0` |  |
| 5 | `uname -r` |  |
| 6 | `submit 5.4.0-42-generic` |  |
| 7 | `apt-get install --only-upgrade linux-image-generic` |  |
| 8 | `Remediation r1 → B` | Apply the baseline through configuration management (e.g., Ansible/Puppet/GPO) with scheduled compliance scans and change control |

**Remediation r1:** How do you keep edi-gw from drifting back to an insecure state?

Answer: **B. Apply the baseline through configuration management (e.g., Ansible/Puppet/GPO) with scheduled compliance scans and change control**

Secure baselines must be enforced and monitored continuously: configuration management re-applies the desired state and compliance scanning detects drift; changes go through change management.

</details>

**Debrief.** You remediated: IPv4 forwarding enabled on a non-router; Source-routed packets accepted; Kernel not patched. Exam tie-ins: secure baselines, hardening, least privilege, configuration enforcement and drift detection.

---

## LAB-080

### Hardening: lims-web vs NIST 800-53 CM-7 Least Functionality

- **Domain:** 3.0 Security Architecture
- **Difficulty:** Incident Responder · ~20 min
- **Skills/tools:** hardening, baseline, least privilege, setenforce, dnf
- **Prompt:** `root@lims-web:~#`

**Scenario.** Trey Research is onboarding lims-web to the "NIST 800-53 CM-7 Least Functionality" baseline. The pre-audit scan reported 2 failure(s). Inspect each finding, fix it in place, and re-run the inspection to verify. Changes are pre-approved under the current change window.

**Topology**

```text
  Admins (mgmt VLAN) ──ssh──> lims-web
  Baseline: NIST 800-53 CM-7 Least Functionality
```

**Artifact: Pre-audit findings**

```text
[FAIL] SELinux in permissive mode
[FAIL] Unused compilers installed on a production host
```

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Inspect: SELinux in permissive mode. | Command |
| 2 | Submit the SELinux mode before your fix. | Submit |
| 3 | Fix: SELinux in permissive mode. | Command |
| 4 | Inspect: Unused compilers installed on a production host. | Command |
| 5 | Fix: Unused compilers installed on a production host. | Command |
| 6 | Choose the sustainment control in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. Finding 1: inspect with "getenforce" and fix with "setenforce 1".
2. Finding 2: inspect with "which gcc cc make" and fix with "dnf remove -y gcc make".
3. Re-run each inspect command after fixing to see the compliant state.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `getenforce` |  |
| 2 | `submit Permissive` |  |
| 3 | `setenforce 1` |  |
| 4 | `which gcc cc make` |  |
| 5 | `dnf remove -y gcc make` |  |
| 6 | `Remediation r1 → C` | Apply the baseline through configuration management (e.g., Ansible/Puppet/GPO) with scheduled compliance scans and change control |

**Remediation r1:** How do you keep lims-web from drifting back to an insecure state?

Answer: **C. Apply the baseline through configuration management (e.g., Ansible/Puppet/GPO) with scheduled compliance scans and change control**

Secure baselines must be enforced and monitored continuously: configuration management re-applies the desired state and compliance scanning detects drift; changes go through change management.

</details>

**Debrief.** You remediated: SELinux in permissive mode; Unused compilers installed on a production host. Exam tie-ins: secure baselines, hardening, least privilege, configuration enforcement and drift detection.

---

## LAB-081

### Firewall Build: Default-Deny for the Mail relay

- **Domain:** 3.0 Security Architecture
- **Difficulty:** Beginner · ~20 min
- **Skills/tools:** iptables, implicit deny, ACL, mail relay
- **Prompt:** `root@mail-gw01:~#`

**Scenario.** Northwind Health is deploying mail-gw01 as a mail relay. The host firewall is wide open (policy ACCEPT, no rules). Build a least-privilege ruleset: stateful return traffic, loopback, SSH from 10.0.99.0/24 only, and exactly the service ports in the policy below. Then flip the default policy to DROP without locking yourself out.

**Topology**

```text
  Mgmt VLAN 10.0.99.0/24 ──22──> mail-gw01
  any               ──tcp/25──> mail-gw01   (SMTP from anywhere)
  any               ──tcp/587──> mail-gw01   (mail submission from anywhere)
  10.40.0.0/16      ──tcp/993──> mail-gw01   (IMAPS from the clinic network)
```

**Artifact: Firewall policy**

```text
Inbound default: DENY
ALLOW tcp/25 from any  # SMTP from anywhere
ALLOW tcp/587 from any  # mail submission from anywhere
ALLOW tcp/993 from 10.40.0.0/16  # IMAPS from the clinic network
ALLOW tcp/22 from 10.0.99.0/24  # management
ALLOW lo, ESTABLISHED/RELATED
```

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | List the current INPUT chain with line numbers. | Command |
| 2 | Allow ESTABLISHED,RELATED return traffic. | Command |
| 3 | Allow loopback traffic. | Command |
| 4 | Allow SSH (tcp/22) only from the management subnet 10.0.99.0/24. | Command |
| 5 | Allow SMTP from anywhere (tcp/25). | Command |
| 6 | Allow mail submission from anywhere (tcp/587). | Command |
| 7 | Allow IMAPS from the clinic network (tcp/993 from 10.40.0.0/16). | Command |
| 8 | Set the INPUT default policy to DROP. | Command |
| 9 | Answer the design question in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. iptables -L INPUT -n --line-numbers  then  iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
2. Service rules look like: iptables -A INPUT -p <tcp|udp> [-s <cidr>] --dport <port> -j ACCEPT
3. Finish with: iptables -P INPUT DROP

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `iptables -L INPUT -n --line-numbers` |  |
| 2 | `iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT` |  |
| 3 | `iptables -A INPUT -i lo -j ACCEPT` |  |
| 4 | `iptables -A INPUT -p tcp -s 10.0.99.0/24 --dport 22 -j ACCEPT` |  |
| 5 | `iptables -A INPUT -p tcp --dport 25 -j ACCEPT` |  |
| 6 | `iptables -A INPUT -p tcp --dport 587 -j ACCEPT` |  |
| 7 | `iptables -A INPUT -p tcp -s 10.40.0.0/16 --dport 993 -j ACCEPT` |  |
| 8 | `iptables -P INPUT DROP` |  |
| 9 | `iptables -S INPUT` |  |
| 10 | `Remediation r1 → A` | So replies to connections the host initiated (and your existing SSH session) are not dropped by the new default policy |

**Remediation r1:** Why add ESTABLISHED,RELATED before switching the policy to DROP?

Answer: **A. So replies to connections the host initiated (and your existing SSH session) are not dropped by the new default policy**

Stateful filtering tracks connections; allowing ESTABLISHED,RELATED keeps return traffic flowing so you only need explicit rules for new inbound connections.

</details>

**Debrief.** You built a stateful, default-deny host firewall for a mail relay. Exam tie-ins: implicit deny, ACL ordering, stateful inspection, secure management access, and port/protocol knowledge (tcp/25, tcp/587, tcp/993).

---

## LAB-082

### Firewall Build: Default-Deny for the Internal DNS resolver

- **Domain:** 3.0 Security Architecture
- **Difficulty:** Beginner · ~18 min
- **Skills/tools:** iptables, implicit deny, ACL, internal DNS resolver
- **Prompt:** `root@dns-int01:~#`

**Scenario.** Contoso Logistics is deploying dns-int01 as a internal DNS resolver. The host firewall is wide open (policy ACCEPT, no rules). Build a least-privilege ruleset: stateful return traffic, loopback, SSH from 10.0.99.0/24 only, and exactly the service ports in the policy below. Then flip the default policy to DROP without locking yourself out.

**Topology**

```text
  Mgmt VLAN 10.0.99.0/24 ──22──> dns-int01
  10.22.0.0/16      ──udp/53──> dns-int01   (DNS queries (UDP) from internal)
  10.22.0.0/16      ──tcp/53──> dns-int01   (DNS over TCP from internal)
```

**Artifact: Firewall policy**

```text
Inbound default: DENY
ALLOW udp/53 from 10.22.0.0/16  # DNS queries (UDP) from internal
ALLOW tcp/53 from 10.22.0.0/16  # DNS over TCP from internal
ALLOW tcp/22 from 10.0.99.0/24  # management
ALLOW lo, ESTABLISHED/RELATED
```

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | List the current INPUT chain with line numbers. | Command |
| 2 | Allow ESTABLISHED,RELATED return traffic. | Command |
| 3 | Allow loopback traffic. | Command |
| 4 | Allow SSH (tcp/22) only from the management subnet 10.0.99.0/24. | Command |
| 5 | Allow DNS queries (UDP) from internal (udp/53 from 10.22.0.0/16). | Command |
| 6 | Allow DNS over TCP from internal (tcp/53 from 10.22.0.0/16). | Command |
| 7 | Set the INPUT default policy to DROP. | Command |
| 8 | Answer the design question in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. iptables -L INPUT -n --line-numbers  then  iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
2. Service rules look like: iptables -A INPUT -p <tcp|udp> [-s <cidr>] --dport <port> -j ACCEPT
3. Finish with: iptables -P INPUT DROP

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `iptables -L INPUT -n --line-numbers` |  |
| 2 | `iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT` |  |
| 3 | `iptables -A INPUT -i lo -j ACCEPT` |  |
| 4 | `iptables -A INPUT -p tcp -s 10.0.99.0/24 --dport 22 -j ACCEPT` |  |
| 5 | `iptables -A INPUT -p udp -s 10.22.0.0/16 --dport 53 -j ACCEPT` |  |
| 6 | `iptables -A INPUT -p tcp -s 10.22.0.0/16 --dport 53 -j ACCEPT` |  |
| 7 | `iptables -P INPUT DROP` |  |
| 8 | `iptables -S INPUT` |  |
| 9 | `Remediation r1 → B` | Implicit deny: anything not explicitly allowed is blocked |

**Remediation r1:** What does a default policy of DROP implement?

Answer: **B. Implicit deny: anything not explicitly allowed is blocked**

Implicit deny is the baseline for least-privilege network access; only enumerated services are reachable.

</details>

**Debrief.** You built a stateful, default-deny host firewall for a internal DNS resolver. Exam tie-ins: implicit deny, ACL ordering, stateful inspection, secure management access, and port/protocol knowledge (udp/53, tcp/53).

---

## LAB-083

### Firewall Build: Default-Deny for the PostgreSQL database

- **Domain:** 3.0 Security Architecture
- **Difficulty:** Beginner · ~16 min
- **Skills/tools:** iptables, implicit deny, ACL, PostgreSQL database
- **Prompt:** `root@core-db01:~#`

**Scenario.** Fabrikam Bank is deploying core-db01 as a PostgreSQL database. The host firewall is wide open (policy ACCEPT, no rules). Build a least-privilege ruleset: stateful return traffic, loopback, SSH from 10.0.99.0/24 only, and exactly the service ports in the policy below. Then flip the default policy to DROP without locking yourself out.

**Topology**

```text
  Mgmt VLAN 10.0.99.0/24 ──22──> core-db01
  10.50.20.0/24     ──tcp/5432──> core-db01   (PostgreSQL from the app tier only)
```

**Artifact: Firewall policy**

```text
Inbound default: DENY
ALLOW tcp/5432 from 10.50.20.0/24  # PostgreSQL from the app tier only
ALLOW tcp/22 from 10.0.99.0/24  # management
ALLOW lo, ESTABLISHED/RELATED
```

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | List the current INPUT chain with line numbers. | Command |
| 2 | Allow ESTABLISHED,RELATED return traffic. | Command |
| 3 | Allow loopback traffic. | Command |
| 4 | Allow SSH (tcp/22) only from the management subnet 10.0.99.0/24. | Command |
| 5 | Allow PostgreSQL from the app tier only (tcp/5432 from 10.50.20.0/24). | Command |
| 6 | Set the INPUT default policy to DROP. | Command |
| 7 | Answer the design question in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. iptables -L INPUT -n --line-numbers  then  iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
2. Service rules look like: iptables -A INPUT -p <tcp|udp> [-s <cidr>] --dport <port> -j ACCEPT
3. Finish with: iptables -P INPUT DROP

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `iptables -L INPUT -n --line-numbers` |  |
| 2 | `iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT` |  |
| 3 | `iptables -A INPUT -i lo -j ACCEPT` |  |
| 4 | `iptables -A INPUT -p tcp -s 10.0.99.0/24 --dport 22 -j ACCEPT` |  |
| 5 | `iptables -A INPUT -p tcp -s 10.50.20.0/24 --dport 5432 -j ACCEPT` |  |
| 6 | `iptables -P INPUT DROP` |  |
| 7 | `iptables -S INPUT` |  |
| 8 | `Remediation r1 → C` | It shrinks the attack surface: management planes should only be reachable from a dedicated, monitored management network |

**Remediation r1:** Why restrict SSH to 10.0.99.0/24 instead of allowing it from anywhere?

Answer: **C. It shrinks the attack surface: management planes should only be reachable from a dedicated, monitored management network**

Encryption does not prevent brute force or exploitation of the daemon. Isolating management access is a core secure-architecture control.

</details>

**Debrief.** You built a stateful, default-deny host firewall for a PostgreSQL database. Exam tie-ins: implicit deny, ACL ordering, stateful inspection, secure management access, and port/protocol knowledge (tcp/5432).

---

## LAB-084

### Firewall Build: Default-Deny for the Public web server

- **Domain:** 3.0 Security Architecture
- **Difficulty:** Intermediate · ~18 min
- **Skills/tools:** iptables, implicit deny, ACL, public web server
- **Prompt:** `root@shop-web01:~#`

**Scenario.** Tailspin Toys is deploying shop-web01 as a public web server. The host firewall is wide open (policy ACCEPT, no rules). Build a least-privilege ruleset: stateful return traffic, loopback, SSH from 10.0.99.0/24 only, and exactly the service ports in the policy below. Then flip the default policy to DROP without locking yourself out.

**Topology**

```text
  Mgmt VLAN 10.0.99.0/24 ──22──> shop-web01
  any               ──tcp/443──> shop-web01   (HTTPS from anywhere)
  any               ──tcp/80──> shop-web01   (HTTP (redirect to HTTPS) from anywhere)
```

**Artifact: Firewall policy**

```text
Inbound default: DENY
ALLOW tcp/443 from any  # HTTPS from anywhere
ALLOW tcp/80 from any  # HTTP (redirect to HTTPS) from anywhere
ALLOW tcp/22 from 10.0.99.0/24  # management
ALLOW lo, ESTABLISHED/RELATED
```

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | List the current INPUT chain with line numbers. | Command |
| 2 | Allow ESTABLISHED,RELATED return traffic. | Command |
| 3 | Allow loopback traffic. | Command |
| 4 | Allow SSH (tcp/22) only from the management subnet 10.0.99.0/24. | Command |
| 5 | Allow HTTPS from anywhere (tcp/443). | Command |
| 6 | Allow HTTP (redirect to HTTPS) from anywhere (tcp/80). | Command |
| 7 | Set the INPUT default policy to DROP. | Command |
| 8 | Answer the design question in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. iptables -L INPUT -n --line-numbers  then  iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
2. Service rules look like: iptables -A INPUT -p <tcp|udp> [-s <cidr>] --dport <port> -j ACCEPT
3. Finish with: iptables -P INPUT DROP

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `iptables -L INPUT -n --line-numbers` |  |
| 2 | `iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT` |  |
| 3 | `iptables -A INPUT -i lo -j ACCEPT` |  |
| 4 | `iptables -A INPUT -p tcp -s 10.0.99.0/24 --dport 22 -j ACCEPT` |  |
| 5 | `iptables -A INPUT -p tcp --dport 443 -j ACCEPT` |  |
| 6 | `iptables -A INPUT -p tcp --dport 80 -j ACCEPT` |  |
| 7 | `iptables -P INPUT DROP` |  |
| 8 | `iptables -S INPUT` |  |
| 9 | `Remediation r1 → D` | So replies to connections the host initiated (and your existing SSH session) are not dropped by the new default policy |

**Remediation r1:** Why add ESTABLISHED,RELATED before switching the policy to DROP?

Answer: **D. So replies to connections the host initiated (and your existing SSH session) are not dropped by the new default policy**

Stateful filtering tracks connections; allowing ESTABLISHED,RELATED keeps return traffic flowing so you only need explicit rules for new inbound connections.

</details>

**Debrief.** You built a stateful, default-deny host firewall for a public web server. Exam tie-ins: implicit deny, ACL ordering, stateful inspection, secure management access, and port/protocol knowledge (tcp/443, tcp/80).

---

## LAB-085

### Firewall Build: Default-Deny for the WireGuard VPN gateway

- **Domain:** 3.0 Security Architecture
- **Difficulty:** Intermediate · ~16 min
- **Skills/tools:** iptables, implicit deny, ACL, WireGuard VPN gateway
- **Prompt:** `root@vpn-edge01:~#`

**Scenario.** Adatum Energy is deploying vpn-edge01 as a WireGuard VPN gateway. The host firewall is wide open (policy ACCEPT, no rules). Build a least-privilege ruleset: stateful return traffic, loopback, SSH from 10.0.99.0/24 only, and exactly the service ports in the policy below. Then flip the default policy to DROP without locking yourself out.

**Topology**

```text
  Mgmt VLAN 10.0.99.0/24 ──22──> vpn-edge01
  any               ──udp/51820──> vpn-edge01   (WireGuard from anywhere)
```

**Artifact: Firewall policy**

```text
Inbound default: DENY
ALLOW udp/51820 from any  # WireGuard from anywhere
ALLOW tcp/22 from 10.0.99.0/24  # management
ALLOW lo, ESTABLISHED/RELATED
```

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | List the current INPUT chain with line numbers. | Command |
| 2 | Allow ESTABLISHED,RELATED return traffic. | Command |
| 3 | Allow loopback traffic. | Command |
| 4 | Allow SSH (tcp/22) only from the management subnet 10.0.99.0/24. | Command |
| 5 | Allow WireGuard from anywhere (udp/51820). | Command |
| 6 | Set the INPUT default policy to DROP. | Command |
| 7 | Answer the design question in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. iptables -L INPUT -n --line-numbers  then  iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
2. Service rules look like: iptables -A INPUT -p <tcp|udp> [-s <cidr>] --dport <port> -j ACCEPT
3. Finish with: iptables -P INPUT DROP

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `iptables -L INPUT -n --line-numbers` |  |
| 2 | `iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT` |  |
| 3 | `iptables -A INPUT -i lo -j ACCEPT` |  |
| 4 | `iptables -A INPUT -p tcp -s 10.0.99.0/24 --dport 22 -j ACCEPT` |  |
| 5 | `iptables -A INPUT -p udp --dport 51820 -j ACCEPT` |  |
| 6 | `iptables -P INPUT DROP` |  |
| 7 | `iptables -S INPUT` |  |
| 8 | `Remediation r1 → A` | Implicit deny: anything not explicitly allowed is blocked |

**Remediation r1:** What does a default policy of DROP implement?

Answer: **A. Implicit deny: anything not explicitly allowed is blocked**

Implicit deny is the baseline for least-privilege network access; only enumerated services are reachable.

</details>

**Debrief.** You built a stateful, default-deny host firewall for a WireGuard VPN gateway. Exam tie-ins: implicit deny, ACL ordering, stateful inspection, secure management access, and port/protocol knowledge (udp/51820).

---

## LAB-086

### Firewall Build: Default-Deny for the Domain controller

- **Domain:** 3.0 Security Architecture
- **Difficulty:** Intermediate · ~20 min
- **Skills/tools:** iptables, implicit deny, ACL, domain controller
- **Prompt:** `root@dc01:~#`

**Scenario.** Litware Labs is deploying dc01 as a domain controller. The host firewall is wide open (policy ACCEPT, no rules). Build a least-privilege ruleset: stateful return traffic, loopback, SSH from 10.0.99.0/24 only, and exactly the service ports in the policy below. Then flip the default policy to DROP without locking yourself out.

**Topology**

```text
  Mgmt VLAN 10.0.99.0/24 ──22──> dc01
  10.70.0.0/16      ──tcp/88──> dc01   (Kerberos)
  10.70.0.0/16      ──tcp/636──> dc01   (LDAPS)
  10.70.0.0/16      ──udp/53──> dc01   (DNS)
```

**Artifact: Firewall policy**

```text
Inbound default: DENY
ALLOW tcp/88 from 10.70.0.0/16  # Kerberos
ALLOW tcp/636 from 10.70.0.0/16  # LDAPS
ALLOW udp/53 from 10.70.0.0/16  # DNS
ALLOW tcp/22 from 10.0.99.0/24  # management
ALLOW lo, ESTABLISHED/RELATED
```

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | List the current INPUT chain with line numbers. | Command |
| 2 | Allow ESTABLISHED,RELATED return traffic. | Command |
| 3 | Allow loopback traffic. | Command |
| 4 | Allow SSH (tcp/22) only from the management subnet 10.0.99.0/24. | Command |
| 5 | Allow Kerberos (tcp/88 from 10.70.0.0/16). | Command |
| 6 | Allow LDAPS (tcp/636 from 10.70.0.0/16). | Command |
| 7 | Allow DNS (udp/53 from 10.70.0.0/16). | Command |
| 8 | Set the INPUT default policy to DROP. | Command |
| 9 | Answer the design question in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. iptables -L INPUT -n --line-numbers  then  iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
2. Service rules look like: iptables -A INPUT -p <tcp|udp> [-s <cidr>] --dport <port> -j ACCEPT
3. Finish with: iptables -P INPUT DROP

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `iptables -L INPUT -n --line-numbers` |  |
| 2 | `iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT` |  |
| 3 | `iptables -A INPUT -i lo -j ACCEPT` |  |
| 4 | `iptables -A INPUT -p tcp -s 10.0.99.0/24 --dport 22 -j ACCEPT` |  |
| 5 | `iptables -A INPUT -p tcp -s 10.70.0.0/16 --dport 88 -j ACCEPT` |  |
| 6 | `iptables -A INPUT -p tcp -s 10.70.0.0/16 --dport 636 -j ACCEPT` |  |
| 7 | `iptables -A INPUT -p udp -s 10.70.0.0/16 --dport 53 -j ACCEPT` |  |
| 8 | `iptables -P INPUT DROP` |  |
| 9 | `iptables -S INPUT` |  |
| 10 | `Remediation r1 → B` | It shrinks the attack surface: management planes should only be reachable from a dedicated, monitored management network |

**Remediation r1:** Why restrict SSH to 10.0.99.0/24 instead of allowing it from anywhere?

Answer: **B. It shrinks the attack surface: management planes should only be reachable from a dedicated, monitored management network**

Encryption does not prevent brute force or exploitation of the daemon. Isolating management access is a core secure-architecture control.

</details>

**Debrief.** You built a stateful, default-deny host firewall for a domain controller. Exam tie-ins: implicit deny, ACL ordering, stateful inspection, secure management access, and port/protocol knowledge (tcp/88, tcp/636, udp/53).

---

## LAB-087

### Firewall Build: Default-Deny for the Central log collector

- **Domain:** 3.0 Security Architecture
- **Difficulty:** Intermediate · ~18 min
- **Skills/tools:** iptables, implicit deny, ACL, central log collector
- **Prompt:** `root@syslog01:~#`

**Scenario.** Proseware Insurance is deploying syslog01 as a central log collector. The host firewall is wide open (policy ACCEPT, no rules). Build a least-privilege ruleset: stateful return traffic, loopback, SSH from 10.0.99.0/24 only, and exactly the service ports in the policy below. Then flip the default policy to DROP without locking yourself out.

**Topology**

```text
  Mgmt VLAN 10.0.99.0/24 ──22──> syslog01
  192.168.50.0/24   ──udp/514──> syslog01   (syslog from server VLAN)
  192.168.50.0/24   ──tcp/6514──> syslog01   (syslog over TLS)
```

**Artifact: Firewall policy**

```text
Inbound default: DENY
ALLOW udp/514 from 192.168.50.0/24  # syslog from server VLAN
ALLOW tcp/6514 from 192.168.50.0/24  # syslog over TLS
ALLOW tcp/22 from 10.0.99.0/24  # management
ALLOW lo, ESTABLISHED/RELATED
```

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | List the current INPUT chain with line numbers. | Command |
| 2 | Allow ESTABLISHED,RELATED return traffic. | Command |
| 3 | Allow loopback traffic. | Command |
| 4 | Allow SSH (tcp/22) only from the management subnet 10.0.99.0/24. | Command |
| 5 | Allow syslog from server VLAN (udp/514 from 192.168.50.0/24). | Command |
| 6 | Allow syslog over TLS (tcp/6514 from 192.168.50.0/24). | Command |
| 7 | Set the INPUT default policy to DROP. | Command |
| 8 | Answer the design question in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. iptables -L INPUT -n --line-numbers  then  iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
2. Service rules look like: iptables -A INPUT -p <tcp|udp> [-s <cidr>] --dport <port> -j ACCEPT
3. Finish with: iptables -P INPUT DROP

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `iptables -L INPUT -n --line-numbers` |  |
| 2 | `iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT` |  |
| 3 | `iptables -A INPUT -i lo -j ACCEPT` |  |
| 4 | `iptables -A INPUT -p tcp -s 10.0.99.0/24 --dport 22 -j ACCEPT` |  |
| 5 | `iptables -A INPUT -p udp -s 192.168.50.0/24 --dport 514 -j ACCEPT` |  |
| 6 | `iptables -A INPUT -p tcp -s 192.168.50.0/24 --dport 6514 -j ACCEPT` |  |
| 7 | `iptables -P INPUT DROP` |  |
| 8 | `iptables -S INPUT` |  |
| 9 | `Remediation r1 → C` | So replies to connections the host initiated (and your existing SSH session) are not dropped by the new default policy |

**Remediation r1:** Why add ESTABLISHED,RELATED before switching the policy to DROP?

Answer: **C. So replies to connections the host initiated (and your existing SSH session) are not dropped by the new default policy**

Stateful filtering tracks connections; allowing ESTABLISHED,RELATED keeps return traffic flowing so you only need explicit rules for new inbound connections.

</details>

**Debrief.** You built a stateful, default-deny host firewall for a central log collector. Exam tie-ins: implicit deny, ACL ordering, stateful inspection, secure management access, and port/protocol knowledge (udp/514, tcp/6514).

---

## LAB-088

### Firewall Build: Default-Deny for the Internal NTP server

- **Domain:** 3.0 Security Architecture
- **Difficulty:** Incident Responder · ~16 min
- **Skills/tools:** iptables, implicit deny, ACL, internal NTP server
- **Prompt:** `root@ntp01:~#`

**Scenario.** Woodgrove Retail is deploying ntp01 as a internal NTP server. The host firewall is wide open (policy ACCEPT, no rules). Build a least-privilege ruleset: stateful return traffic, loopback, SSH from 10.0.99.0/24 only, and exactly the service ports in the policy below. Then flip the default policy to DROP without locking yourself out.

**Topology**

```text
  Mgmt VLAN 10.0.99.0/24 ──22──> ntp01
  10.31.0.0/16      ──udp/123──> ntp01   (NTP from stores)
```

**Artifact: Firewall policy**

```text
Inbound default: DENY
ALLOW udp/123 from 10.31.0.0/16  # NTP from stores
ALLOW tcp/22 from 10.0.99.0/24  # management
ALLOW lo, ESTABLISHED/RELATED
LOG all packets reaching the end of INPUT
```

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | List the current INPUT chain with line numbers. | Command |
| 2 | Allow ESTABLISHED,RELATED return traffic. | Command |
| 3 | Allow loopback traffic. | Command |
| 4 | Allow SSH (tcp/22) only from the management subnet 10.0.99.0/24. | Command |
| 5 | Allow NTP from stores (udp/123 from 10.31.0.0/16). | Command |
| 6 | Set the INPUT default policy to DROP. | Command |
| 7 | Log anything that is about to be dropped (append a LOG rule at the end of INPUT). | Command |
| 8 | Answer the design question in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. iptables -L INPUT -n --line-numbers  then  iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
2. Service rules look like: iptables -A INPUT -p <tcp|udp> [-s <cidr>] --dport <port> -j ACCEPT
3. Finish with: iptables -P INPUT DROP (add iptables -A INPUT -j LOG first)

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `iptables -L INPUT -n --line-numbers` |  |
| 2 | `iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT` |  |
| 3 | `iptables -A INPUT -i lo -j ACCEPT` |  |
| 4 | `iptables -A INPUT -p tcp -s 10.0.99.0/24 --dport 22 -j ACCEPT` |  |
| 5 | `iptables -A INPUT -p udp -s 10.31.0.0/16 --dport 123 -j ACCEPT` |  |
| 6 | `iptables -A INPUT -j LOG` |  |
| 7 | `iptables -P INPUT DROP` |  |
| 8 | `iptables -S INPUT` |  |
| 9 | `Remediation r1 → D` | Implicit deny: anything not explicitly allowed is blocked |

**Remediation r1:** What does a default policy of DROP implement?

Answer: **D. Implicit deny: anything not explicitly allowed is blocked**

Implicit deny is the baseline for least-privilege network access; only enumerated services are reachable.

</details>

**Debrief.** You built a stateful, default-deny host firewall for a internal NTP server. Exam tie-ins: implicit deny, ACL ordering, stateful inspection, secure management access, and port/protocol knowledge (udp/123).

---

## LAB-089

### Firewall Build: Default-Deny for the SMB file server

- **Domain:** 3.0 Security Architecture
- **Difficulty:** Incident Responder · ~16 min
- **Skills/tools:** iptables, implicit deny, ACL, SMB file server
- **Prompt:** `root@files01:~#`

**Scenario.** Wide World Importers is deploying files01 as a SMB file server. The host firewall is wide open (policy ACCEPT, no rules). Build a least-privilege ruleset: stateful return traffic, loopback, SSH from 10.0.99.0/24 only, and exactly the service ports in the policy below. Then flip the default policy to DROP without locking yourself out.

**Topology**

```text
  Mgmt VLAN 10.0.99.0/24 ──22──> files01
  10.90.10.0/24     ──tcp/445──> files01   (SMB from the office VLAN only)
```

**Artifact: Firewall policy**

```text
Inbound default: DENY
ALLOW tcp/445 from 10.90.10.0/24  # SMB from the office VLAN only
ALLOW tcp/22 from 10.0.99.0/24  # management
ALLOW lo, ESTABLISHED/RELATED
LOG all packets reaching the end of INPUT
```

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | List the current INPUT chain with line numbers. | Command |
| 2 | Allow ESTABLISHED,RELATED return traffic. | Command |
| 3 | Allow loopback traffic. | Command |
| 4 | Allow SSH (tcp/22) only from the management subnet 10.0.99.0/24. | Command |
| 5 | Allow SMB from the office VLAN only (tcp/445 from 10.90.10.0/24). | Command |
| 6 | Set the INPUT default policy to DROP. | Command |
| 7 | Log anything that is about to be dropped (append a LOG rule at the end of INPUT). | Command |
| 8 | Answer the design question in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. iptables -L INPUT -n --line-numbers  then  iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
2. Service rules look like: iptables -A INPUT -p <tcp|udp> [-s <cidr>] --dport <port> -j ACCEPT
3. Finish with: iptables -P INPUT DROP (add iptables -A INPUT -j LOG first)

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `iptables -L INPUT -n --line-numbers` |  |
| 2 | `iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT` |  |
| 3 | `iptables -A INPUT -i lo -j ACCEPT` |  |
| 4 | `iptables -A INPUT -p tcp -s 10.0.99.0/24 --dport 22 -j ACCEPT` |  |
| 5 | `iptables -A INPUT -p tcp -s 10.90.10.0/24 --dport 445 -j ACCEPT` |  |
| 6 | `iptables -A INPUT -j LOG` |  |
| 7 | `iptables -P INPUT DROP` |  |
| 8 | `iptables -S INPUT` |  |
| 9 | `Remediation r1 → A` | It shrinks the attack surface: management planes should only be reachable from a dedicated, monitored management network |

**Remediation r1:** Why restrict SSH to 10.0.99.0/24 instead of allowing it from anywhere?

Answer: **A. It shrinks the attack surface: management planes should only be reachable from a dedicated, monitored management network**

Encryption does not prevent brute force or exploitation of the daemon. Isolating management access is a core secure-architecture control.

</details>

**Debrief.** You built a stateful, default-deny host firewall for a SMB file server. Exam tie-ins: implicit deny, ACL ordering, stateful inspection, secure management access, and port/protocol knowledge (tcp/445).

---

## LAB-090

### Firewall Build: Default-Deny for the Monitored appliance (SNMPv3)

- **Domain:** 3.0 Security Architecture
- **Difficulty:** Incident Responder · ~16 min
- **Skills/tools:** iptables, implicit deny, ACL, monitored appliance (SNMPv3)
- **Prompt:** `root@nms-target07:~#`

**Scenario.** Trey Research is deploying nms-target07 as a monitored appliance (SNMPv3). The host firewall is wide open (policy ACCEPT, no rules). Build a least-privilege ruleset: stateful return traffic, loopback, SSH from 10.0.99.0/24 only, and exactly the service ports in the policy below. Then flip the default policy to DROP without locking yourself out.

**Topology**

```text
  Mgmt VLAN 10.0.99.0/24 ──22──> nms-target07
  10.55.99.10/32    ──udp/161──> nms-target07   (SNMPv3 from the NMS only)
```

**Artifact: Firewall policy**

```text
Inbound default: DENY
ALLOW udp/161 from 10.55.99.10/32  # SNMPv3 from the NMS only
ALLOW tcp/22 from 10.0.99.0/24  # management
ALLOW lo, ESTABLISHED/RELATED
LOG all packets reaching the end of INPUT
```

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | List the current INPUT chain with line numbers. | Command |
| 2 | Allow ESTABLISHED,RELATED return traffic. | Command |
| 3 | Allow loopback traffic. | Command |
| 4 | Allow SSH (tcp/22) only from the management subnet 10.0.99.0/24. | Command |
| 5 | Allow SNMPv3 from the NMS only (udp/161 from 10.55.99.10/32). | Command |
| 6 | Set the INPUT default policy to DROP. | Command |
| 7 | Log anything that is about to be dropped (append a LOG rule at the end of INPUT). | Command |
| 8 | Answer the design question in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. iptables -L INPUT -n --line-numbers  then  iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
2. Service rules look like: iptables -A INPUT -p <tcp|udp> [-s <cidr>] --dport <port> -j ACCEPT
3. Finish with: iptables -P INPUT DROP (add iptables -A INPUT -j LOG first)

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `iptables -L INPUT -n --line-numbers` |  |
| 2 | `iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT` |  |
| 3 | `iptables -A INPUT -i lo -j ACCEPT` |  |
| 4 | `iptables -A INPUT -p tcp -s 10.0.99.0/24 --dport 22 -j ACCEPT` |  |
| 5 | `iptables -A INPUT -p udp -s 10.55.99.10/32 --dport 161 -j ACCEPT` |  |
| 6 | `iptables -A INPUT -j LOG` |  |
| 7 | `iptables -P INPUT DROP` |  |
| 8 | `iptables -S INPUT` |  |
| 9 | `Remediation r1 → B` | So replies to connections the host initiated (and your existing SSH session) are not dropped by the new default policy |

**Remediation r1:** Why add ESTABLISHED,RELATED before switching the policy to DROP?

Answer: **B. So replies to connections the host initiated (and your existing SSH session) are not dropped by the new default policy**

Stateful filtering tracks connections; allowing ESTABLISHED,RELATED keeps return traffic flowing so you only need explicit rules for new inbound connections.

</details>

**Debrief.** You built a stateful, default-deny host firewall for a monitored appliance (SNMPv3). Exam tie-ins: implicit deny, ACL ordering, stateful inspection, secure management access, and port/protocol knowledge (udp/161).

---

## LAB-091

### Cloud Review: Public S3 Bucket with Patient Exports

- **Domain:** 3.0 Security Architecture
- **Difficulty:** Beginner · ~12 min
- **Skills/tools:** aws cli, cloud, shared responsibility, CSPM
- **Prompt:** `analyst@cloudshell:~$`

**Scenario.** Northwind Health's cloud security posture tool raised a high-severity finding: "Public S3 Bucket with Patient Exports". You are signed in with the SecurityAudit role plus a break-glass remediation permission. Confirm the finding with the AWS CLI, capture the evidence, remediate it and verify.

**Topology**

```text
  analyst ──AWS CLI (role/SecurityAudit)──> AWS account 111122223333 (prod)
  Finding source: CSPM rule  →  ticket SEC-7100
```

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Inspect the resource with: aws s3api get-bucket-policy … | Command |
| 2 | Submit the Principal value that makes the bucket public. | Submit |
| 3 | Remediate the misconfiguration with the AWS CLI. | Command |
| 4 | Choose the preventive control in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. Start with: aws s3api get-bucket-policy --bucket nw-exports-prod
2. Answer: *
3. Fix with: aws s3api put-public-access-block --bucket nw-exports-prod --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `aws sts get-caller-identity` |  |
| 2 | `aws s3api get-bucket-policy --bucket nw-exports-prod` |  |
| 3 | `submit *` |  |
| 4 | `aws s3api put-public-access-block --bucket nw-exports-prod --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true` |  |
| 5 | `aws s3api get-public-access-block --bucket nw-exports-prod` |  |
| 6 | `Remediation r1 → C` | Enable account-level S3 Block Public Access, share data via pre-signed URLs, and add a CSPM rule to alert on public buckets |

**Remediation r1:** Which approach BEST prevents this misconfiguration across all accounts?

Answer: **C. Enable account-level S3 Block Public Access, share data via pre-signed URLs, and add a CSPM rule to alert on public buckets**

Under the shared responsibility model the customer owns configuration. Preventive guardrails (SCPs/policies-as-code), secure defaults and continuous CSPM detection scale; provider-side fixes do not cover customer settings.

</details>

**Debrief.** Finding remediated: Public S3 Bucket with Patient Exports. Exam tie-ins: shared responsibility, cloud misconfiguration as a top breach cause, least privilege IAM, encryption at rest, logging (CloudTrail), and CSPM/IaC guardrails.

---

## LAB-092

### Cloud Review: SSH Open to the Internet in a Security Group

- **Domain:** 3.0 Security Architecture
- **Difficulty:** Beginner · ~15 min
- **Skills/tools:** aws cli, cloud, shared responsibility, CSPM
- **Prompt:** `analyst@cloudshell:~$`

**Scenario.** Contoso Logistics's cloud security posture tool raised a high-severity finding: "SSH Open to the Internet in a Security Group". You are signed in with the SecurityAudit role plus a break-glass remediation permission. Confirm the finding with the AWS CLI, capture the evidence, remediate it and verify.

**Topology**

```text
  analyst ──AWS CLI (role/SecurityAudit)──> AWS account 111122223333 (prod)
  Finding source: CSPM rule  →  ticket SEC-7101
```

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Inspect the resource with: aws ec2 describe-security-groups … | Command |
| 2 | Submit the CIDR that exposes SSH to everyone. | Submit |
| 3 | Remediate the misconfiguration with the AWS CLI. | Command |
| 4 | Choose the preventive control in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. Start with: aws ec2 describe-security-groups --group-ids sg-0a12b34c
2. Answer: 0.0.0.0/0
3. Fix with: aws ec2 revoke-security-group-ingress --group-id sg-0a12b34c --protocol tcp --port 22 --cidr 0.0.0.0/0

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `aws sts get-caller-identity` |  |
| 2 | `aws ec2 describe-security-groups --group-ids sg-0a12b34c` |  |
| 3 | `submit 0.0.0.0/0` |  |
| 4 | `aws ec2 revoke-security-group-ingress --group-id sg-0a12b34c --protocol tcp --port 22 --cidr 0.0.0.0/0` |  |
| 5 | `aws ec2 describe-security-groups --group-ids sg-0a12b34c` |  |
| 6 | `Remediation r1 → D` | Remove the rule and use SSM Session Manager or a bastion with MFA instead of exposing SSH |

**Remediation r1:** Which approach BEST prevents this misconfiguration across all accounts?

Answer: **D. Remove the rule and use SSM Session Manager or a bastion with MFA instead of exposing SSH**

Under the shared responsibility model the customer owns configuration. Preventive guardrails (SCPs/policies-as-code), secure defaults and continuous CSPM detection scale; provider-side fixes do not cover customer settings.

</details>

**Debrief.** Finding remediated: SSH Open to the Internet in a Security Group. Exam tie-ins: shared responsibility, cloud misconfiguration as a top breach cause, least privilege IAM, encryption at rest, logging (CloudTrail), and CSPM/IaC guardrails.

---

## LAB-093

### Cloud Review: Root Account Without MFA

- **Domain:** 3.0 Security Architecture
- **Difficulty:** Beginner · ~18 min
- **Skills/tools:** aws cli, cloud, shared responsibility, CSPM
- **Prompt:** `analyst@cloudshell:~$`

**Scenario.** Fabrikam Bank's cloud security posture tool raised a high-severity finding: "Root Account Without MFA". You are signed in with the SecurityAudit role plus a break-glass remediation permission. Confirm the finding with the AWS CLI, capture the evidence, remediate it and verify.

**Topology**

```text
  analyst ──AWS CLI (role/SecurityAudit)──> AWS account 111122223333 (prod)
  Finding source: CSPM rule  →  ticket SEC-7102
```

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Inspect the resource with: aws iam get-account-summary … | Command |
| 2 | Submit the value of AccountAccessKeysPresent (root access keys present). | Submit |
| 3 | Remediate the misconfiguration with the AWS CLI. | Command |
| 4 | Choose the preventive control in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. Start with: aws iam get-account-summary
2. Answer: 1
3. Fix with: aws iam delete-access-key --access-key-id AKIAROOTEXAMPLE01

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `aws sts get-caller-identity` |  |
| 2 | `aws iam get-account-summary` |  |
| 3 | `submit 1` |  |
| 4 | `aws iam delete-access-key --access-key-id AKIAROOTEXAMPLE01` |  |
| 5 | `aws iam get-account-summary` |  |
| 6 | `Remediation r1 → A` | Delete root access keys, enable hardware MFA on root, lock credentials in a safe and use federated IAM roles for daily work |

**Remediation r1:** Which approach BEST prevents this misconfiguration across all accounts?

Answer: **A. Delete root access keys, enable hardware MFA on root, lock credentials in a safe and use federated IAM roles for daily work**

Under the shared responsibility model the customer owns configuration. Preventive guardrails (SCPs/policies-as-code), secure defaults and continuous CSPM detection scale; provider-side fixes do not cover customer settings.

</details>

**Debrief.** Finding remediated: Root Account Without MFA. Exam tie-ins: shared responsibility, cloud misconfiguration as a top breach cause, least privilege IAM, encryption at rest, logging (CloudTrail), and CSPM/IaC guardrails.

---

## LAB-094

### Cloud Review: Over-Privileged CI User

- **Domain:** 3.0 Security Architecture
- **Difficulty:** Intermediate · ~12 min
- **Skills/tools:** aws cli, cloud, shared responsibility, CSPM
- **Prompt:** `analyst@cloudshell:~$`

**Scenario.** Tailspin Toys's cloud security posture tool raised a high-severity finding: "Over-Privileged CI User". You are signed in with the SecurityAudit role plus a break-glass remediation permission. Confirm the finding with the AWS CLI, capture the evidence, remediate it and verify.

**Topology**

```text
  analyst ──AWS CLI (role/SecurityAudit)──> AWS account 111122223333 (prod)
  Finding source: CSPM rule  →  ticket SEC-7103
```

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Inspect the resource with: aws iam list-attached-user-policies … | Command |
| 2 | Submit the name of the managed policy that violates least privilege. | Submit |
| 3 | Remediate the misconfiguration with the AWS CLI. | Command |
| 4 | Verify the fix by re-running the inspection. | Command |
| 5 | Choose the preventive control in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. Start with: aws iam list-attached-user-policies --user-name ci-deployer
2. Answer: AdministratorAccess
3. Fix with: aws iam detach-user-policy --user-name ci-deployer --policy-arn arn:aws:iam::aws:policy/AdministratorAccess

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `aws sts get-caller-identity` |  |
| 2 | `aws iam list-attached-user-policies --user-name ci-deployer` |  |
| 3 | `submit AdministratorAccess` |  |
| 4 | `aws iam detach-user-policy --user-name ci-deployer --policy-arn arn:aws:iam::aws:policy/AdministratorAccess` |  |
| 5 | `aws iam list-attached-user-policies --user-name ci-deployer` |  |
| 6 | `Remediation r1 → B` | Replace it with a scoped role assumed via OIDC from the CI system (no long-lived keys), limited to the deploy actions/resources needed |

**Remediation r1:** Which approach BEST prevents this misconfiguration across all accounts?

Answer: **B. Replace it with a scoped role assumed via OIDC from the CI system (no long-lived keys), limited to the deploy actions/resources needed**

Under the shared responsibility model the customer owns configuration. Preventive guardrails (SCPs/policies-as-code), secure defaults and continuous CSPM detection scale; provider-side fixes do not cover customer settings.

</details>

**Debrief.** Finding remediated: Over-Privileged CI User. Exam tie-ins: shared responsibility, cloud misconfiguration as a top breach cause, least privilege IAM, encryption at rest, logging (CloudTrail), and CSPM/IaC guardrails.

---

## LAB-095

### Cloud Review: CloudTrail Logging Stopped

- **Domain:** 3.0 Security Architecture
- **Difficulty:** Intermediate · ~15 min
- **Skills/tools:** aws cli, cloud, shared responsibility, CSPM
- **Prompt:** `analyst@cloudshell:~$`

**Scenario.** Adatum Energy's cloud security posture tool raised a high-severity finding: "CloudTrail Logging Stopped". You are signed in with the SecurityAudit role plus a break-glass remediation permission. Confirm the finding with the AWS CLI, capture the evidence, remediate it and verify.

**Topology**

```text
  analyst ──AWS CLI (role/SecurityAudit)──> AWS account 111122223333 (prod)
  Finding source: CSPM rule  →  ticket SEC-7104
```

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Inspect the resource with: aws cloudtrail get-trail-status … | Command |
| 2 | Submit the UTC date logging was stopped (YYYY-MM-DD). | Submit |
| 3 | Remediate the misconfiguration with the AWS CLI. | Command |
| 4 | Verify the fix by re-running the inspection. | Command |
| 5 | Choose the preventive control in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. Start with: aws cloudtrail get-trail-status --name org-trail
2. Answer: 2026-11-28
3. Fix with: aws cloudtrail start-logging --name org-trail

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `aws sts get-caller-identity` |  |
| 2 | `aws cloudtrail get-trail-status --name org-trail` |  |
| 3 | `submit 2026-11-28` |  |
| 4 | `aws cloudtrail start-logging --name org-trail` |  |
| 5 | `aws cloudtrail get-trail-status --name org-trail` |  |
| 6 | `Remediation r1 → C` | Restart logging, investigate who called StopLogging (it is an attacker defense-evasion step), and protect the trail with an SCP denying StopLogging/DeleteTrail |

**Remediation r1:** Which approach BEST prevents this misconfiguration across all accounts?

Answer: **C. Restart logging, investigate who called StopLogging (it is an attacker defense-evasion step), and protect the trail with an SCP denying StopLogging/DeleteTrail**

Under the shared responsibility model the customer owns configuration. Preventive guardrails (SCPs/policies-as-code), secure defaults and continuous CSPM detection scale; provider-side fixes do not cover customer settings.

</details>

**Debrief.** Finding remediated: CloudTrail Logging Stopped. Exam tie-ins: shared responsibility, cloud misconfiguration as a top breach cause, least privilege IAM, encryption at rest, logging (CloudTrail), and CSPM/IaC guardrails.

---

## LAB-096

### Cloud Review: Unencrypted EBS Volumes

- **Domain:** 3.0 Security Architecture
- **Difficulty:** Intermediate · ~18 min
- **Skills/tools:** aws cli, cloud, shared responsibility, CSPM
- **Prompt:** `analyst@cloudshell:~$`

**Scenario.** Litware Labs's cloud security posture tool raised a high-severity finding: "Unencrypted EBS Volumes". You are signed in with the SecurityAudit role plus a break-glass remediation permission. Confirm the finding with the AWS CLI, capture the evidence, remediate it and verify.

**Topology**

```text
  analyst ──AWS CLI (role/SecurityAudit)──> AWS account 111122223333 (prod)
  Finding source: CSPM rule  →  ticket SEC-7105
```

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Inspect the resource with: aws ec2 describe-volumes … | Command |
| 2 | Submit the VolumeId attached to an instance. | Submit |
| 3 | Remediate the misconfiguration with the AWS CLI. | Command |
| 4 | Verify the fix by re-running the inspection. | Command |
| 5 | Choose the preventive control in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. Start with: aws ec2 describe-volumes --filters Name=encrypted,Values=false
2. Answer: vol-0f1e2d3c4b5a69788
3. Fix with: aws ec2 enable-ebs-encryption-by-default

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `aws sts get-caller-identity` |  |
| 2 | `aws ec2 describe-volumes --filters Name=encrypted,Values=false` |  |
| 3 | `submit vol-0f1e2d3c4b5a69788` |  |
| 4 | `aws ec2 enable-ebs-encryption-by-default` |  |
| 5 | `aws ec2 get-ebs-encryption-by-default` |  |
| 6 | `Remediation r1 → D` | Enable encryption by default with a KMS key, then migrate existing volumes via encrypted snapshot copies |

**Remediation r1:** Which approach BEST prevents this misconfiguration across all accounts?

Answer: **D. Enable encryption by default with a KMS key, then migrate existing volumes via encrypted snapshot copies**

Under the shared responsibility model the customer owns configuration. Preventive guardrails (SCPs/policies-as-code), secure defaults and continuous CSPM detection scale; provider-side fixes do not cover customer settings.

</details>

**Debrief.** Finding remediated: Unencrypted EBS Volumes. Exam tie-ins: shared responsibility, cloud misconfiguration as a top breach cause, least privilege IAM, encryption at rest, logging (CloudTrail), and CSPM/IaC guardrails.

---

## LAB-097

### Cloud Review: IMDSv1 Allowed on Web Instances

- **Domain:** 3.0 Security Architecture
- **Difficulty:** Intermediate · ~12 min
- **Skills/tools:** aws cli, cloud, shared responsibility, CSPM
- **Prompt:** `analyst@cloudshell:~$`

**Scenario.** Proseware Insurance's cloud security posture tool raised a high-severity finding: "IMDSv1 Allowed on Web Instances". You are signed in with the SecurityAudit role plus a break-glass remediation permission. Confirm the finding with the AWS CLI, capture the evidence, remediate it and verify.

**Topology**

```text
  analyst ──AWS CLI (role/SecurityAudit)──> AWS account 111122223333 (prod)
  Finding source: CSPM rule  →  ticket SEC-7106
```

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Inspect the resource with: aws ec2 describe-instances … | Command |
| 2 | Submit the HttpTokens value that allows IMDSv1. | Submit |
| 3 | Remediate the misconfiguration with the AWS CLI. | Command |
| 4 | Verify the fix by re-running the inspection. | Command |
| 5 | Choose the preventive control in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. Start with: aws ec2 describe-instances --instance-ids i-0claims01 --query "Reservations[].Instances[].MetadataOptions"
2. Answer: optional
3. Fix with: aws ec2 modify-instance-metadata-options --instance-id i-0claims01 --http-tokens required

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `aws sts get-caller-identity` |  |
| 2 | `aws ec2 describe-instances --instance-ids i-0claims01 --query "Reservations[].Instances[].MetadataOptions"` |  |
| 3 | `submit optional` |  |
| 4 | `aws ec2 modify-instance-metadata-options --instance-id i-0claims01 --http-tokens required` |  |
| 5 | `aws ec2 describe-instances --instance-ids i-0claims01 --query "Reservations[].Instances[].MetadataOptions"` |  |
| 6 | `Remediation r1 → A` | Require IMDSv2 (session tokens) fleet-wide, which blunts SSRF-based credential theft |

**Remediation r1:** Which approach BEST prevents this misconfiguration across all accounts?

Answer: **A. Require IMDSv2 (session tokens) fleet-wide, which blunts SSRF-based credential theft**

Under the shared responsibility model the customer owns configuration. Preventive guardrails (SCPs/policies-as-code), secure defaults and continuous CSPM detection scale; provider-side fixes do not cover customer settings.

</details>

**Debrief.** Finding remediated: IMDSv1 Allowed on Web Instances. Exam tie-ins: shared responsibility, cloud misconfiguration as a top breach cause, least privilege IAM, encryption at rest, logging (CloudTrail), and CSPM/IaC guardrails.

---

## LAB-098

### Cloud Review: Stale Access Keys

- **Domain:** 3.0 Security Architecture
- **Difficulty:** Incident Responder · ~15 min
- **Skills/tools:** aws cli, cloud, shared responsibility, CSPM
- **Prompt:** `analyst@cloudshell:~$`

**Scenario.** Woodgrove Retail's cloud security posture tool raised a high-severity finding: "Stale Access Keys". You are signed in with the SecurityAudit role plus a break-glass remediation permission. Confirm the finding with the AWS CLI, capture the evidence, remediate it and verify.

**Topology**

```text
  analyst ──AWS CLI (role/SecurityAudit)──> AWS account 111122223333 (prod)
  Finding source: CSPM rule  →  ticket SEC-7107
```

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Inspect the resource with: aws iam list-access-keys … | Command |
| 2 | Submit the year the active key was created. | Submit |
| 3 | Remediate the misconfiguration with the AWS CLI. | Command |
| 4 | Verify the fix by re-running the inspection. | Command |
| 5 | Choose the preventive control in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. Start with: aws iam list-access-keys --user-name pos-sync
2. Answer: 2023
3. Fix with: aws iam update-access-key --user-name pos-sync --access-key-id AKIAPOSSYNC0000OLD --status Inactive

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `aws sts get-caller-identity` |  |
| 2 | `aws iam list-access-keys --user-name pos-sync` |  |
| 3 | `submit 2023` |  |
| 4 | `aws iam update-access-key --user-name pos-sync --access-key-id AKIAPOSSYNC0000OLD --status Inactive` |  |
| 5 | `aws iam list-access-keys --user-name pos-sync` |  |
| 6 | `Remediation r1 → B` | Rotate on a schedule (≤90 days) or replace keys with an IAM role, deactivating before deleting to catch dependencies |

**Remediation r1:** Which approach BEST prevents this misconfiguration across all accounts?

Answer: **B. Rotate on a schedule (≤90 days) or replace keys with an IAM role, deactivating before deleting to catch dependencies**

Under the shared responsibility model the customer owns configuration. Preventive guardrails (SCPs/policies-as-code), secure defaults and continuous CSPM detection scale; provider-side fixes do not cover customer settings.

</details>

**Debrief.** Finding remediated: Stale Access Keys. Exam tie-ins: shared responsibility, cloud misconfiguration as a top breach cause, least privilege IAM, encryption at rest, logging (CloudTrail), and CSPM/IaC guardrails.

---

## LAB-099

### Cloud Review: KMS Key Policy Allows Any Account

- **Domain:** 3.0 Security Architecture
- **Difficulty:** Incident Responder · ~18 min
- **Skills/tools:** aws cli, cloud, shared responsibility, CSPM
- **Prompt:** `analyst@cloudshell:~$`

**Scenario.** Wide World Importers's cloud security posture tool raised a high-severity finding: "KMS Key Policy Allows Any Account". You are signed in with the SecurityAudit role plus a break-glass remediation permission. Confirm the finding with the AWS CLI, capture the evidence, remediate it and verify.

**Topology**

```text
  analyst ──AWS CLI (role/SecurityAudit)──> AWS account 111122223333 (prod)
  Finding source: CSPM rule  →  ticket SEC-7108
```

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Inspect the resource with: aws kms get-key-policy … | Command |
| 2 | Submit the KMS action in the policy that would let outsiders read encrypted data. | Submit |
| 3 | Remediate the misconfiguration with the AWS CLI. | Command |
| 4 | Verify the fix by re-running the inspection. | Command |
| 5 | Choose the preventive control in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. Start with: aws kms get-key-policy --key-id alias/edi-data --policy-name default
2. Answer: kms:Decrypt
3. Fix with: aws kms put-key-policy --key-id alias/edi-data --policy-name default --policy file://least-privilege.json

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `aws sts get-caller-identity` |  |
| 2 | `aws kms get-key-policy --key-id alias/edi-data --policy-name default` |  |
| 3 | `submit kms:Decrypt` |  |
| 4 | `aws kms put-key-policy --key-id alias/edi-data --policy-name default --policy file://least-privilege.json` |  |
| 5 | `aws kms get-key-policy --key-id alias/edi-data --policy-name default` |  |
| 6 | `Remediation r1 → C` | Scope the key policy to specific roles in your account, separate key administrators from key users, and audit kms:Decrypt in CloudTrail |

**Remediation r1:** Which approach BEST prevents this misconfiguration across all accounts?

Answer: **C. Scope the key policy to specific roles in your account, separate key administrators from key users, and audit kms:Decrypt in CloudTrail**

Under the shared responsibility model the customer owns configuration. Preventive guardrails (SCPs/policies-as-code), secure defaults and continuous CSPM detection scale; provider-side fixes do not cover customer settings.

</details>

**Debrief.** Finding remediated: KMS Key Policy Allows Any Account. Exam tie-ins: shared responsibility, cloud misconfiguration as a top breach cause, least privilege IAM, encryption at rest, logging (CloudTrail), and CSPM/IaC guardrails.

---

## LAB-100

### Cloud Review: RDS Snapshot Shared Publicly

- **Domain:** 3.0 Security Architecture
- **Difficulty:** Incident Responder · ~12 min
- **Skills/tools:** aws cli, cloud, shared responsibility, CSPM
- **Prompt:** `analyst@cloudshell:~$`

**Scenario.** Trey Research's cloud security posture tool raised a high-severity finding: "RDS Snapshot Shared Publicly". You are signed in with the SecurityAudit role plus a break-glass remediation permission. Confirm the finding with the AWS CLI, capture the evidence, remediate it and verify.

**Topology**

```text
  analyst ──AWS CLI (role/SecurityAudit)──> AWS account 111122223333 (prod)
  Finding source: CSPM rule  →  ticket SEC-7109
```

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Inspect the resource with: aws rds describe-db-snapshot-attributes … | Command |
| 2 | Submit the AttributeValues entry that makes the snapshot public. | Submit |
| 3 | Remediate the misconfiguration with the AWS CLI. | Command |
| 4 | Verify the fix by re-running the inspection. | Command |
| 5 | Choose the preventive control in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. Start with: aws rds describe-db-snapshot-attributes --db-snapshot-identifier lims-2026-11-30
2. Answer: all
3. Fix with: aws rds modify-db-snapshot-attribute --db-snapshot-identifier lims-2026-11-30 --attribute-name restore --values-to-remove all

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `aws sts get-caller-identity` |  |
| 2 | `aws rds describe-db-snapshot-attributes --db-snapshot-identifier lims-2026-11-30` |  |
| 3 | `submit all` |  |
| 4 | `aws rds modify-db-snapshot-attribute --db-snapshot-identifier lims-2026-11-30 --attribute-name restore --values-to-remove all` |  |
| 5 | `aws rds describe-db-snapshot-attributes --db-snapshot-identifier lims-2026-11-30` |  |
| 6 | `Remediation r1 → D` | Remove public sharing, encrypt snapshots with a customer-managed KMS key (encrypted snapshots cannot be made public), and alert on ModifyDBSnapshotAttribute |

**Remediation r1:** Which approach BEST prevents this misconfiguration across all accounts?

Answer: **D. Remove public sharing, encrypt snapshots with a customer-managed KMS key (encrypted snapshots cannot be made public), and alert on ModifyDBSnapshotAttribute**

Under the shared responsibility model the customer owns configuration. Preventive guardrails (SCPs/policies-as-code), secure defaults and continuous CSPM detection scale; provider-side fixes do not cover customer settings.

</details>

**Debrief.** Finding remediated: RDS Snapshot Shared Publicly. Exam tie-ins: shared responsibility, cloud misconfiguration as a top breach cause, least privilege IAM, encryption at rest, logging (CloudTrail), and CSPM/IaC guardrails.
