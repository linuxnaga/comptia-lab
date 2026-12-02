/* Domain 4 — Security Operations (28%): Q-112 … Q-162 */
(function () {
  const { mcq, multi, order, match } = window.SECPLUS_Q;
  const E = 'Easy', M = 'Medium', H = 'Hard';

  mcq(112, 4, E, 'Which document defines the approved, secure starting configuration for all new Windows servers?',
    ['Security baseline', 'A baseline is the standard hardened configuration (e.g., CIS Benchmark).'],
    [['Incident response plan', 'Describes how to handle incidents.'],
     ['Service level agreement', 'A contract on service performance.'],
     ['Risk register', 'Tracks identified risks.']]);

  match(113, 4, M, 'PBQ — Match each mobile deployment model to its description.', [
    ['Employees use personal phones for work', 'BYOD', 'Bring your own device: lowest company control.'],
    ['Company buys and owns the phone; personal use is allowed', 'COPE', 'Corporate-owned, personally enabled.'],
    ['Employees pick from an approved list; company owns it', 'CYOD', 'Choose your own device.'],
    ['Company-owned devices used for work only', 'Corporate-owned (COBO)', 'Maximum control, no personal use.'],
  ], [], 'MDM capabilities (containerization, remote wipe, enforcement) vary by model and ownership.');

  mcq(114, 4, M, 'A BYOD policy must allow the company to wipe corporate email and files from a lost phone without deleting the user\'s personal photos. Which MDM capability is required?',
    ['Containerization (selective wipe)', 'Separates corporate data in a managed container that can be wiped independently.'],
    [['Full device wipe', 'Deletes personal data too.'],
     ['Geofencing', 'Location-based policy.'],
     ['Screen lock', 'Does not separate data.']]);

  mcq(115, 4, M, 'An enterprise Wi-Fi network should authenticate each user with their directory credentials and give each session unique keys. Which configuration is BEST?',
    ['WPA3-Enterprise with 802.1X/EAP and RADIUS', 'Per-user authentication against a directory with unique session keys.'],
    [['WPA3-Personal with a shared passphrase', 'Everyone shares one secret.'],
     ['WEP with MAC filtering', 'WEP is broken; MACs can be spoofed.'],
     ['Open network with a captive portal', 'No encryption of the wireless link.']]);

  mcq(116, 4, H, 'Which EAP method requires certificates on BOTH the server and every client?',
    ['EAP-TLS', 'Mutual certificate-based authentication; strongest but needs client PKI.'],
    [['PEAP', 'Uses a server certificate and a password inside the tunnel.'],
     ['EAP-TTLS', 'Server certificate only; inner authentication is flexible.'],
     ['EAP-FAST', 'Uses PACs instead of certificates.']]);

  mcq(117, 4, M, 'A developer wants to find vulnerabilities by analyzing source code WITHOUT running the application. Which technique is this?',
    ['Static analysis (SAST)', 'Reviews code at rest.'],
    [['Dynamic analysis (DAST)', 'Tests the running application.'],
     ['Fuzzing', 'Sends random inputs to a running program.'],
     ['Penetration testing', 'Active exploitation of a running system.']]);

  mcq(118, 4, M, 'Which cookie attributes help prevent session cookies from being stolen by XSS and sent over cleartext HTTP?',
    ['HttpOnly and Secure', 'HttpOnly blocks JavaScript access; Secure sends only over HTTPS.'],
    [['Expires and Path', 'Control lifetime and scope.'],
     ['Domain and Max-Age', 'Scope and lifetime.'],
     ['SameSite=None', 'Allows cross-site sending; weakens CSRF protection.']]);

  mcq(119, 4, E, 'A suspicious attachment is opened in an isolated virtual environment to observe its behavior safely. What is this?',
    ['Sandboxing', 'Executes code in isolation to observe it.'],
    [['Code signing', 'Proves publisher identity.'],
     ['Tokenization', 'Replaces data with tokens.'],
     ['Hashing', 'Produces a digest.']]);

  mcq(120, 4, M, 'During hardware disposal, a company needs proof that drives were destroyed in accordance with policy. What should it obtain from the disposal vendor?',
    ['Certificate of destruction', 'Documents what was destroyed, when and how.'],
    [['Chain of custody for forensics', 'Used for evidence handling.'],
     ['Service level agreement', 'Defines service expectations.'],
     ['Memorandum of understanding', 'A non-binding agreement.']]);

  mcq(121, 4, H, 'Which sanitization method is appropriate for SSDs that will be REUSED inside the organization?',
    ['Cryptographic erase or the manufacturer\'s secure erase command', 'Overwriting is unreliable on SSDs due to wear leveling; crypto-erase destroys the key.'],
    [['Single-pass overwrite with zeros', 'Wear leveling may leave remapped blocks untouched.'],
     ['Degaussing', 'Does not affect flash memory and would not allow reuse of magnetic drives either.'],
     ['Shredding', 'Destroys the drive, so it cannot be reused.']]);

  mcq(122, 4, E, 'Which standard provides a public catalog of identifiers for known vulnerabilities, such as CVE-2021-44228?',
    ['CVE', 'Common Vulnerabilities and Exposures list.'],
    [['CVSS', 'Scores severity; it does not name vulnerabilities.'],
     ['SCAP', 'A suite of standards for automated assessment.'],
     ['STIX', 'A format for threat intelligence.']]);

  mcq(123, 4, M, 'A scanner reports a critical OpenSSL flaw on a server. Manual checks show the patched version is installed and the scanner only read the banner. What is this finding?',
    ['False positive', 'Reported but not actually present.'],
    [['False negative', 'Present but not reported.'],
     ['True positive', 'Real and reported.'],
     ['True negative', 'Correctly not reported.']]);

  mcq(124, 4, H, 'Two vulnerabilities have CVSS 9.8. One is on an internet-facing payment server, the other on an isolated lab VM with no sensitive data. How should they be prioritized?',
    ['Patch the payment server first: exposure and asset criticality raise its risk', 'Prioritization considers environment, exposure and data, not just the base score.'],
    [['Patch them in alphabetical order by hostname', 'Ignores risk.'],
     ['Treat them identically because the score is identical', 'Base scores do not include environmental context.'],
     ['Patch the lab VM first because it is easier', 'Ease of fix does not override risk.']]);

  mcq(125, 4, M, 'Which scan type logs into hosts with credentials to inspect installed packages and configurations?',
    ['Credentialed scan', 'Gives deeper, more accurate results with fewer false positives.'],
    [['Non-credentialed scan', 'Sees only what is visible from the network.'],
     ['Passive scan', 'Only observes traffic.'],
     ['Port scan', 'Only lists open ports.']]);

  match(126, 4, M, 'PBQ — Match each penetration test type to how much the testers know in advance.', [
    ['Full documentation, source code and network diagrams', 'Known environment', 'Formerly "white box".'],
    ['No information beyond the company name', 'Unknown environment', 'Formerly "black box"; simulates an outside attacker.'],
    ['Some information, e.g., a list of IP ranges and a user account', 'Partially known environment', 'Formerly "gray box".'],
  ], ['Integrated environment'], 'Rules of engagement define scope, timing and permissions for all types.');

  mcq(127, 4, M, 'An organization invites external researchers to report vulnerabilities in its website in exchange for rewards. What is this called?',
    ['Bug bounty program', 'Crowdsourced vulnerability discovery with rewards.'],
    [['Red team exercise', 'An internal or contracted adversary simulation.'],
     ['Tabletop exercise', 'A discussion-based IR test.'],
     ['Threat feed', 'An intelligence source.']]);

  mcq(128, 4, M, 'After applying a patch, what step confirms that the vulnerability has actually been remediated?',
    ['Rescan/validate the system', 'Verification confirms the fix took effect.'],
    [['Close the ticket immediately', 'Without validation the fix may have failed.'],
     ['Purchase insurance', 'Not a validation step.'],
     ['Update the asset inventory only', 'Inventory does not confirm the vulnerability is gone.']]);

  mcq(129, 4, E, 'Which tool aggregates logs from many sources, correlates events and generates alerts?',
    ['SIEM', 'Security information and event management.'],
    [['Hypervisor', 'Runs virtual machines.'],
     ['Load balancer', 'Distributes traffic.'],
     ['HSM', 'Stores cryptographic keys.']]);

  mcq(130, 4, H, 'A SIEM alert rule fires hundreds of times per day for benign service account activity, and analysts start ignoring it. What is the BEST action?',
    ['Tune the rule (e.g., exclude known service account behavior) and re-test it', 'Reduces false positives and alert fatigue while keeping real detections.'],
    [['Delete the rule', 'Loses detection coverage entirely.'],
     ['Hire more analysts to handle the volume', 'Does not address the noise.'],
     ['Increase the alert severity', 'Makes fatigue worse.']]);

  mcq(131, 4, M, 'Which data source shows WHO talked to WHOM, on which ports, and how much data was transferred, without capturing payloads?',
    ['NetFlow/IPFIX', 'Flow records summarize conversations (metadata).'],
    [['Full packet capture', 'Captures payloads too.'],
     ['Application logs', 'Record app events, not network flows.'],
     ['Vulnerability scan reports', 'List weaknesses.']]);

  multi(132, 4, M, 'Which THREE DNS records are used to validate email sender authenticity? (Choose three.)',
    [['SPF (TXT)', 'Correct. Lists IPs allowed to send for the domain.'],
     ['DKIM (TXT)', 'Correct. Publishes the public key used to verify message signatures.'],
     ['DMARC (TXT)', 'Correct. Policy for handling SPF/DKIM failures and reporting.']],
    [['MX', 'Points to receiving mail servers; does not authenticate senders.'],
     ['PTR', 'Reverse lookup; helpful but not a sender authentication standard.']]);

  mcq(133, 4, M, 'A DMARC record says "p=reject". What happens to messages that fail both SPF and DKIM alignment?',
    ['The receiving server rejects them', 'p=reject instructs receivers to refuse failing messages.'],
    [['They are delivered to the inbox', 'That is p=none.'],
     ['They go to spam', 'That is p=quarantine.'],
     ['They are encrypted', 'DMARC does not encrypt.']]);

  mcq(134, 4, M, 'Which tool alerts when a critical system file such as /etc/passwd or a Windows DLL is modified?',
    ['File integrity monitoring (FIM)', 'Compares hashes of monitored files against a baseline.'],
    [['DLP', 'Prevents data from leaving.'],
     ['NAC', 'Controls network admission.'],
     ['Web filter', 'Blocks URLs.']]);

  mcq(135, 4, H, 'A DLP system detects that a user is uploading a spreadsheet with 5,000 credit card numbers to personal cloud storage. What is the MOST appropriate automated action?',
    ['Block the upload and alert the security team', 'DLP should prevent the exfiltration and trigger investigation.'],
    [['Allow and log silently', 'Regulated data would leave the organization.'],
     ['Encrypt the user\'s laptop', 'Does not stop this transfer.'],
     ['Disable the user\'s antivirus', 'Unrelated and harmful.']]);

  mcq(136, 4, M, 'Which capability extends EDR by correlating telemetry from endpoints, network, email and cloud into a single detection platform?',
    ['XDR', 'Extended detection and response.'],
    [['FIM', 'Monitors file changes only.'],
     ['UTM', 'A network appliance.'],
     ['SOAR', 'Orchestrates response; it is not the detection telemetry platform itself.']]);

  mcq(137, 4, M, 'A system learns each user\'s normal behavior and alerts when an accountant suddenly downloads thousands of engineering files at 3 a.m. What is this?',
    ['User and entity behavior analytics (UEBA)', 'Detects deviations from learned baselines.'],
    [['Signature-based IDS', 'Matches known patterns, not user baselines.'],
     ['Port security', 'Limits MACs per switch port.'],
     ['Web application firewall', 'Protects web apps from attack payloads.']]);

  match(138, 4, M, 'PBQ — Match each access control model to its description.', [
    ['Access based on job role (e.g., "Nurse" group)', 'RBAC', 'Role-based access control.'],
    ['Labels (Secret, Top Secret) and clearances enforced by the system', 'MAC', 'Mandatory access control.'],
    ['The file owner decides who gets access', 'DAC', 'Discretionary access control.'],
    ['Policy combines department, device type, location and time', 'ABAC', 'Attribute-based access control.'],
    ['Access allowed only 08:00–18:00 on weekdays', 'Time-of-day restrictions', 'Rule-based restriction on time.'],
  ], ['Least privilege'], 'Know which model is most flexible (ABAC), most rigid (MAC) and owner-driven (DAC).');

  mcq(139, 4, M, 'Users log in once to the corporate identity provider and then access a SaaS HR application without re-entering credentials. The IdP sends a signed XML assertion. Which protocol is in use?',
    ['SAML', 'SAML uses XML assertions between IdP and SP.'],
    [['OAuth 2.0', 'An authorization framework using tokens, not XML assertions.'],
     ['Kerberos', 'Ticket-based, typically internal AD.'],
     ['LDAP', 'A directory protocol.']]);

  mcq(140, 4, H, 'A mobile app wants permission to read a user\'s calendar from another service without ever receiving the user\'s password. Which standard is designed for this delegated authorization?',
    ['OAuth 2.0', 'Grants scoped access tokens without sharing credentials.'],
    [['SAML', 'Primarily web SSO authentication.'],
     ['RADIUS', 'Network access AAA.'],
     ['TACACS+', 'Device administration AAA.']],
    'OpenID Connect adds an identity (authentication) layer on top of OAuth 2.0.');

  match(141, 4, E, 'PBQ — Match each authentication factor to its category.', [
    ['Password', 'Something you know', 'Knowledge factor.'],
    ['Hardware token / authenticator app', 'Something you have', 'Possession factor.'],
    ['Fingerprint', 'Something you are', 'Inherence (biometric).'],
    ['GPS location of the device', 'Somewhere you are', 'Location factor.'],
    ['PIN', 'Something you know', 'Still knowledge.'],
  ], [], 'MFA requires factors from DIFFERENT categories. Password + PIN is not MFA.');

  mcq(142, 4, M, 'Which MFA method is MOST resistant to phishing?',
    ['FIDO2/WebAuthn security key (passkey)', 'Origin-bound cryptography prevents reuse on fake sites.'],
    [['SMS one-time code', 'Can be phished or SIM-swapped.'],
     ['Email one-time code', 'Can be phished and depends on mailbox security.'],
     ['Push notification without number matching', 'Vulnerable to MFA fatigue.']]);

  mcq(143, 4, H, 'Administrators should get domain admin rights only when needed, for a limited time, with approval and session recording. Which solution provides this?',
    ['Privileged access management with just-in-time permissions', 'PAM provides ephemeral elevation, vaulting and monitoring.'],
    [['Single sign-on', 'Simplifies login but does not limit privilege duration.'],
     ['Federation', 'Trust between organizations.'],
     ['DAC', 'Owner-defined permissions.']]);

  mcq(144, 4, M, 'An employee transferred from Sales to Finance still has access to the CRM. Which IAM process failed?',
    ['Deprovisioning/access review during role change', 'Old permissions should be removed when roles change to prevent privilege creep.'],
    [['Federation', 'Trust between identity domains.'],
     ['Password complexity', 'Not related to permissions.'],
     ['Attestation of devices', 'Device health, not user rights.']]);

  mcq(145, 4, M, 'Which technology automates repetitive SOC tasks such as enriching alerts, isolating hosts and opening tickets using playbooks?',
    ['SOAR', 'Security orchestration, automation and response.'],
    [['SCAP', 'Standards for automated configuration assessment.'],
     ['SIEM alone', 'Correlates and alerts but typically does not orchestrate response.'],
     ['NAC', 'Network admission.']]);

  multi(146, 4, M, 'Which TWO are benefits of security automation? (Choose two.)',
    [['Faster, consistent response times', 'Correct.'],
     ['Reduced analyst workload for repetitive tasks', 'Correct.']],
    [['Eliminates the need for any human oversight', 'Automation can fail and needs oversight.'],
     ['Removes technical debt', 'Automation can add complexity and debt.'],
     ['Guarantees no false positives', 'Automation acts on whatever it is given.']]);

  order(147, 4, H, 'PBQ — Order of volatility. Arrange the evidence from MOST volatile (collect first) to LEAST volatile.', [
    ['CPU registers and cache', 'Changes in nanoseconds.'],
    ['RAM (running processes, network connections)', 'Lost on power-off.'],
    ['Temporary files and swap/page file', 'Overwritten during normal operation.'],
    ['Disk image', 'Persists but can be altered.'],
    ['Remote logs and archived backups', 'Least volatile.'],
  ], 'RFC 3227: capture the most volatile evidence first so it is not lost.');

  mcq(148, 4, E, 'Which document records every person who handled a piece of evidence, when, and why?',
    ['Chain of custody', 'Proves evidence integrity for legal proceedings.'],
    [['Legal hold', 'An order to preserve data.'],
     ['Rules of engagement', 'Pen test scope.'],
     ['Playbook', 'Response steps.']]);

  mcq(149, 4, M, 'Legal counsel notifies IT that litigation is expected and all email for three executives must be preserved. What is this?',
    ['Legal hold', 'Suspends normal deletion/retention to preserve relevant data.'],
    [['E-discovery completion', 'Discovery happens after preservation.'],
     ['Data sovereignty', 'Jurisdiction of data.'],
     ['Data masking', 'Hides values.']]);

  mcq(150, 4, H, 'A forensic analyst images a suspect drive. How should the analyst prove the image is an exact copy?',
    ['Compute hashes of the original and the image and verify they match, using a write blocker', 'Matching hashes prove integrity; the write blocker prevents modification of the source.'],
    [['Compare file counts', 'Does not prove bit-for-bit equality.'],
     ['Boot the original drive to check it works', 'Modifies the evidence.'],
     ['Encrypt the image', 'Protects confidentiality, not proof of equality.']]);

  match(151, 4, M, 'PBQ — Match each incident response activity to its phase.', [
    ['Building the IR team and buying forensic tools', 'Preparation', 'Before incidents.'],
    ['SIEM correlates alerts and an analyst confirms a true positive', 'Detection/Analysis', 'Identifying and scoping.'],
    ['Disconnecting an infected host from the network', 'Containment', 'Stop the spread.'],
    ['Removing malware and disabling compromised accounts', 'Eradication', 'Remove the threat.'],
    ['Restoring from clean backups and monitoring', 'Recovery', 'Return to normal.'],
    ['After-action meeting to update the playbook', 'Lessons learned', 'Improve for next time.'],
  ], [], 'Analysis is listed separately from detection in SY0-701; both determine scope and severity.');

  mcq(152, 4, M, 'Which exercise has team members walk through a ransomware scenario in a conference room, discussing their responses without touching systems?',
    ['Tabletop exercise', 'Discussion-based test of the plan.'],
    [['Simulation', 'Mimics a real event more realistically.'],
     ['Failover test', 'Actually switches systems.'],
     ['Penetration test', 'Active testing of systems.']]);

  mcq(153, 4, H, 'Ransomware is spreading laterally via SMB from one VLAN. What is the BEST immediate containment action?',
    ['Isolate the affected VLAN/hosts and block SMB between segments', 'Stops propagation while preserving evidence.'],
    [['Reimage every workstation immediately', 'Eradication before scoping may destroy evidence and miss persistence.'],
     ['Pay the ransom', 'Not containment and not recommended.'],
     ['Notify the press', 'Communications follow the plan; not containment.']]);

  mcq(154, 4, M, 'An analyst needs to determine what an attacker did on a Windows host over the past week. Which source is MOST useful for process creation with full command lines?',
    ['Sysmon Event ID 1 / Security 4688 with command-line auditing', 'Records each process start and arguments.'],
    [['DHCP logs', 'Show IP leases only.'],
     ['Firewall allow logs', 'Show connections, not processes.'],
     ['Printer logs', 'Unrelated.']]);

  match(155, 4, H, 'PBQ — Match each Windows Security event ID to its meaning.', [
    ['4624', 'Successful logon', 'Includes logon type (2 interactive, 3 network, 10 remote interactive).'],
    ['4625', 'Failed logon', 'Spikes indicate brute force or spraying.'],
    ['4720', 'User account created', 'Possible persistence via new accounts.'],
    ['4732', 'Member added to a security-enabled local group', 'Watch for Administrators group changes.'],
    ['1102', 'Audit log cleared', 'Anti-forensics indicator.'],
    ['4698', 'Scheduled task created', 'Common persistence mechanism.'],
  ], ['Service installed'], 'Memorizing key event IDs speeds investigation and SIEM rule creation.');

  mcq(156, 4, M, 'Which logs would BEST show that a user visited a malicious domain even though the HTTPS traffic itself was encrypted?',
    ['DNS query logs', 'Domain lookups are visible even when content is encrypted (unless DoH bypasses the resolver).'],
    [['Antivirus definition update logs', 'Show signature updates.'],
     ['Badge reader logs', 'Physical access only.'],
     ['UPS logs', 'Power events.']]);

  mcq(157, 4, H, 'A web filter blocks by category, but users bypass it with DNS-over-HTTPS in their browsers. Which control BEST restores visibility?',
    ['Block known DoH resolvers and enforce browser policy to use the corporate DNS', 'Forces DNS through monitored, filtered resolvers.'],
    [['Allow all DoH', 'Keeps the blind spot.'],
     ['Block TCP 53 only', 'DoH uses TCP 443.'],
     ['Disable HTTPS entirely', 'Breaks the internet.']]);

  mcq(158, 4, M, 'Which agentless method enforces endpoint posture checks before devices join the network, for example verifying patch level and AV status?',
    ['Network access control (NAC)', 'Evaluates device health at connection time and quarantines non-compliant devices.'],
    [['DLP', 'Data movement.'],
     ['FIM', 'File changes.'],
     ['SIEM', 'Log correlation.']]);

  multi(159, 4, H, 'An analyst suspects a host is beaconing to C2. Which TWO observations MOST support this? (Choose two.)',
    [['Connections to the same external IP every 60 seconds with similar byte counts', 'Correct. Regular intervals and sizes indicate automated beaconing.'],
     ['A process in a temp directory owning the outbound connection', 'Correct. Unusual binary location plus network activity is suspicious.']],
    [['A single visit to a news website', 'Normal browsing.'],
     ['Windows Update traffic to Microsoft CDN', 'Expected traffic.'],
     ['A user changing their desktop wallpaper', 'Irrelevant.']]);

  order(160, 4, M, 'PBQ — Arrange the vulnerability management lifecycle.', [
    ['Identify assets and scan for vulnerabilities', 'You cannot protect what you do not know.'],
    ['Analyze: confirm findings, prioritize with CVSS and context', 'Remove false positives; rank by risk.'],
    ['Respond: patch, apply compensating controls, or accept via exception', 'Remediation decisions.'],
    ['Validate: rescan and verify', 'Confirm the fix.'],
    ['Report metrics to stakeholders', 'Track progress and SLA compliance.'],
  ], 'Continuous cycle: identification → analysis → response/remediation → validation → reporting.');

  mcq(161, 4, E, 'Which document describes step-by-step technical actions analysts follow for a specific alert type, such as phishing?',
    ['Playbook/runbook', 'Prescriptive response procedure.'],
    [['Acceptable use policy', 'User behavior rules.'],
     ['Business impact analysis', 'Identifies critical processes.'],
     ['Memorandum of agreement', 'A formal agreement between parties.']]);

  mcq(162, 4, H, 'After eradicating malware, how should the team decide that the host can return to production?',
    ['Restore from known-good state, verify patching/hardening, and monitor closely for reinfection', 'Recovery includes validation and heightened monitoring.'],
    [['Return it immediately once AV reports clean', 'Persistence may remain undetected.'],
     ['Keep it offline permanently', 'Not a reasonable business outcome.'],
     ['Wait for the user to complain', 'Not a validation method.']]);
})();
