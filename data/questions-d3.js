/* Domain 3 — Security Architecture (18%): Q-079 … Q-111 */
(function () {
  const { mcq, multi, order, match } = window.SECPLUS_Q;
  const E = 'Easy', M = 'Medium', H = 'Hard';

  match(79, 3, E, 'PBQ — Under the shared responsibility model, who is responsible for each item in an IaaS deployment?', [
    ['Physical security of the data center', 'Cloud provider', 'The provider always owns physical facilities.'],
    ['Hypervisor patching', 'Cloud provider', 'The virtualization layer is the provider\'s in IaaS.'],
    ['Guest OS patching', 'Customer', 'In IaaS the customer manages the OS and everything above it.'],
    ['Security group / firewall rules for the VM', 'Customer', 'Network access configuration is customer-controlled.'],
    ['Data classification and encryption choices', 'Customer', 'Data is always the customer\'s responsibility.'],
  ], [], 'Responsibility shifts toward the provider as you move IaaS → PaaS → SaaS, but the customer always owns its data, identities and access configuration.');

  mcq(80, 3, M, 'A team defines its entire network, VMs and security groups in Terraform files stored in git, reviewed via pull requests. Which security benefit does this MOST directly provide?',
    ['Consistent, auditable, repeatable configurations that reduce drift', 'Infrastructure as code makes the desired state version-controlled and reviewable.'],
    [['Eliminates the need for patching', 'IaC does not patch software by itself.'],
     ['Encrypts all data at rest automatically', 'Encryption must still be configured.'],
     ['Removes the shared responsibility model', 'Responsibilities remain the same.']]);

  mcq(81, 3, M, 'Which cloud model lets developers deploy individual functions that run on demand, with the provider managing all servers and scaling?',
    ['Serverless (Function as a Service)', 'No servers to manage; code runs per event.'],
    [['IaaS', 'Customers manage VMs and OS in IaaS.'],
     ['Private cloud', 'A deployment model, not a compute model.'],
     ['Virtual desktop infrastructure', 'Delivers desktops, not functions.']]);

  mcq(82, 3, H, 'An application is split into dozens of microservices that communicate via APIs. Which security challenge is MOST increased compared to a monolith?',
    ['A larger attack surface of internal APIs that each need authentication and authorization', 'Every service-to-service call is a potential entry point.'],
    [['Single point of failure', 'Microservices generally reduce this.'],
     ['Inability to scale', 'Microservices scale independently.'],
     ['No ability to patch', 'Patching is usually easier per service.']]);

  mcq(83, 3, E, 'A research network holding classified data has no physical or wireless connection to any other network. What is this design called?',
    ['Air gap', 'Complete physical isolation.'],
    [['Screened subnet', 'A DMZ still connects to other networks.'],
     ['VLAN', 'A VLAN is logical separation on shared hardware.'],
     ['Jump server', 'A hardened host used to administer another zone.']]);

  mcq(84, 3, M, 'An ICS/SCADA environment controls a water treatment plant. Which consideration is usually the HIGHEST priority?',
    ['Availability and safety', 'Industrial processes must keep running safely; downtime can endanger life.'],
    [['Confidentiality of process data', 'Important, but usually secondary to availability/safety in OT.'],
     ['Frequent automatic patching', 'Patching often requires vendor validation and downtime.'],
     ['Using the newest consumer OS', 'OT systems need stability and certification.']]);

  mcq(85, 3, M, 'Smart cameras with hard-coded credentials and no update mechanism are deployed in an office. What is the BEST compensating approach?',
    ['Place them on an isolated IoT VLAN with strict egress rules', 'Limits what a compromised device can reach.'],
    [['Install antivirus on the cameras', 'Embedded devices usually cannot run AV.'],
     ['Disable the office firewall', 'Increases exposure.'],
     ['Give them static public IP addresses', 'Exposes them directly to the internet.']]);

  mcq(86, 3, E, 'Which device should be placed INLINE to actively block malicious traffic in real time?',
    ['Intrusion prevention system (IPS)', 'An inline IPS can drop packets.'],
    [['Intrusion detection system on a SPAN port', 'A passive IDS only alerts.'],
     ['Network tap', 'A tap copies traffic passively.'],
     ['SIEM', 'A SIEM correlates logs; it does not sit in the traffic path.']]);

  mcq(87, 3, H, 'A firewall protecting a hospital\'s patient monitoring network fails. The business requires that monitoring continues even if security inspection is lost. How should the firewall be configured?',
    ['Fail-open', 'Traffic continues to flow when the device fails, prioritizing availability.'],
    [['Fail-closed', 'Blocks all traffic on failure, prioritizing security over availability.'],
     ['Active/passive with no state sync', 'An HA mode, not a failure behavior choice.'],
     ['Promiscuous mode', 'A NIC capture mode.']],
    'Fail-closed (fail-secure) favors confidentiality/integrity; fail-open favors availability. Choose based on the business impact.');

  match(88, 3, M, 'PBQ — Match each network appliance to its primary function.', [
    ['Inspects HTTP traffic for SQLi/XSS in front of a web app', 'WAF', 'Layer 7 protection for web applications.'],
    ['Hardened host admins connect to before reaching servers in a secure zone', 'Jump server', 'Single controlled entry point for administration.'],
    ['Distributes requests across a pool of web servers', 'Load balancer', 'Availability and scaling.'],
    ['Intercepts outbound web requests from users for filtering and caching', 'Forward proxy', 'Clients go through it to reach the internet.'],
    ['Combines firewall, IPS, antivirus and content filtering in one box', 'UTM', 'Unified threat management for smaller sites.'],
    ['Application-aware firewall that identifies apps regardless of port', 'NGFW', 'Next-generation firewalls inspect layer 7 identity.'],
  ], ['Reverse proxy'], 'Placement and purpose of appliances is a frequent PBQ topic.');

  mcq(89, 3, M, 'Which technology requires a device to authenticate before a switch port allows any traffic beyond EAP?',
    ['802.1X (port-based NAC)', 'The authenticator (switch) relays EAP to a RADIUS server before opening the port.'],
    [['Port mirroring', 'Copies traffic to a monitoring port.'],
     ['Spanning tree', 'Prevents switching loops.'],
     ['VLAN trunking', 'Carries multiple VLANs on one link.']]);

  mcq(90, 3, H, 'Remote users must access internal apps. The company wants identity-based access, cloud-delivered security (SWG, CASB, ZTNA, FWaaS) and no backhauling of traffic to HQ. Which solution fits BEST?',
    ['Secure Access Service Edge (SASE)', 'SASE converges networking and security services in the cloud near the user.'],
    [['Site-to-site IPsec VPN', 'Connects networks, not individual users with cloud security services.'],
     ['Air-gapped network', 'Prevents remote access entirely.'],
     ['On-premises UTM', 'Requires backhauling traffic.']]);

  mcq(91, 3, M, 'Which IPsec mode encrypts the ENTIRE original IP packet, including its header, and is typically used for site-to-site VPNs?',
    ['Tunnel mode', 'Wraps the whole packet in a new IP header.'],
    [['Transport mode', 'Encrypts only the payload; original header remains.'],
     ['AH only', 'AH provides integrity but no encryption.'],
     ['Split tunnel', 'A VPN routing choice, not an IPsec mode.']]);

  mcq(92, 3, M, 'An organization wants branch offices to use multiple internet links with centrally managed, application-aware routing instead of expensive MPLS. Which technology fits?',
    ['SD-WAN', 'Software-defined WAN routes traffic intelligently over multiple links.'],
    [['802.1X', 'Port authentication.'],
     ['NAT', 'Address translation.'],
     ['VLAN', 'Layer 2 segmentation.']]);

  match(93, 3, E, 'PBQ — Match each example to its data STATE.', [
    ['Database files on an encrypted SAN volume', 'Data at rest', 'Stored data.'],
    ['An HTTPS form submission', 'Data in transit', 'Moving across a network.'],
    ['Customer record loaded in application RAM', 'Data in use', 'Being processed in memory/CPU.'],
    ['Backup tapes in an offsite vault', 'Data at rest', 'Still stored, just elsewhere.'],
  ], [], 'Protection differs by state: FDE/database encryption at rest, TLS/IPsec in transit, secure enclaves/confidential computing in use.');

  match(94, 3, M, 'PBQ — Match each data type to its BEST classification label.', [
    ['Public press release', 'Public', 'Intended for anyone.'],
    ['Internal org chart', 'Private/Internal', 'For employees only; low harm if leaked.'],
    ['Customer credit card numbers', 'Confidential/Restricted', 'Regulated (PCI DSS) and high harm if disclosed.'],
    ['Unreleased product source code', 'Proprietary (trade secret)', 'Intellectual property giving competitive advantage.'],
  ], ['Critical'], 'Classification drives handling: who can access, how it is stored and how it is destroyed.');

  mcq(95, 3, M, 'A law requires that citizens\' personal data be stored and processed only within the country. What concept is this?',
    ['Data sovereignty', 'Data is subject to the laws of the country where it resides.'],
    [['Data masking', 'Hiding values.'],
     ['Geofencing', 'Location-based device policies.'],
     ['Data retention', 'How long data is kept.']]);

  mcq(96, 3, H, 'A support team needs to view customer records but should see only the last four digits of Social Security numbers. Which method BEST meets this?',
    ['Data masking', 'Shows partial values while hiding the rest from the viewer.'],
    [['Hashing', 'Hashes are not human-readable at all, so support cannot see the last four.'],
     ['Full-disk encryption', 'Data is decrypted for any logged-in user.'],
     ['Steganography', 'Hides data inside media.']]);

  match(97, 3, M, 'PBQ — Match each recovery site to its description.', [
    ['Fully equipped and data replicated; switch over in minutes', 'Hot site', 'Highest cost, lowest RTO.'],
    ['Hardware and connectivity ready, data restored from recent backups', 'Warm site', 'Middle ground in cost and recovery time.'],
    ['Space, power and cooling only', 'Cold site', 'Cheapest; days to weeks to recover.'],
    ['Recovery capacity in another region/geography', 'Geographic dispersion', 'Protects against regional disasters.'],
  ], [], 'Match the site to RTO/RPO requirements and budget.');

  mcq(98, 3, M, 'Which backup type copies all files changed since the last FULL backup and does NOT reset the archive bit?',
    ['Differential', 'Restores need the full + the latest differential.'],
    [['Incremental', 'Copies changes since the last backup of any type and resets the bit.'],
     ['Full', 'Copies everything.'],
     ['Snapshot', 'A point-in-time image, not archive-bit based.']]);

  mcq(99, 3, H, 'A full backup is taken Sunday, and incrementals Monday to Friday. The server fails Friday afternoon after the Friday incremental. How many backup sets are needed to restore?',
    ['Six (full + 5 incrementals)', 'Every incremental since the full must be applied in order.'],
    [['Two (full + Friday incremental)', 'That would be true for differential backups.'],
     ['One (Friday incremental)', 'Incrementals alone are incomplete.'],
     ['Five (Monday–Friday)', 'The full backup is also needed.']]);

  mcq(100, 3, E, 'Which device provides short-term power to servers during an outage so they can shut down cleanly or until a generator starts?',
    ['UPS', 'Uninterruptible power supply: battery bridge.'],
    [['PDU', 'Distributes power; no battery.'],
     ['Generator', 'Provides long-term power but takes time to start.'],
     ['Surge protector', 'Protects against spikes only.']]);

  mcq(101, 3, M, 'Two web servers share load equally and both handle traffic. If one fails, the other continues. What configuration is this?',
    ['Active/active', 'Both nodes serve traffic simultaneously.'],
    [['Active/passive', 'One node idles until failover.'],
     ['Cold standby', 'Standby equipment that is powered off.'],
     ['Snapshot replication', 'A data protection method.']]);

  mcq(102, 3, H, 'An organization runs its critical application on two different cloud providers so a single provider outage does not stop the business. Which resilience concept is this?',
    ['Multi-cloud (platform diversity)', 'Avoids dependence on one provider/technology.'],
    [['Vertical scaling', 'Adding resources to one instance.'],
     ['Journaling', 'Logging changes for recovery.'],
     ['Capacity planning', 'Forecasting resource needs.']]);

  order(103, 3, M, 'PBQ — Rank the recovery sites from FASTEST recovery (top) to SLOWEST (bottom).', [
    ['Hot site', 'Near-real-time replication.'],
    ['Warm site', 'Hardware ready; data must be restored.'],
    ['Cold site', 'Must install hardware and restore data.'],
  ], 'Faster recovery costs more; pick the site that meets the RTO for each system.');

  multi(104, 3, M, 'Which TWO are benefits of a screened subnet design? (Choose two.)',
    [['Public services are isolated from the internal network', 'Correct.'],
     ['A compromise of a DMZ server does not give direct internal access', 'Correct.']],
    [['It removes the need for patching DMZ servers', 'DMZ servers must still be patched.'],
     ['It encrypts all traffic automatically', 'Segmentation does not encrypt.'],
     ['It makes servers unreachable from the internet', 'They are meant to be reachable.']]);

  mcq(105, 3, M, 'Which technology separates the network control plane from the data plane, allowing centralized, programmable management of switches?',
    ['Software-defined networking (SDN)', 'A controller programs forwarding devices.'],
    [['Spanning tree protocol', 'Prevents loops.'],
     ['NAT', 'Address translation.'],
     ['VRRP', 'Gateway redundancy.']]);

  mcq(106, 3, H, 'An embedded medical device runs a real-time operating system that cannot tolerate scanning or reboots during procedures. What is the BEST approach to vulnerability management?',
    ['Coordinate vendor-validated patches in maintenance windows and isolate the device network', 'RTOS/medical devices need vendor-approved changes and compensating segmentation.'],
    [['Run aggressive authenticated scans during the day', 'Could crash the device mid-procedure.'],
     ['Install a general-purpose EDR agent', 'Usually unsupported and may break certification.'],
     ['Never update the device', 'Leaves known vulnerabilities forever.']]);

  mcq(107, 3, M, 'Which protocol should replace Telnet for secure remote administration of network devices?',
    ['SSH', 'Encrypted remote shell on TCP 22.'],
    [['FTP', 'File transfer, cleartext.'],
     ['SNMPv1', 'Cleartext monitoring.'],
     ['HTTP', 'Cleartext web.']]);

  match(108, 3, H, 'PBQ — Select the SECURE replacement protocol for each insecure one.', [
    ['Telnet (23)', 'SSH (22)', 'Encrypted shell.'],
    ['FTP (21)', 'SFTP (22)', 'File transfer over SSH.'],
    ['HTTP (80)', 'HTTPS (443)', 'HTTP over TLS.'],
    ['LDAP (389)', 'LDAPS (636)', 'LDAP over TLS.'],
    ['SNMPv2c (161)', 'SNMPv3 (161)', 'Adds authentication and encryption.'],
    ['IMAP (143)', 'IMAPS (993)', 'IMAP over TLS.'],
  ], ['SMTP (25)'], 'Secure protocols are a high-frequency exam topic; know both names and ports.');

  mcq(109, 3, M, 'A cloud workload needs encryption keys that the CLOUD PROVIDER cannot access. Which approach fits BEST?',
    ['Customer-managed keys in a customer-controlled HSM (bring/hold your own key)', 'The customer controls key material and access.'],
    [['Provider default encryption', 'The provider manages those keys.'],
     ['Base64 encoding of data', 'Encoding is not encryption.'],
     ['TLS only', 'Protects in transit, not at rest.']]);

  mcq(110, 3, E, 'Which term describes deploying a component on multiple hardware vendors or operating systems so one vulnerability cannot take down everything?',
    ['Platform diversity', 'Diversity reduces common-mode failures.'],
    [['Vendor lock-in', 'The opposite of diversity.'],
     ['Sprawl', 'Uncontrolled growth of systems.'],
     ['Tokenization', 'Data substitution.']]);

  mcq(111, 3, H, 'A cloud architect wants to ensure a compromised container cannot affect other workloads on the same node. Which control is MOST effective?',
    ['Run containers as non-root with restricted capabilities, read-only filesystems and namespace isolation', 'Limits what a compromised container can do and reduces escape risk.'],
    [['Use larger container images', 'Increases attack surface.'],
     ['Expose the Docker socket inside containers', 'Grants effective root on the host.'],
     ['Disable image signing', 'Removes supply chain assurance.']]);
})();
