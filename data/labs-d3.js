/* ==========================================================================
   Domain 3.0 Security Architecture — lab families
   A. Host hardening: findings → inspect → fix → verify (10)
   B. Default-deny host firewall builds for different server roles (10)
   C. Cloud configuration review with a simulated AWS CLI (10)
   ========================================================================== */
(function () {
  const K = window.SECPLUS_KIT;

  /* ----------------------------------------------------------------------
     A. HOST HARDENING
     Each finding: inspect command (before/after output), fix command, optional submit.
     ---------------------------------------------------------------------- */
  const HARDEN = [
    { org: 'Northwind Health', host: 'ehr-jump01', baseline: 'CIS Ubuntu 22.04 L1', findings: [
      { name: 'SSH private key readable by others', inspect: ['ls -l /home/svc_sync/.ssh/id_ed25519', /^ls\s+-\S*l\S*\s+\/home\/svc_sync\/\.ssh\/id_ed25519$/], before: '-rw-r--r-- 1 svc_sync svc_sync 411 Nov 20 10:02 /home/svc_sync/.ssh/id_ed25519', after: '-rw------- 1 svc_sync svc_sync 411 Nov 20 10:02 /home/svc_sync/.ssh/id_ed25519', fix: ['chmod 600 /home/svc_sync/.ssh/id_ed25519', /^chmod\s+(0?600|0?400|go-rwx|g-r,o-r|og-r)\s+\/home\/svc_sync\/\.ssh\/id_ed25519$/] },
      { name: 'Password authentication enabled for SSH', inspect: ['grep PasswordAuthentication /etc/ssh/sshd_config', /^grep\b.*PasswordAuthentication.*\/etc\/ssh\/sshd_config$/], before: 'PasswordAuthentication yes', after: 'PasswordAuthentication no', fix: ["sed -i 's/^PasswordAuthentication yes/PasswordAuthentication no/' /etc/ssh/sshd_config", /^sed\s+-i\b.*PasswordAuthentication.*no.*\/etc\/ssh\/sshd_config$/] },
    ] },
    { org: 'Contoso Logistics', host: 'wms-app02', baseline: 'Internal Linux Baseline v4', findings: [
      { name: 'World-writable root cron script', inspect: ['ls -l /etc/cron.daily/rotate-wms', /^ls\s+-\S*l\S*\s+\/etc\/cron\.daily\/rotate-wms$/], before: '-rwxrwxrwx 1 root root 912 Oct 02 03:11 /etc/cron.daily/rotate-wms', after: '-rwxr-xr-x 1 root root 912 Oct 02 03:11 /etc/cron.daily/rotate-wms', fix: ['chmod 755 /etc/cron.daily/rotate-wms', /^chmod\s+(0?755|0?750|0?700|o-w|go-w|g-w,o-w)\s+\/etc\/cron\.daily\/rotate-wms$/], submit: ['Submit the octal mode the script had before your fix.', /^0?777$/, '777'] },
      { name: '/tmp missing sticky bit', inspect: ['ls -ld /tmp', /^ls\s+-\S*d\S*\s+\/tmp\/?$/], before: 'drwxrwxrwx 18 root root 4096 Dec  2 13:00 /tmp', after: 'drwxrwxrwt 18 root root 4096 Dec  2 13:00 /tmp', fix: ['chmod 1777 /tmp', /^chmod\s+(1777|\+t|o\+t|a\+t)\s+\/tmp\/?$/] },
    ] },
    { org: 'Fabrikam Bank', host: 'atm-gw01', baseline: 'PCI Hardening Standard', findings: [
      { name: 'GTFOBins SUID on find', inspect: ['find / -perm -4000 -type f 2>/dev/null', /^find\s+\/(?=.*-perm\s+(-4000|-u=s|\/4000|\/u=s))/], before: '/usr/bin/passwd\n/usr/bin/sudo\n/usr/bin/su\n/usr/bin/find\n/usr/bin/mount', after: '/usr/bin/passwd\n/usr/bin/sudo\n/usr/bin/su\n/usr/bin/mount', fix: ['chmod u-s /usr/bin/find', /^chmod\s+(u-s|a-s|-s|0?755)\s+\/usr\/bin\/find$/], submit: ['Submit the full path of the binary that should not be SUID (it allows a root shell via -exec).', /^\/usr\/bin\/find$/, '/usr/bin/find'] },
    ] },
    { org: 'Tailspin Toys', host: 'shop-web03', baseline: 'Web Tier Baseline', findings: [
      { name: 'Over-broad sudo rule', inspect: ['cat /etc/sudoers.d/deploy', /^(cat|grep\b.*)\s*\/etc\/sudoers\.d\/deploy$/], before: 'deploy ALL=(ALL) NOPASSWD: ALL', after: 'deploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart shop-web', fix: ["echo 'deploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart shop-web' > /etc/sudoers.d/deploy", /^echo\s+.*deploy\s+ALL=\(root\)\s+NOPASSWD:\s+\/usr\/bin\/systemctl\s+restart\s+shop-web.*>\s*\/etc\/sudoers\.d\/deploy$/], submit: ['Submit the user that currently has unrestricted passwordless sudo.', /^deploy$/i, 'deploy'] },
      { name: 'Web root writable by the web server user', inspect: ['ls -ld /var/www/shop', /^ls\s+-\S*d\S*\s+\/var\/www\/shop\/?$/], before: 'drwxrwxr-x 9 www-data www-data 4096 Nov 30 12:00 /var/www/shop', after: 'drwxr-xr-x 9 root root 4096 Nov 30 12:00 /var/www/shop', fix: ['chown -R root:root /var/www/shop', /^chown\s+(-R\s+)?root(:root)?\s+\/var\/www\/shop\/?$/] },
    ] },
    { org: 'Adatum Energy', host: 'hist-gw', baseline: 'OT Linux Baseline', findings: [
      { name: 'Empty passwords allowed over SSH', inspect: ['grep PermitEmptyPasswords /etc/ssh/sshd_config', /^grep\b.*PermitEmptyPasswords.*\/etc\/ssh\/sshd_config$/], before: 'PermitEmptyPasswords yes', after: 'PermitEmptyPasswords no', fix: ["sed -i 's/^PermitEmptyPasswords yes/PermitEmptyPasswords no/' /etc/ssh/sshd_config", /^sed\s+-i\b.*PermitEmptyPasswords.*no.*\/etc\/ssh\/sshd_config$/] },
      { name: 'Account with an empty password', inspect: ["awk -F: '($2 == \"\") {print $1}' /etc/shadow", /^awk\b.*\/etc\/shadow$/], before: 'opsview', after: '', fix: ['passwd -l opsview', /^(passwd\s+-l|usermod\s+-L)\s+opsview$/], submit: ['Submit the account that has no password set.', /^opsview$/i, 'opsview'] },
    ] },
    { org: 'Litware Labs', host: 'ci-runner07', baseline: 'Build Infrastructure Standard', findings: [
      { name: 'Docker socket exposed to all users', inspect: ['ls -l /var/run/docker.sock', /^ls\s+-\S*l\S*\s+\/var\/run\/docker\.sock$/], before: 'srw-rw-rw- 1 root docker 0 Dec  2 08:00 /var/run/docker.sock', after: 'srw-rw---- 1 root docker 0 Dec  2 08:00 /var/run/docker.sock', fix: ['chmod 660 /var/run/docker.sock', /^chmod\s+(0?660|o-rw|o-rwx|o=)\s+\/var\/run\/docker\.sock$/], submit: ['Submit the group that should be the only non-root group with socket access.', /^docker$/i, 'docker'] },
      { name: 'Unneeded service listening', inspect: ['ss -tlnp', /^(ss|netstat)\s+-[a-z]*l[a-z]*/], before: 'LISTEN 0 128 0.0.0.0:22   users:(("sshd",pid=711))\nLISTEN 0 64  0.0.0.0:111  users:(("rpcbind",pid=640))\nLISTEN 0 128 0.0.0.0:2375 users:(("dockerd",pid=902))', after: 'LISTEN 0 128 0.0.0.0:22   users:(("sshd",pid=711))\nLISTEN 0 64  0.0.0.0:111  users:(("rpcbind",pid=640))', fix: ["sed -i 's/ -H tcp:\\/\\/0.0.0.0:2375//' /lib/systemd/system/docker.service", /^(systemctl\s+edit\s+docker\b.*2375|sed\s+-i\b.*2375.*(daemon\.json|docker\.service))/], submit: ['Submit the TCP port of the unauthenticated Docker API.', /^2375$/, '2375'] },
    ] },
    { org: 'Proseware Insurance', host: 'claims-db02', baseline: 'Database Server Baseline', findings: [
      { name: 'Audit daemon disabled', inspect: ['systemctl is-enabled auditd', /^systemctl\s+(is-enabled|status|is-active)\s+auditd$/], before: 'disabled', after: 'enabled', fix: ['systemctl enable --now auditd', /^systemctl\s+enable\s+(--now\s+)?auditd$/] },
      { name: 'No audit rule for /etc/passwd changes', inspect: ['auditctl -l', /^auditctl\s+-l$/], before: 'No rules', after: '-w /etc/passwd -p wa -k identity', fix: ['auditctl -w /etc/passwd -p wa -k identity', /^auditctl\s+-w\s+\/etc\/passwd\s+-p\s+wa\b/] },
    ] },
    { org: 'Woodgrove Retail', host: 'pos-hub01', baseline: 'PCI DSS 4.0 Req. 2', findings: [
      { name: 'Default vendor account still active', inspect: ['grep -E "^(pi|admin|vendor):" /etc/passwd', /^grep\b.*\/etc\/passwd$/], before: 'vendor:x:1001:1001:POS Vendor:/home/vendor:/bin/bash', after: 'vendor:x:1001:1001:POS Vendor:/home/vendor:/usr/sbin/nologin', fix: ['usermod -L -s /usr/sbin/nologin vendor', /^usermod\s+(?=.*-L)(?=.*-s\s+\/usr\/sbin\/nologin).*vendor$/], submit: ['Submit the default vendor account name.', /^vendor$/i, 'vendor'] },
      { name: 'Insecure umask', inspect: ['grep -i umask /etc/login.defs', /^grep\b.*umask.*\/etc\/login\.defs$/i], before: 'UMASK 000', after: 'UMASK 027', fix: ["sed -i 's/^UMASK.*/UMASK 027/' /etc/login.defs", /^sed\s+-i\b.*UMASK\s+0?27.*\/etc\/login\.defs$/] },
    ] },
    { org: 'Wide World Importers', host: 'edi-gw', baseline: 'Internet-Facing Host Standard', findings: [
      { name: 'IPv4 forwarding enabled on a non-router', inspect: ['sysctl net.ipv4.ip_forward', /^sysctl\s+net\.ipv4\.ip_forward$/], before: 'net.ipv4.ip_forward = 1', after: 'net.ipv4.ip_forward = 0', fix: ['sysctl -w net.ipv4.ip_forward=0', /^sysctl\s+-w\s+net\.ipv4\.ip_forward=0$/] },
      { name: 'Source-routed packets accepted', inspect: ['sysctl net.ipv4.conf.all.accept_source_route', /^sysctl\s+net\.ipv4\.conf\.all\.accept_source_route$/], before: 'net.ipv4.conf.all.accept_source_route = 1', after: 'net.ipv4.conf.all.accept_source_route = 0', fix: ['sysctl -w net.ipv4.conf.all.accept_source_route=0', /^sysctl\s+-w\s+net\.ipv4\.conf\.all\.accept_source_route=0$/] },
      { name: 'Kernel not patched', inspect: ['uname -r', /^uname\s+-r$/], before: '5.4.0-42-generic   (vendor advisory: 5.4.0-42 is affected by multiple privilege-escalation CVEs; fixed in 5.4.0-200)', after: '5.4.0-200-generic', fix: ['apt-get install --only-upgrade linux-image-generic', /^(apt(-get)?\s+(install\s+--only-upgrade\s+linux-image|upgrade|full-upgrade|dist-upgrade))/], submit: ['Submit the running kernel version before patching.', /^5\.4\.0-42(-generic)?$/, '5.4.0-42-generic'] },
    ] },
    { org: 'Trey Research', host: 'lims-web', baseline: 'NIST 800-53 CM-7 Least Functionality', findings: [
      { name: 'SELinux in permissive mode', inspect: ['getenforce', /^(getenforce|sestatus)$/], before: 'Permissive', after: 'Enforcing', fix: ['setenforce 1', /^setenforce\s+(1|Enforcing)$/i], submit: ['Submit the SELinux mode before your fix.', /^permissive$/i, 'Permissive'] },
      { name: 'Unused compilers installed on a production host', inspect: ['which gcc cc make', /^(which|command\s+-v)\s+gcc\b/], before: '/usr/bin/gcc\n/usr/bin/cc\n/usr/bin/make', after: '', fix: ['dnf remove -y gcc make', /^(dnf|yum|apt(-get)?)\s+(remove|purge|erase)\b.*gcc/] },
    ] },
  ];
  HARDEN.forEach((v, i) => {
    const commands = [];
    const objectives = [];
    const solution = [];
    const hints = [];
    v.findings.forEach((f, k) => {
      const flag = 'fix' + k;
      commands.push({ match: f.fix[1], output: '', sets: [flag] });
      commands.push({ match: f.inspect[1], unless: flag, output: f.before });
      commands.push({ match: f.inspect[1], if: flag, output: f.after || '(no results)' });
      objectives.push({ id: 'i' + k, text: 'Inspect: ' + f.name + '.', check: { cmd: f.inspect[1] } });
      solution.push(f.inspect[0]);
      if (f.submit) { objectives.push({ id: 's' + k, text: f.submit[0], check: { submit: f.submit[1] } }); solution.push('submit ' + f.submit[2]); }
      objectives.push({ id: 'f' + k, text: 'Fix: ' + f.name + '.', check: { cmd: f.fix[1] } });
      solution.push(f.fix[0]);
      hints.push('Finding ' + (k + 1) + ': inspect with "' + f.inspect[0] + '" and fix with "' + f.fix[0] + '".');
    });
    const findingList = v.findings.map((f) => '[FAIL] ' + f.name).join('\n');
    const rem = K.choice('r1', 'How do you keep ' + v.host + ' from drifting back to an insecure state?', 'Apply the baseline through configuration management (e.g., Ansible/Puppet/GPO) with scheduled compliance scans and change control', ['Re-check the host manually once a year', 'Take a VM snapshot and restore it whenever someone complains', 'Disable logging to avoid alert fatigue'], 'Secure baselines must be enforced and monitored continuously: configuration management re-applies the desired state and compliance scanning detects drift; changes go through change management.', (i + 1) % 4);
    objectives.push({ id: 'or', text: 'Choose the sustainment control in the Remediation panel.', check: { choice: 'r1' } });
    solution.push('rem:r1:' + rem.correct);
    K.add({
      title: 'Hardening: ' + v.host + ' vs ' + v.baseline,
      domain: 3, difficulty: K.diff(i), estMinutes: 12 + v.findings.length * 4,
      tags: ['hardening', 'baseline', 'least privilege'].concat(v.findings.map((f) => f.fix[0].split(' ')[0])),
      scenario: v.org + ' is onboarding ' + v.host + ' to the "' + v.baseline + '" baseline. The pre-audit scan reported ' + v.findings.length + ' failure(s). Inspect each finding, fix it in place, and re-run the inspection to verify. Changes are pre-approved under the current change window.',
      topology: '  Admins (mgmt VLAN) ──ssh──> ' + v.host + '\n  Baseline: ' + v.baseline,
      artifact: { title: 'Pre-audit findings', content: findingList },
      prompt: 'root@' + v.host + ':~#',
      files: {},
      commands,
      objectives,
      remediation: [rem],
      hints: hints.concat(['Re-run each inspect command after fixing to see the compliant state.']),
      solution,
      debrief: 'You remediated: ' + v.findings.map((f) => f.name).join('; ') + '. Exam tie-ins: secure baselines, hardening, least privilege, configuration enforcement and drift detection.',
    });
  });

  /* ----------------------------------------------------------------------
     B. DEFAULT-DENY FIREWALL BUILDS
     ---------------------------------------------------------------------- */
  const FW = [
    { org: 'Northwind Health', host: 'mail-gw01', role: 'mail relay', allow: [['tcp', 25, null, 'SMTP from anywhere'], ['tcp', 587, null, 'mail submission from anywhere'], ['tcp', 993, '10.40.0.0/16', 'IMAPS from the clinic network']] },
    { org: 'Contoso Logistics', host: 'dns-int01', role: 'internal DNS resolver', allow: [['udp', 53, '10.22.0.0/16', 'DNS queries (UDP) from internal'], ['tcp', 53, '10.22.0.0/16', 'DNS over TCP from internal']] },
    { org: 'Fabrikam Bank', host: 'core-db01', role: 'PostgreSQL database', allow: [['tcp', 5432, '10.50.20.0/24', 'PostgreSQL from the app tier only']] },
    { org: 'Tailspin Toys', host: 'shop-web01', role: 'public web server', allow: [['tcp', 443, null, 'HTTPS from anywhere'], ['tcp', 80, null, 'HTTP (redirect to HTTPS) from anywhere']] },
    { org: 'Adatum Energy', host: 'vpn-edge01', role: 'WireGuard VPN gateway', allow: [['udp', 51820, null, 'WireGuard from anywhere']] },
    { org: 'Litware Labs', host: 'dc01', role: 'domain controller', allow: [['tcp', 88, '10.70.0.0/16', 'Kerberos'], ['tcp', 636, '10.70.0.0/16', 'LDAPS'], ['udp', 53, '10.70.0.0/16', 'DNS']] },
    { org: 'Proseware Insurance', host: 'syslog01', role: 'central log collector', allow: [['udp', 514, '192.168.50.0/24', 'syslog from server VLAN'], ['tcp', 6514, '192.168.50.0/24', 'syslog over TLS']] },
    { org: 'Woodgrove Retail', host: 'ntp01', role: 'internal NTP server', allow: [['udp', 123, '10.31.0.0/16', 'NTP from stores']] },
    { org: 'Wide World Importers', host: 'files01', role: 'SMB file server', allow: [['tcp', 445, '10.90.10.0/24', 'SMB from the office VLAN only']] },
    { org: 'Trey Research', host: 'nms-target07', role: 'monitored appliance (SNMPv3)', allow: [['udp', 161, '10.55.99.10/32', 'SNMPv3 from the NMS only']] },
  ];
  FW.forEach((v, i) => {
    const mgmt = '10.0.99.0/24';
    const objectives = [
      { id: 'o1', text: 'List the current INPUT chain with line numbers.', check: { cmd: /^iptables\s+(?=.*-L)/ } },
      { id: 'o2', text: 'Allow ESTABLISHED,RELATED return traffic.', check: { cmd: /^iptables\s+(?=.*-[AI]\s+INPUT)(?=.*(--state|--ctstate)\s+\S*ESTABLISHED)(?=.*-j\s+ACCEPT)/ } },
      { id: 'o3', text: 'Allow loopback traffic.', check: { cmd: /^iptables\s+(?=.*-[AI]\s+INPUT)(?=.*-i\s+lo\b)(?=.*-j\s+ACCEPT)/ } },
      { id: 'o4', text: 'Allow SSH (tcp/22) only from the management subnet ' + mgmt + '.', check: { cmd: /^iptables\s+(?=.*-[AI]\s+INPUT)(?=.*-p\s+tcp)(?=.*--dport\s+22\b)(?=.*-s\s+10\.0\.99\.0\/24)(?=.*-j\s+ACCEPT)/ } },
    ];
    const solution = ['iptables -L INPUT -n --line-numbers', 'iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT', 'iptables -A INPUT -i lo -j ACCEPT', 'iptables -A INPUT -p tcp -s ' + mgmt + ' --dport 22 -j ACCEPT'];
    v.allow.forEach(([proto, port, src, what], k) => {
      const srcPart = src ? '(?=.*-s\\s+' + K.esc(src) + ')' : '(?!.*-s\\s)';
      objectives.push({ id: 'a' + k, text: 'Allow ' + what + ' (' + proto + '/' + port + (src ? ' from ' + src : '') + ').', check: { cmd: new RegExp('^iptables\\s+(?=.*-[AI]\\s+INPUT)(?=.*-p\\s+' + proto + ')(?=.*--dport\\s+' + port + '\\b)' + srcPart + '(?=.*-j\\s+ACCEPT)') } });
      solution.push('iptables -A INPUT -p ' + proto + (src ? ' -s ' + src : '') + ' --dport ' + port + ' -j ACCEPT');
    });
    objectives.push({ id: 'o5', text: 'Set the INPUT default policy to DROP.', check: { cmd: /^iptables\s+-P\s+INPUT\s+DROP$/ } });
    solution.push('iptables -P INPUT DROP', 'iptables -S INPUT');
    if (i >= 7) {
      objectives.push({ id: 'o6', text: 'Log anything that is about to be dropped (append a LOG rule at the end of INPUT).', check: { cmd: /^iptables\s+(?=.*-A\s+INPUT)(?=.*-j\s+LOG)/ } });
      solution.splice(solution.length - 2, 0, 'iptables -A INPUT -j LOG');
    }
    const qs = [
      ['Why add ESTABLISHED,RELATED before switching the policy to DROP?', 'So replies to connections the host initiated (and your existing SSH session) are not dropped by the new default policy', ['Because iptables requires at least one rule before -P', 'To speed up DNS resolution', 'Because RELATED traffic is always malicious'], 'Stateful filtering tracks connections; allowing ESTABLISHED,RELATED keeps return traffic flowing so you only need explicit rules for new inbound connections.'],
      ['What does a default policy of DROP implement?', 'Implicit deny: anything not explicitly allowed is blocked', ['Explicit allow for all management traffic', 'Logging of all accepted packets', 'Network address translation'], 'Implicit deny is the baseline for least-privilege network access; only enumerated services are reachable.'],
      ['Why restrict SSH to ' + mgmt + ' instead of allowing it from anywhere?', 'It shrinks the attack surface: management planes should only be reachable from a dedicated, monitored management network', ['SSH cannot traverse NAT', 'It makes SSH faster', 'SSH is encrypted, so the source does not matter'], 'Encryption does not prevent brute force or exploitation of the daemon. Isolating management access is a core secure-architecture control.'],
    ];
    const q = qs[i % 3];
    const rem = K.choice('r1', q[0], q[1], q[2], q[3], i % 4);
    objectives.push({ id: 'or', text: 'Answer the design question in the Remediation panel.', check: { choice: 'r1' } });
    solution.push('rem:r1:' + rem.correct);
    K.add({
      title: 'Firewall Build: Default-Deny for the ' + v.role.replace(/^\w/, (c) => c.toUpperCase()),
      domain: 3, difficulty: K.diff(i), estMinutes: 14 + v.allow.length * 2,
      tags: ['iptables', 'implicit deny', 'ACL', v.role],
      scenario: v.org + ' is deploying ' + v.host + ' as a ' + v.role + '. The host firewall is wide open (policy ACCEPT, no rules). Build a least-privilege ruleset: stateful return traffic, loopback, SSH from ' + mgmt + ' only, and exactly the service ports in the policy below. Then flip the default policy to DROP without locking yourself out.',
      topology: '  Mgmt VLAN ' + mgmt + ' ──22──> ' + v.host + '\n' + v.allow.map(([p, port, src, w]) => '  ' + (src || 'any').padEnd(18) + '──' + p + '/' + port + '──> ' + v.host + '   (' + w + ')').join('\n'),
      artifact: { title: 'Firewall policy', content: 'Inbound default: DENY\n' + v.allow.map(([p, port, src, w]) => 'ALLOW ' + p + '/' + port + ' from ' + (src || 'any') + '  # ' + w).join('\n') + '\nALLOW tcp/22 from ' + mgmt + '  # management\nALLOW lo, ESTABLISHED/RELATED' + (i >= 7 ? '\nLOG all packets reaching the end of INPUT' : '') },
      prompt: 'root@' + v.host + ':~#',
      iptables: { INPUT: 'ACCEPT', OUTPUT: 'ACCEPT', FORWARD: 'DROP' },
      files: {},
      commands: [],
      objectives,
      remediation: [rem],
      hints: ['iptables -L INPUT -n --line-numbers  then  iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT', 'Service rules look like: iptables -A INPUT -p <tcp|udp> [-s <cidr>] --dport <port> -j ACCEPT', 'Finish with: iptables -P INPUT DROP' + (i >= 7 ? ' (add iptables -A INPUT -j LOG first)' : '')],
      solution,
      debrief: 'You built a stateful, default-deny host firewall for a ' + v.role + '. Exam tie-ins: implicit deny, ACL ordering, stateful inspection, secure management access, and port/protocol knowledge (' + v.allow.map((a) => a[0] + '/' + a[1]).join(', ') + ').',
    });
  });

  /* ----------------------------------------------------------------------
     C. CLOUD CONFIGURATION REVIEW (simulated AWS CLI)
     ---------------------------------------------------------------------- */
  const CLOUD = [
    { org: 'Northwind Health', title: 'Public S3 Bucket with Patient Exports', inspect: ['aws s3api get-bucket-policy --bucket nw-exports-prod', /^aws\s+s3api\s+get-bucket-policy\s+--bucket\s+nw-exports-prod$/], before: '{"Policy":"{\\"Statement\\":[{\\"Sid\\":\\"tmp-share\\",\\"Effect\\":\\"Allow\\",\\"Principal\\":\\"*\\",\\"Action\\":\\"s3:GetObject\\",\\"Resource\\":\\"arn:aws:s3:::nw-exports-prod/*\\"}]}"}',
      ask: 'Submit the Principal value that makes the bucket public.', ans: /^"?\*"?$/, ansText: '*',
      fix: ['aws s3api put-public-access-block --bucket nw-exports-prod --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true', /^aws\s+s3api\s+put-public-access-block\s+(?=.*--bucket\s+nw-exports-prod)(?=.*BlockPublicPolicy=true)(?=.*RestrictPublicBuckets=true)/], after: 'PublicAccessBlockConfiguration: all four settings = true',
      verify: ['aws s3api get-public-access-block --bucket nw-exports-prod', /^aws\s+s3api\s+get-public-access-block\s+--bucket\s+nw-exports-prod$/], vBefore: 'An error occurred (NoSuchPublicAccessBlockConfiguration)', vAfter: '{"PublicAccessBlockConfiguration":{"BlockPublicAcls":true,"IgnorePublicAcls":true,"BlockPublicPolicy":true,"RestrictPublicBuckets":true}}',
      good: 'Enable account-level S3 Block Public Access, share data via pre-signed URLs, and add a CSPM rule to alert on public buckets' },
    { org: 'Contoso Logistics', title: 'SSH Open to the Internet in a Security Group', inspect: ['aws ec2 describe-security-groups --group-ids sg-0a12b34c', /^aws\s+ec2\s+describe-security-groups\b.*sg-0a12b34c/], before: 'IpPermissions:\n  - IpProtocol: tcp  FromPort: 22  ToPort: 22  IpRanges: [ { CidrIp: 0.0.0.0/0, Description: "temp vendor access" } ]\n  - IpProtocol: tcp  FromPort: 443 ToPort: 443 IpRanges: [ { CidrIp: 0.0.0.0/0 } ]',
      ask: 'Submit the CIDR that exposes SSH to everyone.', ans: /^0\.0\.0\.0\/0$/, ansText: '0.0.0.0/0',
      fix: ['aws ec2 revoke-security-group-ingress --group-id sg-0a12b34c --protocol tcp --port 22 --cidr 0.0.0.0/0', /^aws\s+ec2\s+revoke-security-group-ingress\s+(?=.*--group-id\s+sg-0a12b34c)(?=.*--port\s+22\b)(?=.*--cidr\s+0\.0\.0\.0\/0)/], after: '{"Return": true}',
      verify: ['aws ec2 describe-security-groups --group-ids sg-0a12b34c', null], vBefore: null, vAfter: 'IpPermissions:\n  - IpProtocol: tcp  FromPort: 443 ToPort: 443 IpRanges: [ { CidrIp: 0.0.0.0/0 } ]',
      good: 'Remove the rule and use SSM Session Manager or a bastion with MFA instead of exposing SSH' },
    { org: 'Fabrikam Bank', title: 'Root Account Without MFA', inspect: ['aws iam get-account-summary', /^aws\s+iam\s+get-account-summary$/], before: '{"SummaryMap":{"AccountMFAEnabled":0,"AccountAccessKeysPresent":1,"Users":42,"MFADevicesInUse":35}}\n(credential report: root access key AKIAROOTEXAMPLE01, last used 2026-11-30)',
      ask: 'Submit the value of AccountAccessKeysPresent (root access keys present).', ans: /^1$/, ansText: '1',
      fix: ['aws iam delete-access-key --access-key-id AKIAROOTEXAMPLE01', /^aws\s+iam\s+delete-access-key\s+--access-key-id\s+AKIAROOTEXAMPLE01$/], after: '',
      verify: ['aws iam get-account-summary', null], vBefore: null, vAfter: '{"SummaryMap":{"AccountMFAEnabled":0,"AccountAccessKeysPresent":0,"Users":42,"MFADevicesInUse":35}}',
      good: 'Delete root access keys, enable hardware MFA on root, lock credentials in a safe and use federated IAM roles for daily work' },
    { org: 'Tailspin Toys', title: 'Over-Privileged CI User', inspect: ['aws iam list-attached-user-policies --user-name ci-deployer', /^aws\s+iam\s+list-attached-user-policies\s+--user-name\s+ci-deployer$/], before: '{"AttachedPolicies":[{"PolicyName":"AdministratorAccess","PolicyArn":"arn:aws:iam::aws:policy/AdministratorAccess"}]}',
      ask: 'Submit the name of the managed policy that violates least privilege.', ans: /^administratoraccess$/i, ansText: 'AdministratorAccess',
      fix: ['aws iam detach-user-policy --user-name ci-deployer --policy-arn arn:aws:iam::aws:policy/AdministratorAccess', /^aws\s+iam\s+detach-user-policy\s+(?=.*--user-name\s+ci-deployer)(?=.*AdministratorAccess)/], after: '',
      verify: ['aws iam list-attached-user-policies --user-name ci-deployer', null], vBefore: null, vAfter: '{"AttachedPolicies":[{"PolicyName":"ci-deploy-shop-only"}]}',
      good: 'Replace it with a scoped role assumed via OIDC from the CI system (no long-lived keys), limited to the deploy actions/resources needed' },
    { org: 'Adatum Energy', title: 'CloudTrail Logging Stopped', inspect: ['aws cloudtrail get-trail-status --name org-trail', /^aws\s+cloudtrail\s+get-trail-status\s+--name\s+org-trail$/], before: '{"IsLogging":false,"LatestDeliveryTime":"2026-11-28T02:14:00Z","StopLoggingTime":"2026-11-28T02:14:07Z"}',
      ask: 'Submit the UTC date logging was stopped (YYYY-MM-DD).', ans: /^2026-11-28$/, ansText: '2026-11-28',
      fix: ['aws cloudtrail start-logging --name org-trail', /^aws\s+cloudtrail\s+start-logging\s+--name\s+org-trail$/], after: '',
      verify: ['aws cloudtrail get-trail-status --name org-trail', null], vBefore: null, vAfter: '{"IsLogging":true,"LatestDeliveryTime":"2026-12-02T14:05:00Z"}',
      good: 'Restart logging, investigate who called StopLogging (it is an attacker defense-evasion step), and protect the trail with an SCP denying StopLogging/DeleteTrail' },
    { org: 'Litware Labs', title: 'Unencrypted EBS Volumes', inspect: ['aws ec2 describe-volumes --filters Name=encrypted,Values=false', /^aws\s+ec2\s+describe-volumes\b.*encrypted,Values=false/], before: 'Volumes:\n  - VolumeId: vol-0f1e2d3c4b5a69788  Size: 500  Encrypted: false  Attachments: [ i-0build07 ]\n  - VolumeId: vol-0aa11bb22cc33dd44  Size: 100  Encrypted: false  Attachments: []',
      ask: 'Submit the VolumeId attached to an instance.', ans: /^vol-0f1e2d3c4b5a69788$/, ansText: 'vol-0f1e2d3c4b5a69788',
      fix: ['aws ec2 enable-ebs-encryption-by-default', /^aws\s+ec2\s+enable-ebs-encryption-by-default$/], after: '{"EbsEncryptionByDefault": true}',
      verify: ['aws ec2 get-ebs-encryption-by-default', /^aws\s+ec2\s+get-ebs-encryption-by-default$/], vBefore: '{"EbsEncryptionByDefault": false}', vAfter: '{"EbsEncryptionByDefault": true}',
      good: 'Enable encryption by default with a KMS key, then migrate existing volumes via encrypted snapshot copies' },
    { org: 'Proseware Insurance', title: 'IMDSv1 Allowed on Web Instances', inspect: ['aws ec2 describe-instances --instance-ids i-0claims01 --query "Reservations[].Instances[].MetadataOptions"', /^aws\s+ec2\s+describe-instances\b.*i-0claims01/], before: '[{"HttpTokens":"optional","HttpEndpoint":"enabled","HttpPutResponseHopLimit":1}]',
      ask: 'Submit the HttpTokens value that allows IMDSv1.', ans: /^optional$/i, ansText: 'optional',
      fix: ['aws ec2 modify-instance-metadata-options --instance-id i-0claims01 --http-tokens required', /^aws\s+ec2\s+modify-instance-metadata-options\s+(?=.*--instance-id\s+i-0claims01)(?=.*--http-tokens\s+required)/], after: '{"InstanceId":"i-0claims01","InstanceMetadataOptions":{"HttpTokens":"required"}}',
      verify: ['aws ec2 describe-instances --instance-ids i-0claims01 --query "Reservations[].Instances[].MetadataOptions"', null], vBefore: null, vAfter: '[{"HttpTokens":"required","HttpEndpoint":"enabled","HttpPutResponseHopLimit":1}]',
      good: 'Require IMDSv2 (session tokens) fleet-wide, which blunts SSRF-based credential theft' },
    { org: 'Woodgrove Retail', title: 'Stale Access Keys', inspect: ['aws iam list-access-keys --user-name pos-sync', /^aws\s+iam\s+list-access-keys\s+--user-name\s+pos-sync$/], before: '{"AccessKeyMetadata":[{"AccessKeyId":"AKIAPOSSYNC0000OLD","Status":"Active","CreateDate":"2023-02-14T09:00:00Z"}]}',
      ask: 'Submit the year the active key was created.', ans: /^2023$/, ansText: '2023',
      fix: ['aws iam update-access-key --user-name pos-sync --access-key-id AKIAPOSSYNC0000OLD --status Inactive', /^aws\s+iam\s+update-access-key\s+(?=.*--access-key-id\s+AKIAPOSSYNC0000OLD)(?=.*--status\s+Inactive)/], after: '',
      verify: ['aws iam list-access-keys --user-name pos-sync', null], vBefore: null, vAfter: '{"AccessKeyMetadata":[{"AccessKeyId":"AKIAPOSSYNC0000OLD","Status":"Inactive"},{"AccessKeyId":"AKIAPOSSYNC2026NEW","Status":"Active","CreateDate":"2026-12-02"}]}',
      good: 'Rotate on a schedule (≤90 days) or replace keys with an IAM role, deactivating before deleting to catch dependencies' },
    { org: 'Wide World Importers', title: 'KMS Key Policy Allows Any Account', inspect: ['aws kms get-key-policy --key-id alias/edi-data --policy-name default', /^aws\s+kms\s+get-key-policy\b.*alias\/edi-data/], before: '{"Statement":[{"Sid":"AllowUse","Effect":"Allow","Principal":{"AWS":"*"},"Action":["kms:Decrypt","kms:Encrypt"],"Resource":"*"}]}',
      ask: 'Submit the KMS action in the policy that would let outsiders read encrypted data.', ans: /^kms:decrypt$/i, ansText: 'kms:Decrypt',
      fix: ['aws kms put-key-policy --key-id alias/edi-data --policy-name default --policy file://least-privilege.json', /^aws\s+kms\s+put-key-policy\s+(?=.*alias\/edi-data)(?=.*--policy\s+file:\/\/\S+)/], after: '',
      verify: ['aws kms get-key-policy --key-id alias/edi-data --policy-name default', null], vBefore: null, vAfter: '{"Statement":[{"Sid":"AllowEdiRole","Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111122223333:role/edi-processor"},"Action":["kms:Decrypt","kms:Encrypt"],"Resource":"*"}]}',
      good: 'Scope the key policy to specific roles in your account, separate key administrators from key users, and audit kms:Decrypt in CloudTrail' },
    { org: 'Trey Research', title: 'RDS Snapshot Shared Publicly', inspect: ['aws rds describe-db-snapshot-attributes --db-snapshot-identifier lims-2026-11-30', /^aws\s+rds\s+describe-db-snapshot-attributes\b.*lims-2026-11-30/], before: '{"DBSnapshotAttributesResult":{"DBSnapshotAttributes":[{"AttributeName":"restore","AttributeValues":["all"]}]}}',
      ask: 'Submit the AttributeValues entry that makes the snapshot public.', ans: /^"?all"?$/i, ansText: 'all',
      fix: ['aws rds modify-db-snapshot-attribute --db-snapshot-identifier lims-2026-11-30 --attribute-name restore --values-to-remove all', /^aws\s+rds\s+modify-db-snapshot-attribute\s+(?=.*lims-2026-11-30)(?=.*--values-to-remove\s+all)/], after: '',
      verify: ['aws rds describe-db-snapshot-attributes --db-snapshot-identifier lims-2026-11-30', null], vBefore: null, vAfter: '{"DBSnapshotAttributesResult":{"DBSnapshotAttributes":[{"AttributeName":"restore","AttributeValues":[]}]}}',
      good: 'Remove public sharing, encrypt snapshots with a customer-managed KMS key (encrypted snapshots cannot be made public), and alert on ModifyDBSnapshotAttribute' },
  ];
  CLOUD.forEach((v, i) => {
    const commands = [
      { match: v.fix[1], output: v.after, sets: ['fixed'] },
      { match: v.inspect[1], unless: 'fixed', output: v.before },
      { match: v.inspect[1], if: 'fixed', output: v.vAfter },
    ];
    if (v.verify[1]) {
      commands.push({ match: v.verify[1], unless: 'fixed', output: v.vBefore });
      commands.push({ match: v.verify[1], if: 'fixed', output: v.vAfter });
    }
    commands.push({ match: /^aws\s+sts\s+get-caller-identity$/, output: '{"Account":"111122223333","Arn":"arn:aws:iam::111122223333:role/SecurityAudit"}' });
    commands.push({ match: /^aws\b/, output: 'Simulated AWS CLI: this call is not part of the scenario. Use the commands from the objectives or the hints.' });
    const objectives = [
      { id: 'o1', text: 'Inspect the resource with: ' + v.inspect[0].split(' ').slice(0, 3).join(' ') + ' …', check: { cmd: v.inspect[1] } },
      { id: 'o2', text: v.ask, check: { submit: v.ans } },
      { id: 'o3', text: 'Remediate the misconfiguration with the AWS CLI.', check: { cmd: v.fix[1] } },
    ];
    const solution = ['aws sts get-caller-identity', v.inspect[0], 'submit ' + v.ansText, v.fix[0], v.verify[0]];
    if (i >= 3) {
      objectives.push({ id: 'o4', text: 'Verify the fix by re-running the inspection.', check: { cmd: v.verify[1] || v.inspect[1] } });
    }
    const rem = K.choice('r1', 'Which approach BEST prevents this misconfiguration across all accounts?', v.good, ['Ask engineers to double-check settings before going home', 'Rely on the cloud provider to fix customer configurations', 'Disable the cloud console for everyone except the CISO'], 'Under the shared responsibility model the customer owns configuration. Preventive guardrails (SCPs/policies-as-code), secure defaults and continuous CSPM detection scale; provider-side fixes do not cover customer settings.', (i + 2) % 4);
    objectives.push({ id: 'or', text: 'Choose the preventive control in the Remediation panel.', check: { choice: 'r1' } });
    solution.push('rem:r1:' + rem.correct);
    K.add({
      title: 'Cloud Review: ' + v.title,
      domain: 3, difficulty: K.diff(i), estMinutes: 12 + (i % 3) * 3,
      tags: ['aws cli', 'cloud', 'shared responsibility', 'CSPM'],
      scenario: v.org + '\'s cloud security posture tool raised a high-severity finding: "' + v.title + '". You are signed in with the SecurityAudit role plus a break-glass remediation permission. Confirm the finding with the AWS CLI, capture the evidence, remediate it and verify.',
      topology: '  analyst ──AWS CLI (role/SecurityAudit)──> AWS account 111122223333 (prod)\n  Finding source: CSPM rule  →  ticket SEC-' + (7100 + i),
      prompt: 'analyst@cloudshell:~$',
      files: {},
      commands,
      objectives,
      remediation: [rem],
      hints: ['Start with: ' + v.inspect[0], 'Answer: ' + v.ansText, 'Fix with: ' + v.fix[0]],
      solution,
      debrief: 'Finding remediated: ' + v.title + '. Exam tie-ins: shared responsibility, cloud misconfiguration as a top breach cause, least privilege IAM, encryption at rest, logging (CloudTrail), and CSPM/IaC guardrails.',
    });
  });
})();
