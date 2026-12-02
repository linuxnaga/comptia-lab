/* ==========================================================================
   Domain 1.0 General Security Concepts — lab families
   A. PKI certificate triage (10 variants)
   B. Hashing, integrity & password storage (10 variants)
   ========================================================================== */
(function () {
  const K = window.SECPLUS_KIT;

  /* ----------------------------------------------------------------------
     A. PKI CERTIFICATE TRIAGE
     ---------------------------------------------------------------------- */
  function x509Text(c) {
    return [
      'Certificate:',
      '    Data:',
      '        Version: 3 (0x2)',
      '        Serial Number:',
      '            ' + c.serial,
      '        Signature Algorithm: ' + c.sig,
      '        Issuer: ' + c.issuer,
      '        Validity',
      '            Not Before: ' + c.nb,
      '            Not After : ' + c.na,
      '        Subject: ' + c.subject,
      '        Subject Public Key Info:',
      '            Public Key Algorithm: ' + (c.keyAlg || 'rsaEncryption'),
      '                Public-Key: (' + c.bits + ' bit)',
      '                Modulus:',
      '                    00:c4:1f:9a:...:7d:21',
      '                Exponent: 65537 (0x10001)',
      '        X509v3 extensions:',
      '            X509v3 Subject Alternative Name:',
      '                ' + c.san.map((s) => 'DNS:' + s).join(', '),
      '            X509v3 Key Usage: critical',
      '                ' + (c.ku || 'Digital Signature, Key Encipherment'),
      '            X509v3 Extended Key Usage:',
      '                ' + (c.eku || 'TLS Web Server Authentication'),
      '            X509v3 Basic Constraints: critical',
      '                CA:FALSE',
      '            Authority Information Access:',
      '                OCSP - URI:http://ocsp.' + c.domain,
      '                CA Issuers - URI:http://pki.' + c.domain + '/issuing.crt',
      '    Signature Algorithm: ' + c.sig,
      '    Signature Value:',
      '        3a:91:0c:...:e2:5f',
    ].join('\n');
  }

  const CERTS = [
    { org: 'Northwind Health', domain: 'northwind-health.org', host: 'portal.northwind-health.org', file: 'portal.crt', issue: 'expired',
      story: 'Patients report a full-page browser warning on the appointment portal this morning. The help desk suspects "something with the certificate".',
      cert: { na: 'Nov 28 23:59:59 2026 GMT', nb: 'Nov 28 00:00:00 2025 GMT' },
      ask: 'Submit the date the certificate stopped being valid (YYYY-MM-DD).', answer: /^2026-11-28$/,
      rem: { prompt: 'The certificate simply expired. What prevents this from recurring across 300 web properties?', good: 'Automate issuance and renewal (ACME or a certificate lifecycle manager) with expiry monitoring and alerts at 30/14/7 days', bad: ['Buy certificates with a 10-year lifetime', 'Disable certificate validation in the load balancer', 'Switch the portal to HTTP until the next audit'], explain: 'Public CAs cap TLS certificate lifetimes, and those lifetimes keep getting shorter, so manual renewal does not scale. Automated issuance/renewal plus inventory and expiry alerting is the control. Disabling validation or dropping TLS removes confidentiality and authentication.' } },
    { org: 'Contoso Logistics', domain: 'contoso-logistics.com', host: 'track.contoso-logistics.com', file: 'track.crt', issue: 'sha1',
      story: 'A partner integration fails with "certificate signature algorithm not allowed". Their TLS library rejects legacy hashes.',
      cert: { sig: 'sha1WithRSAEncryption' },
      ask: 'Submit the hash algorithm used in the certificate signature.', answer: /^(sha-?1|sha1withrsaencryption)$/i,
      rem: { prompt: 'Why do clients reject SHA-1 signatures on certificates?', good: 'SHA-1 has practical collision attacks, so an attacker could forge a certificate with the same signature', bad: ['SHA-1 produces a 512-bit digest that is too long for TLS', 'SHA-1 is a symmetric cipher and cannot be used for signatures', 'SHA-1 signatures expire automatically after one year'], explain: 'Collision resistance is what makes a signed hash trustworthy. SHA-1 collisions (e.g., SHAttered) make forged certificates feasible, so CAs and browsers require SHA-256 or stronger.' } },
    { org: 'Fabrikam Bank', domain: 'fabrikam-bank.com', host: 'api.fabrikam-bank.com', file: 'api.crt', issue: 'weakkey',
      story: 'The quarterly ASV scan for PCI DSS flagged the payments API with "insufficient public key length".',
      cert: { bits: 1024 },
      ask: 'Submit the RSA public key size in bits.', answer: /^1024(\s*bits?)?$/i,
      rem: { prompt: 'Which replacement key meets current baselines with the best performance for TLS?', good: 'ECDSA P-256 (or RSA 3072) generated fresh, never reusing the old private key', bad: ['RSA 1024 with a new serial number', 'RSA 512 because smaller keys are faster', 'The same key re-signed by a different CA'], explain: 'RSA under 2048 bits is factorable within reach of well-funded attackers. ECC P-256 offers ~128-bit security with small keys and fast handshakes; RSA 3072 is the RSA equivalent. Always generate a new key pair.' } },
    { org: 'Tailspin Toys', domain: 'tailspintoys.com', host: 'shop.tailspintoys.com', file: 'shop.crt', issue: 'md5',
      story: 'A pen-test report lists "Certificate signed with a broken hash algorithm" on the storefront. The certificate came from a legacy internal CA.',
      cert: { sig: 'md5WithRSAEncryption', issuerCn: 'Tailspin Legacy Root 2009' },
      ask: 'Submit the broken hash algorithm used in the signature.', answer: /^(md5|md5withrsaencryption)$/i,
      rem: { prompt: 'The legacy CA itself still signs with MD5. What is the right fix?', good: 'Retire the legacy CA, stand up an issuing CA that signs with SHA-256, and reissue every leaf certificate', bad: ['Keep the CA but shorten leaf lifetimes to 30 days', 'Add the legacy root to every browser trust store', 'Encrypt the certificate file with AES'], explain: 'MD5 collisions were used to forge a rogue CA certificate in 2008. If the CA signs with MD5, every certificate it issues is suspect; the CA must be replaced and leaves reissued.' } },
    { org: 'Adatum Energy', domain: 'adatum-energy.net', host: 'payments.adatum-energy.net', file: 'payments.crt', issue: 'san',
      story: 'After a migration the payments site shows "NET::ERR_CERT_COMMON_NAME_INVALID". The ops team copied the certificate from the main website.',
      cert: { cn: 'www.adatum-energy.net', san: ['www.adatum-energy.net', 'adatum-energy.net'] },
      check: { text: 'Reproduce the browser error with openssl s_client and -verify_hostname.', re: /^openssl\s+s_client\b(?=.*-connect\s+payments\.adatum-energy\.net(:443)?)(?=.*-verify_hostname\s+payments\.adatum-energy\.net)/ },
      checkOut: 'CONNECTED(00000003)\ndepth=0 CN = www.adatum-energy.net\nverify error:num=62:hostname mismatch\n---\nServer certificate\nsubject=CN = www.adatum-energy.net\n---\nVerify return code: 62 (hostname mismatch)',
      ask: 'Submit the verify return code number reported by openssl.', answer: /^62$/,
      rem: { prompt: 'Which certificate design fixes this while keeping one certificate for both sites?', good: 'Reissue with a Subject Alternative Name list containing payments.adatum-energy.net and www.adatum-energy.net', bad: ['Put both names in the Organization (O) field', 'Use a self-signed certificate for payments', 'Disable hostname verification on clients'], explain: 'Clients match the hostname against the SAN extension (the CN is legacy). Multi-domain (SAN) or wildcard certificates cover several names; the O field is not used for matching.' } },
    { org: 'Litware Labs', domain: 'litware.io', host: 'git.litware.io', file: 'git.crt', issue: 'selfsigned',
      story: 'Developers keep clicking through a warning on the internal Git server and CI jobs use "-k" to ignore TLS errors. Security wants it fixed properly.',
      cert: { selfSigned: true },
      check: { text: 'Validate the certificate with openssl verify.', re: /^openssl\s+verify\b.*git\.crt/ },
      checkOut: 'CN = git.litware.io\nerror 18 at 0 depth lookup: self-signed certificate\nerror git.crt: verification failed',
      ask: 'Submit the openssl verify error number.', answer: /^18$/,
      rem: { prompt: 'What is the BEST long-term fix for internal services like this?', good: 'Issue it from the internal enterprise CA whose root is distributed to all managed devices, then remove every "-k/--insecure" flag', bad: ['Teach developers to always click "Proceed anyway"', 'Copy the self-signed cert into every CI job and keep -k for safety', 'Move the Git server to HTTP so no warnings appear'], explain: 'Self-signed certificates cannot be validated against a trust anchor, so users learn to ignore warnings (enabling on-path attacks). An internal PKI with a trusted root provides validation without public CA costs.' } },
    { org: 'Proseware Insurance', domain: 'proseware.co', host: 'claims.proseware.co', file: 'claims.crt', issue: 'chain',
      story: 'Desktop browsers load the claims site fine, but Android apps and the partner\'s Java client fail with "unable to find valid certification path".',
      cert: { issuerCn: 'Proseware Issuing CA G2' },
      files: { 'root.pem': '-----BEGIN CERTIFICATE-----\n(Proseware Root CA)\n-----END CERTIFICATE-----', 'intermediate.pem': '-----BEGIN CERTIFICATE-----\n(Proseware Issuing CA G2, signed by Proseware Root CA)\n-----END CERTIFICATE-----' },
      check: { text: 'Verify the leaf against root.pem only, reproducing the client failure.', re: /^openssl\s+verify\b(?=.*-CAfile\s+root\.pem)(?=.*claims\.crt)/ },
      checkOut: 'CN = claims.proseware.co\nerror 20 at 0 depth lookup: unable to get local issuer certificate\nerror claims.crt: verification failed',
      ask: 'Submit the CN of the CA certificate the server fails to send.', answer: /^proseware issuing ca g2$/i,
      fix: { text: 'Build a full chain file (leaf followed by intermediate) for the web server.', re: /^cat\s+claims\.crt\s+intermediate\.pem\s*>\s*\S+/, out: '' },
      rem: { prompt: 'Why did desktop browsers work while apps failed?', good: 'Browsers often fetch or cache missing intermediates (AIA chasing); strict clients require the server to send the full chain', bad: ['Desktop browsers do not check certificates', 'Android only trusts self-signed certificates', 'Java clients cannot use RSA keys'], explain: 'The server must present leaf + intermediate(s). Browsers may paper over the gap with cached intermediates or AIA fetching, which hides the misconfiguration until a strict client connects.' } },
    { org: 'Woodgrove Retail', domain: 'woodgrove.shop', host: 'checkout.woodgrove.shop', file: 'checkout.crt', issue: 'tls1',
      story: 'The certificate itself is compliant, but a PCI assessor says the checkout server still negotiates deprecated protocol versions. Find the weakest protocol it accepts and harden the nginx configuration.',
      cert: {},
      files: { 'nginx.conf': 'server {\n    listen 443 ssl;\n    server_name checkout.woodgrove.shop;\n    ssl_certificate     /etc/nginx/tls/checkout.crt;\n    ssl_certificate_key /etc/nginx/tls/checkout.key;\n    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\n    ssl_ciphers HIGH:!aNULL:!MD5;\n}' },
      check: { text: 'Probe the server with openssl s_client forcing TLS 1.0 (-tls1).', re: /^openssl\s+s_client\b(?=.*-connect\s+checkout\.woodgrove\.shop(:443)?)(?=.*-tls1(\s|$))/ },
      checkOut: 'CONNECTED(00000003)\n---\nNew, TLSv1, Cipher is ECDHE-RSA-AES256-SHA\nSSL-Session:\n    Protocol  : TLSv1\n    Cipher    : ECDHE-RSA-AES256-SHA\n---\n(handshake succeeded with a deprecated protocol)',
      ask: 'Submit the lowest protocol version the server accepts (as openssl names it).', answer: /^tlsv?1(\.0)?$/i,
      fix: { text: 'Restrict nginx to TLS 1.2 and 1.3 with sed -i on nginx.conf.', re: /^sed\s+-i\b.*ssl_protocols.*TLSv1\.2.*nginx\.conf$/, out: '' },
      noCsr: true,
      rem: { prompt: 'Which statement about protocol hardening is correct?', good: 'Disable SSL 3.0, TLS 1.0 and 1.1; allow TLS 1.2 with AEAD ciphers and prefer TLS 1.3', bad: ['TLS 1.0 is acceptable if the certificate uses SHA-256', 'Enable SSLv3 for backward compatibility with old browsers', 'Protocol version does not matter when HSTS is enabled'], explain: 'TLS 1.0/1.1 are deprecated (RFC 8996) and prohibited for PCI DSS. Certificate strength does not compensate for weak protocol/cipher negotiation.' } },
    { org: 'Wide World Importers', domain: 'wwimporters.com', host: 'vpn.wwimporters.com', file: 'vpn.crt', issue: 'revoked',
      story: 'Threat intel says a former contractor leaked a private key. Before rotating anything, confirm the status of the VPN portal certificate with the CA\'s OCSP responder.',
      cert: {},
      files: { 'issuer.pem': '-----BEGIN CERTIFICATE-----\n(WWI Issuing CA 03)\n-----END CERTIFICATE-----' },
      check: { text: 'Query the OCSP responder for vpn.crt using issuer.pem.', re: /^openssl\s+ocsp\b(?=.*-issuer\s+issuer\.pem)(?=.*-cert\s+vpn\.crt)(?=.*-url\s+http:\/\/ocsp\.wwimporters\.com)/ },
      checkOut: 'Response verify OK\nvpn.crt: revoked\n\tThis Update: Dec  2 06:00:00 2026 GMT\n\tNext Update: Dec  3 06:00:00 2026 GMT\n\tReason: keyCompromise\n\tRevocation Time: Dec  1 22:14:09 2026 GMT',
      ask: 'Submit the revocation reason returned by OCSP.', answer: /^key\s?compromise$/i,
      rem: { prompt: 'The certificate is revoked for key compromise. What must happen with the replacement?', good: 'Generate a brand-new key pair on the appliance (or HSM), issue a new certificate, and investigate how the old key leaked', bad: ['Re-request a certificate using the existing CSR and key', 'Ask the CA to un-revoke the certificate', 'Copy the old key into a password-protected ZIP'], explain: 'Revocation for keyCompromise means the private key must never be used again. Reusing the CSR reuses the key. Revocation is permanent (except "certificateHold").' } },
    { org: 'Trey Research', domain: 'treyresearch.net', host: 'lims.treyresearch.net', file: 'lims.crt', issue: 'eku',
      story: 'An admin requested a certificate for the lab-information system but picked the wrong template in the CA web form. TLS clients reject it with "unsupported certificate purpose".',
      cert: { eku: 'Code Signing', ku: 'Digital Signature' },
      ask: 'Submit the Extended Key Usage value present in the certificate.', answer: /^code\s?signing$/i,
      rem: { prompt: 'How should the CA prevent this class of mistake?', good: 'Restrict templates by role: only approved web-server templates (EKU serverAuth) are available to server admins, with RA approval', bad: ['Allow every template for every user to save time', 'Add all EKUs to every certificate', 'Use wildcard certificates for code signing'], explain: 'EKU constrains what a certificate may be used for. Template permissions and registration-authority review enforce least privilege in the PKI; an "everything" certificate would let a web admin sign code.' } },
  ];

  CERTS.forEach((v, i) => {
    const c = Object.assign(
      { serial: K.hex(K.rng(i + 7), 2).replace(/(..)/g, '$1:') + '5e:0a:91:c3:7d:22:14:bb:09:6f:31:a8:4e:d2:70:19',
        sig: 'sha256WithRSAEncryption', bits: 2048, nb: 'Jan 10 00:00:00 2026 GMT', na: 'Jan 10 23:59:59 2027 GMT', domain: v.domain },
      v.cert
    );
    const cn = c.cn || v.host;
    c.san = c.san || [v.host];
    c.subject = 'C = US, O = ' + v.org + ', CN = ' + cn;
    c.issuer = c.selfSigned ? c.subject : 'C = US, O = ' + v.org + ', CN = ' + (c.issuerCn || v.org + ' Issuing CA 01');
    const f = v.file;
    const fre = K.esc(f);
    const files = Object.assign({}, { [f]: '-----BEGIN CERTIFICATE-----\nMIIF...(base64 DER, decode with openssl x509)...\n-----END CERTIFICATE-----' }, v.files || {});
    const commands = [
      { match: new RegExp('^openssl\\s+x509\\s+(?=.*-in\\s+' + fre + ')(?=.*-text)'), output: x509Text(c) },
      { match: new RegExp('^openssl\\s+x509\\s+(?=.*-in\\s+' + fre + ')(?=.*-dates)'), output: 'notBefore=' + c.nb + '\nnotAfter=' + c.na },
      { match: new RegExp('^openssl\\s+x509\\s+(?=.*-in\\s+' + fre + ')(?=.*-(subject|issuer))'), output: 'subject=' + c.subject + '\nissuer=' + c.issuer },
      { match: new RegExp('^openssl\\s+x509\\s+(?=.*-in\\s+' + fre + ')(?=.*-ext)'), output: 'X509v3 Subject Alternative Name:\n    ' + c.san.map((s) => 'DNS:' + s).join(', ') + '\nX509v3 Extended Key Usage:\n    ' + (c.eku || 'TLS Web Server Authentication') },
      { match: /^openssl\s+x509\b/, output: 'Could not open file or uri for loading certificate\n(tip: openssl x509 -in ' + f + ' -noout -text)' },
    ];
    const objectives = [{ id: 'o1', text: 'Decode ' + f + ' in human-readable form with openssl x509.', check: { cmd: new RegExp('^openssl\\s+x509\\s+(?=.*-in\\s+' + fre + ')(?=.*-text)') } }];
    const solution = ['openssl x509 -in ' + f + ' -noout -text'];
    if (v.check) {
      commands.unshift({ match: v.check.re, output: v.checkOut });
      objectives.push({ id: 'o2', text: v.check.text, check: { cmd: v.check.re } });
      const sol = {
        san: 'openssl s_client -connect ' + v.host + ':443 -verify_hostname ' + v.host,
        selfsigned: 'openssl verify ' + f,
        chain: 'openssl verify -CAfile root.pem ' + f,
        tls1: 'openssl s_client -connect ' + v.host + ':443 -tls1',
        revoked: 'openssl ocsp -issuer issuer.pem -cert ' + f + ' -url http://ocsp.' + v.domain,
      }[v.issue];
      solution.push(sol);
    }
    objectives.push({ id: 'o3', text: v.ask, check: { submit: v.answer } });
    const answerText = { expired: '2026-11-28', sha1: 'sha1', weakkey: '1024', md5: 'md5', san: '62', selfsigned: '18', chain: 'Proseware Issuing CA G2', tls1: 'TLSv1', revoked: 'keyCompromise', eku: 'Code Signing' }[v.issue];
    solution.push('submit ' + answerText);
    if (v.fix) {
      commands.unshift({ match: v.fix.re, output: v.fix.out, sets: ['fixed'] });
      objectives.push({ id: 'o4', text: v.fix.text, check: { cmd: v.fix.re } });
      solution.push(v.issue === 'chain' ? 'cat claims.crt intermediate.pem > fullchain.pem' : "sed -i 's/ssl_protocols .*/ssl_protocols TLSv1.2 TLSv1.3;/' nginx.conf");
    }
    if (!v.noCsr && v.issue !== 'chain') {
      const csrRe = /^openssl\s+req\b(?=.*-new\b)(?=.*-newkey\s+(rsa:(2048|3072|4096)|ec))/;
      commands.unshift({ match: csrRe, output: "Generating a new private key\n.......+++++\nwriting new private key to 'new.key'\n-----\nCSR written (SHA-256 signature, subject CN=" + v.host + ', SAN DNS:' + v.host + ')', sets: ['csr'] });
      commands.push({ match: /^openssl\s+req\b(?=.*-newkey\s+rsa:(512|1024))/, output: 'Key generated, but the CA policy rejects RSA keys under 2048 bits. Use rsa:3072 or ec.' });
      objectives.push({ id: 'o5', text: 'Generate a fresh private key and CSR (RSA >= 2048 or EC) with openssl req.', check: { cmd: csrRe } });
      solution.push('openssl req -new -newkey rsa:3072 -nodes -keyout new.key -out new.csr -sha256 -subj "/CN=' + v.host + '"');
    }
    commands.push({ match: /^ls(\s+-\S+)*\s*$/, output: K.lsOut(files) });
    const r = K.choice('r1', v.rem.prompt, v.rem.good, v.rem.bad, v.rem.explain, i % 4);
    objectives.push({ id: 'o6', text: 'Choose the correct action in the Remediation panel.', check: { choice: 'r1' } });
    solution.push('rem:r1:' + r.correct);
    const hints = [
      'Start with: openssl x509 -in ' + f + ' -noout -text  and read every field slowly.',
      v.check ? 'Next run: ' + solution[1] : 'Focus on the field named in the objective: ' + v.ask,
      'Answer: ' + answerText + '.',
    ];
    K.add({
      title: 'PKI Triage: ' + { expired: 'The Certificate That Expired Overnight', sha1: 'Legacy SHA-1 Signature', weakkey: 'A Key Too Short for PCI', md5: 'The MD5-Signed Storefront', san: 'Hostname Mismatch After Migration', selfsigned: 'Self-Signed Git Server', chain: 'The Missing Intermediate', tls1: 'Deprecated Protocol on Checkout', revoked: 'Revoked for Key Compromise', eku: 'Wrong Certificate Purpose' }[v.issue],
      domain: 1,
      difficulty: K.diff(i),
      estMinutes: 10 + (i % 4) * 3,
      tags: ['openssl', 'PKI', 'X.509', v.issue],
      scenario: v.org + ': ' + v.story + ' The certificate for ' + v.host + ' has been staged as ' + f + '.',
      topology: '  Clients ──TLS 443──> ' + v.host + '\n  PKI:  ' + v.org + ' Root CA (offline) ─> ' + (c.issuerCn || v.org + ' Issuing CA 01') + '\n  OCSP: http://ocsp.' + v.domain,
      prompt: 'analyst@pki-ws:~/certs$',
      files,
      commands,
      objectives,
      remediation: [r],
      hints,
      solution,
      debrief: 'Issue found: ' + answerText + '. ' + v.rem.explain + ' Exam tie-ins: certificate fields (subject, SAN, EKU, validity), chain of trust, CRL vs OCSP, key lengths and deprecated hashes/protocols.',
    });
  });

  /* ----------------------------------------------------------------------
     B. HASHING, INTEGRITY & PASSWORD STORAGE
     Each variant is hand-built; a small builder keeps the structure uniform.
     ---------------------------------------------------------------------- */
  function hashLab(i, v) {
    const commands = (v.commands || []).concat([{ match: /^ls(\s+-\S+)*\s*$/, output: K.lsOut(v.files) }]);
    const objectives = v.objectives.slice();
    const r = K.choice('r1', v.rem.prompt, v.rem.good, v.rem.bad, v.rem.explain, (i + 2) % 4);
    objectives.push({ id: 'or', text: 'Choose the best remediation in the Remediation panel.', check: { choice: 'r1' } });
    K.add({
      title: v.title, domain: 1, difficulty: K.diff(i), estMinutes: 10 + (i % 3) * 4,
      tags: v.tags, scenario: v.scenario, topology: v.topology, artifact: v.artifact,
      prompt: v.prompt || 'analyst@crypto-lab:~/case$', files: v.files, commands, objectives,
      remediation: [r], hints: v.hints, solution: v.solution.concat(['rem:r1:' + r.correct]), debrief: v.debrief,
    });
  }

  const HASH_LABS = [
    { title: 'Password Storage Audit: The MD5-crypt Holdout', tags: ['shadow', 'john', 'MD5-crypt', 'hashing'],
      scenario: 'Northwind Health is migrating its Linux fleet to a hardened baseline. An auditor exported /etc/shadow from the legacy app server app07 (authorized under the audit charter). Identify which account still uses an obsolete hash scheme and prove the risk with an authorized dictionary test.',
      topology: '  app07 (RHEL 6, legacy) ──export──> audit workstation (offline)\n  Scheme IDs: $1$=MD5-crypt  $5$=SHA-256-crypt  $6$=SHA-512-crypt  $y$=yescrypt',
      files: { 'shadow.txt': 'root:$6$Qm3w9TzE$Zr8...kq0/:20044:0:99999:7:::\nsvc_backup:$6$aa1LtQ9x$9pX...Lw1:20044:0:99999:7:::\nmreyes:$y$j9T$F5Jx...$Xb1...0K/:20110:0:90:7:::\nlegacy_ftp:$1$4fG7kd2Q$yPpX0Q3W8bNfZ0f9uYt1H/:17201:0:99999:7:::\ntchen:$6$ZkP0r1Ab$Hq2...mN8:20101:0:90:7:::' },
      commands: [
        { match: /^john\b(?=.*shadow\.txt)/, output: 'Using default input encoding: UTF-8\nLoaded 1 password hash (md5crypt, crypt(3) $1$ (and variants) [MD5 128/128 AVX 4x3])\nRemaining hashes use slower formats and were skipped for this time-boxed test\nPress q or Ctrl-C to abort\nSummer2015!      (legacy_ftp)\n1g 0:00:00:04 DONE (2026-12-02 14:10) 0.2309g/s 42118p/s\nSession completed' },
        { match: /^john\s+--show\b.*shadow\.txt/, output: 'legacy_ftp:Summer2015!:17201:0:99999:7:::\n\n1 password hash cracked, 4 left' },
        { match: /^(chage|passwd)\b.*legacy_ftp/, output: '' },
      ],
      objectives: [
        { id: 'o1', text: 'Review shadow.txt and the hash scheme prefixes.', check: { cmd: /^(cat|grep|awk|cut|head)\b.*shadow\.txt/ } },
        { id: 'o2', text: 'Submit the account that uses MD5-crypt ($1$).', check: { submit: /^legacy_ftp$/i } },
        { id: 'o3', text: 'Run the authorized dictionary test with john against shadow.txt.', check: { cmd: /^john\b(?=.*shadow\.txt)/ } },
        { id: 'o4', text: 'Submit the number of days since epoch when that password was last changed (field 3).', check: { submit: /^17201$/ } },
      ],
      hints: ['grep \'\\$1\\$\' shadow.txt  (or just read the prefixes)', 'john --wordlist=rockyou.txt shadow.txt ; field 3 of the shadow line is the last-change day.', 'Answers: legacy_ftp and 17201.'],
      solution: ['cat shadow.txt', 'submit legacy_ftp', 'john --wordlist=rockyou.txt shadow.txt', 'submit 17201'],
      rem: { prompt: 'Best fix for the legacy_ftp account?', good: 'Disable or re-provision it, force a new strong password stored with yescrypt/SHA-512-crypt, and enforce password aging', bad: ['Rename the account to hide it', 'Switch the hash to unsalted SHA-256 because it is newer', 'Store the password in plaintext so it can be audited'], explain: 'MD5-crypt is fast to brute force on GPUs. Modern adaptive schemes (yescrypt, SHA-512-crypt with high rounds, bcrypt, Argon2) add cost; stale service accounts should be disabled or rotated.' },
      debrief: 'Hash prefixes reveal the algorithm; MD5-crypt plus a 2015 password fell in seconds. Exam tie-ins: salting, key stretching, password aging, and why fast hashes are unsuitable for passwords.' },

    { title: 'Unsalted Hashes in the Customer Database', tags: ['MD5', 'salting', 'awk', 'uniq'],
      scenario: 'A bug-bounty researcher reported that a backup of the Tailspin Toys customer table was publicly readable. You have the users.csv extract. Determine how passwords are stored and whether identical passwords can be spotted at a glance.',
      topology: '  shop-db01 (MySQL) ──nightly dump──> misconfigured bucket (now closed)',
      files: { 'users.csv': 'id,email,password_hash\n101,ana@example.com,5f4dcc3b5aa765d61d8327deb882cf99\n102,bo@example.com,e10adc3949ba59abbe56e057f20f883e\n103,cy@example.com,25d55ad283aa400af464c76d713c07ad\n104,dee@example.com,5f4dcc3b5aa765d61d8327deb882cf99\n105,eli@example.com,0d107d09f5bbe40cade3de5c71e9e9b7\n106,fay@example.com,5f4dcc3b5aa765d61d8327deb882cf99\n107,gus@example.com,e99a18c428cb38d5f260853678922e03' },
      commands: [{ match: /^hashid\b/, output: '[+] MD5\n[+] MD4\n[+] NTLM (if Windows)\nMost likely: MD5 (32 hex chars, no salt field present)' }],
      objectives: [
        { id: 'o1', text: 'Count how many times each hash appears (awk/cut + sort + uniq -c).', check: { cmd: /uniq\s+-c/ } },
        { id: 'o2', text: 'Submit how many customers share the most common hash.', check: { submit: /^3$/ } },
        { id: 'o3', text: 'Submit the hashing algorithm used (32 hex characters, no salt).', check: { submit: /^md5$/i } },
      ],
      hints: ["awk -F, '{print $3}' users.csv | sort | uniq -c", 'The most common hash appears 3 times. 32 hex characters with no salt = MD5.', 'Answers: 3 and md5.'],
      solution: ["awk -F, '{print $3}' users.csv | sort | uniq -c", 'submit 3', 'submit md5'],
      rem: { prompt: 'How should the application store passwords?', good: 'Use a unique random salt per user with an adaptive algorithm (Argon2id or bcrypt), and force resets for all exposed accounts', bad: ['Encrypt the MD5 values with AES and keep the key in the same database', 'Switch to SHA-256 without a salt', 'Base64-encode the hashes so they are unreadable'], explain: 'Without salts, identical passwords produce identical hashes and precomputed rainbow tables apply. Salts make each hash unique; adaptive algorithms slow brute force. Encoding is not protection.' },
      debrief: 'Identical hashes exposed shared passwords instantly (5f4dcc... is the MD5 of "password"). Exam tie-ins: salting, rainbow tables, key stretching, hashing vs encoding vs encryption.' },

    { title: 'Integrity Check: Tampered Installer on the Mirror', tags: ['sha256sum', 'integrity', 'supply chain'],
      scenario: 'Contoso Logistics mirrors vendor installers internally. An EDR alert fired when a technician ran one of them. Use the vendor-published SHA256SUMS to find which mirrored file was modified.',
      topology: '  vendor.example (publishes SHA256SUMS + signature) ──sync──> mirror01 ──> technicians',
      files: { 'SHA256SUMS': '2f1c0a7b9d4e6f8a1b3c5d7e9f0a2b4c6d8e0f1a3b5c7d9e1f2a4b6c8d0e2f4a  agent-setup-7.2.msi\n9b8a7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b  driver-pack-3.1.zip\n4c3b2a1f0e9d8c7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b  firmware-1.9.bin' },
      commands: [
        { match: /^sha256sum\s+(-c|--check)\s+SHA256SUMS$/, output: 'agent-setup-7.2.msi: FAILED\ndriver-pack-3.1.zip: OK\nfirmware-1.9.bin: OK\nsha256sum: WARNING: 1 computed checksum did NOT match' },
        { match: /^sha256sum\s+agent-setup-7\.2\.msi$/, output: 'e07d1c55a9f4b2c8d1e6a3f7b9c0d2e4f6a8b1c3d5e7f9a0b2c4d6e8f1a3b5c7  agent-setup-7.2.msi' },
        { match: /^sha256sum\s+driver-pack-3\.1\.zip$/, output: '9b8a7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b  driver-pack-3.1.zip' },
        { match: /^sha256sum\s+firmware-1\.9\.bin$/, output: '4c3b2a1f0e9d8c7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b  firmware-1.9.bin' },
        { match: /^gpg\s+--verify\s+SHA256SUMS\.sig(\s+SHA256SUMS)?$/, output: 'gpg: Signature made Mon 30 Nov 2026 09:00:00 UTC\ngpg:                using RSA key 7A3F19C2D04E88B1\ngpg: Good signature from "Vendor Release Signing <release@vendor.example>" [full]' },
      ],
      objectives: [
        { id: 'o1', text: 'Verify every file against SHA256SUMS in one command.', check: { cmd: /^sha256sum\s+(-c|--check)\s+SHA256SUMS$/ } },
        { id: 'o2', text: 'Submit the file name that failed verification.', check: { submit: /^agent-setup-7\.2\.msi$/i } },
        { id: 'o3', text: 'Confirm the checksum list itself is authentic with gpg --verify SHA256SUMS.sig.', check: { cmd: /^gpg\s+--verify\s+SHA256SUMS\.sig/ } },
      ],
      hints: ['sha256sum -c SHA256SUMS checks all listed files.', 'A hash list is only trustworthy if it is signed: gpg --verify SHA256SUMS.sig SHA256SUMS', 'Answer: agent-setup-7.2.msi'],
      solution: ['sha256sum -c SHA256SUMS', 'submit agent-setup-7.2.msi', 'gpg --verify SHA256SUMS.sig SHA256SUMS'],
      rem: { prompt: 'Next step for the tampered installer?', good: 'Quarantine it, hunt for hosts that executed it (by hash), and investigate how the mirror was modified', bad: ['Re-run sha256sum until it passes', 'Rename the file to the original name', 'Delete SHA256SUMS so the check stops failing'], explain: 'A hash mismatch against a signed manifest proves modification. Treat it as an incident: scope executions, preserve the file, and fix the mirror compromise.' },
      debrief: 'Hashes give integrity only when the reference hashes are authentic, hence the GPG signature on SHA256SUMS. Exam tie-ins: integrity, digital signatures, supply-chain attacks.' },

    { title: 'Identify the Hash Types from a Mixed Dump', tags: ['hashid', 'NTLM', 'bcrypt', 'identification'],
      scenario: 'Incident responders at Fabrikam Bank recovered a text file of hashes from an attacker\'s staging folder. Identify the formats so the team knows which systems they came from and how urgent rotation is.',
      topology: '  attacker staging share \\\\fs02\\tmp$  ──recovered──> IR workstation',
      files: { 'hashes.txt': 'line1: $2b$12$KIXQJ0w1Gx7pZ8b0e3M1uO2wQ8b1e7Lz9Yt4mN5sP6rT0vU2xW3y\nline2: 8846f7eaee8fb117ad06bdd830b7586c\nline3: $6$rounds=656000$Yq3n$Xb7...q1\nline4: 5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8' },
      commands: [
        { match: /^hashid\b/, output: "Analyzing '$2b$12$...'\n[+] bcrypt (cost 12)\nAnalyzing '8846f7eaee8fb117ad06bdd830b7586c'\n[+] MD5\n[+] NTLM\nAnalyzing '$6$rounds=656000$...'\n[+] SHA-512 Crypt\nAnalyzing '5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8'\n[+] SHA-1\n(note: line2 was found next to a SAM hive export → NTLM)" },
      ],
      objectives: [
        { id: 'o1', text: 'Run hashid against hashes.txt.', check: { cmd: /^hashid\b/ } },
        { id: 'o2', text: 'Submit the line number of the Windows NTLM hash.', check: { submit: /^(line\s?)?2$/i } },
        { id: 'o3', text: 'Submit the bcrypt cost factor used on line 1.', check: { submit: /^12$/ } },
      ],
      hints: ['hashid hashes.txt', 'NTLM is 32 hex characters (MD4 of UTF-16LE). bcrypt is $2b$<cost>$...', 'Answers: 2 and 12.'],
      solution: ['hashid hashes.txt', 'submit 2', 'submit 12'],
      rem: { prompt: 'Which hash in the dump represents the most urgent risk and why?', good: 'The NTLM hash: it is unsalted and can be used directly in pass-the-hash attacks without cracking', bad: ['The bcrypt hash: cost 12 is trivially fast', 'The SHA-512-crypt hash: rounds make it weaker', 'None, hashes cannot be abused'], explain: 'NTLM hashes are password-equivalent on Windows networks (pass-the-hash). bcrypt and SHA-512-crypt with high rounds are deliberately slow. Rotate the NTLM account immediately and look for lateral movement.' },
      debrief: 'Hash formats leak their origin and strength. Exam tie-ins: NTLM vs Kerberos, pass-the-hash, adaptive hashing (bcrypt cost, rounds).' },

    { title: 'Release Signing: Which Tarball Is Authentic?', tags: ['gpg', 'digital signature', 'non-repudiation'],
      scenario: 'Litware Labs distributes two release candidates of an internal tool. A developer claims one was rebuilt on their laptop "just to fix a typo". Verify both detached signatures to find out which artifact the release key really signed.',
      topology: '  release-signing HSM (key 0x4E2D7C1A9B33F610) ──signs──> artifacts on files.litware.io',
      files: { 'tool-2.4.0.tar.gz.asc': '-----BEGIN PGP SIGNATURE-----\n(detached)\n-----END PGP SIGNATURE-----', 'tool-2.4.1.tar.gz.asc': '-----BEGIN PGP SIGNATURE-----\n(detached)\n-----END PGP SIGNATURE-----' },
      commands: [
        { match: /^gpg\s+--verify\s+tool-2\.4\.0\.tar\.gz\.asc(\s+tool-2\.4\.0\.tar\.gz)?$/, output: 'gpg: Signature made Tue 01 Dec 2026 10:02:11 UTC\ngpg:                using RSA key 4E2D7C1A9B33F610\ngpg: Good signature from "Litware Release Engineering <release@litware.io>" [ultimate]' },
        { match: /^gpg\s+--verify\s+tool-2\.4\.1\.tar\.gz\.asc(\s+tool-2\.4\.1\.tar\.gz)?$/, output: 'gpg: Signature made Tue 01 Dec 2026 18:47:30 UTC\ngpg:                using RSA key 4E2D7C1A9B33F610\ngpg: BAD signature from "Litware Release Engineering <release@litware.io>" [ultimate]' },
      ],
      objectives: [
        { id: 'o1', text: 'Verify the 2.4.0 signature.', check: { cmd: /^gpg\s+--verify\s+tool-2\.4\.0\.tar\.gz\.asc/ } },
        { id: 'o2', text: 'Verify the 2.4.1 signature.', check: { cmd: /^gpg\s+--verify\s+tool-2\.4\.1\.tar\.gz\.asc/ } },
        { id: 'o3', text: 'Submit the version whose artifact no longer matches its signature.', check: { submit: /^(tool-)?2\.4\.1(\.tar\.gz)?$/i } },
      ],
      hints: ['gpg --verify <file>.asc <file>', 'Look for "BAD signature".', 'Answer: 2.4.1'],
      solution: ['gpg --verify tool-2.4.0.tar.gz.asc tool-2.4.0.tar.gz', 'gpg --verify tool-2.4.1.tar.gz.asc tool-2.4.1.tar.gz', 'submit 2.4.1'],
      rem: { prompt: 'What does the BAD signature prove?', good: 'The artifact changed after signing; only the holder of the private key can produce a valid signature, so the rebuild is not an authorized release', bad: ['The public key has expired', 'The developer\'s laptop has a newer version of gpg', 'Signatures are optional for internal tools'], explain: 'A signature binds the signer to exact content (integrity + authenticity + non-repudiation). Any modification invalidates it. Re-sign only through the controlled release process.' },
      debrief: 'Detached signatures prove origin and integrity. Exam tie-ins: digital signatures, non-repudiation, code signing, key custody in HSMs.' },

    { title: 'Forged Webhook: Validate the HMAC', tags: ['HMAC', 'openssl dgst', 'integrity', 'authentication'],
      scenario: 'Woodgrove Retail receives payment webhooks signed with HMAC-SHA256 using a shared secret. Two webhooks marked an order as "paid". Recompute the HMACs to find the forged request.',
      topology: '  payment provider ──HTTPS POST + X-Signature──> webhook.woodgrove.shop',
      files: { 'req-7731.json': '{"order":"W-7731","status":"paid","amount":129.00}', 'req-7732.json': '{"order":"W-7732","status":"paid","amount":2499.00}', 'headers.txt': 'req-7731  X-Signature: 3f9a1c5e7b2d4f6a8c0e1b3d5f7a9c1e3b5d7f9a1c3e5b7d9f1a3c5e7b9d1f3a\nreq-7732  X-Signature: 0000aa11bb22cc33dd44ee55ff66778899aabbccddeeff001122334455667788', 'secret.txt': 'whsec_CHANGE_ME_42' },
      commands: [
        { match: /^openssl\s+dgst\s+(?=.*-sha256)(?=.*-hmac\s+\S+)(?=.*req-7731\.json)/, output: 'HMAC-SHA2-256(req-7731.json)= 3f9a1c5e7b2d4f6a8c0e1b3d5f7a9c1e3b5d7f9a1c3e5b7d9f1a3c5e7b9d1f3a' },
        { match: /^openssl\s+dgst\s+(?=.*-sha256)(?=.*-hmac\s+\S+)(?=.*req-7732\.json)/, output: 'HMAC-SHA2-256(req-7732.json)= 6b1d9e0f2a4c6e8b0d2f4a6c8e0b2d4f6a8c0e2b4d6f8a0c2e4b6d8f0a2c4e6b' },
      ],
      objectives: [
        { id: 'o1', text: 'Compute the HMAC-SHA256 of req-7731.json with the shared secret.', check: { cmd: /^openssl\s+dgst\s+(?=.*-sha256)(?=.*-hmac)(?=.*req-7731\.json)/ } },
        { id: 'o2', text: 'Compute the HMAC-SHA256 of req-7732.json.', check: { cmd: /^openssl\s+dgst\s+(?=.*-sha256)(?=.*-hmac)(?=.*req-7732\.json)/ } },
        { id: 'o3', text: 'Submit the order ID of the forged webhook.', check: { submit: /^w-?7732$/i } },
      ],
      hints: ['openssl dgst -sha256 -hmac whsec_CHANGE_ME_42 req-7731.json', 'Compare each output to headers.txt.', 'Answer: W-7732'],
      solution: ['openssl dgst -sha256 -hmac whsec_CHANGE_ME_42 req-7731.json', 'openssl dgst -sha256 -hmac whsec_CHANGE_ME_42 req-7732.json', 'submit W-7732'],
      rem: { prompt: 'How should the webhook endpoint handle signatures going forward?', good: 'Reject any request whose HMAC does not match using a constant-time comparison, include a timestamp to block replays, and keep the secret in a vault', bad: ['Accept requests with a missing signature to avoid lost payments', 'Compare signatures with a normal string equality check and log the secret', 'Switch to MD5 because it is faster'], explain: 'HMAC provides integrity and authentication with a shared key. Constant-time comparison avoids timing leaks; timestamps/nonces prevent replay; secrets belong in a vault, not in files.' },
      debrief: 'HMAC = hash + secret key: it authenticates the sender and detects tampering. Exam tie-ins: integrity, MACs vs digital signatures, replay protection.' },

    { title: 'Key Stretching Review: PBKDF2 Iterations', tags: ['PBKDF2', 'key stretching', 'grep', 'configuration'],
      scenario: 'Adatum Energy\'s customer portal hashes passwords with PBKDF2. A code review flagged the configuration as "too weak". Find the iteration count and the salt length the app uses.',
      topology: '  portal-app (Java) ──> config/security.yml',
      files: { 'security.yml': 'password_hashing:\n  algorithm: PBKDF2WithHmacSHA256\n  iterations: 1000\n  salt_bytes: 4\n  key_length_bits: 256\nsession:\n  timeout_minutes: 30' },
      objectives: [
        { id: 'o1', text: 'Search security.yml for the hashing parameters with grep.', check: { cmd: /^grep\b.*security\.yml/ } },
        { id: 'o2', text: 'Submit the configured iteration count.', check: { submit: /^1,?000$/ } },
        { id: 'o3', text: 'Submit the salt length in bytes.', check: { submit: /^4$/ } },
      ],
      hints: ['grep -A4 password_hashing security.yml  (or grep -E "iterations|salt" security.yml)', 'OWASP guidance for PBKDF2-HMAC-SHA256 is in the hundreds of thousands of iterations; salts should be at least 16 bytes.', 'Answers: 1000 and 4.'],
      solution: ['grep -E "iterations|salt" security.yml', 'submit 1000', 'submit 4'],
      rem: { prompt: 'What change best strengthens this configuration?', good: 'Raise PBKDF2 to ~600,000 iterations (or migrate to Argon2id) with 16+ byte random salts, rehashing on next login', bad: ['Lower iterations to improve login speed', 'Use the username as the salt', 'Drop the salt because PBKDF2 already iterates'], explain: 'Key stretching multiplies the attacker\'s cost per guess; 1000 iterations is decades out of date. Salts must be unique and random (16+ bytes). Rehash transparently at next successful login.' },
      debrief: 'Key stretching and salting work together: salts defeat precomputation, iterations slow brute force. Exam tie-ins: PBKDF2, bcrypt, Argon2, salting.' },

    { title: 'NTDS Dump: Legacy LM Hashes Still Stored', tags: ['LM hash', 'NTLM', 'Active Directory', 'grep -v'],
      scenario: 'During an authorized red-team engagement at Proseware Insurance, the team extracted NTDS hashes from a domain controller backup. LM hashes should be disabled domain-wide. Find which accounts still have a real LM hash (not the empty-LM placeholder).',
      topology: '  DC01/DC02 (Windows Server) ──backup──> red team evidence vault (encrypted)',
      files: { 'ntds_hashes.txt': 'PROSEWARE\\Administrator:500:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::\nPROSEWARE\\krbtgt:502:aad3b435b51404eeaad3b435b51404ee:9f4b2c7d1e8a6f3b0c5d2e9a7f1b4c8d:::\nPROSEWARE\\j.ortiz:1104:aad3b435b51404eeaad3b435b51404ee:7a21990fcd3d759941e45c490f143d5f:::\nPROSEWARE\\svc_scan:1120:e52cac67419a9a224a3b108f3fa6cb6d:8846f7eaee8fb117ad06bdd830b7586c:::\nPROSEWARE\\old_admin:1009:3ae6ccce2a2a253f93e28745b8bf4ba6:35ccba9168b1d5ca6093b4b7d56c619b:::\nPROSEWARE\\m.lee:1131:aad3b435b51404eeaad3b435b51404ee:b4b9b02e6f09a9bd760f388b67351e2b:::' },
      objectives: [
        { id: 'o1', text: 'Filter out the empty-LM placeholder (aad3b435b51404ee...) with grep -v.', check: { cmd: /^grep\s+(-\S+\s+)*-v\b.*aad3b435/ } },
        { id: 'o2', text: 'Submit how many accounts still store an LM hash.', check: { submit: /^2$/ } },
        { id: 'o3', text: 'Submit the privileged-sounding account among them.', check: { submit: /^(proseware\\)?old_admin$/i } },
      ],
      hints: ['grep -v aad3b435b51404ee ntds_hashes.txt', 'Count the remaining lines (or add | wc -l).', 'Answers: 2 and old_admin.'],
      solution: ['grep -v aad3b435b51404ee ntds_hashes.txt', 'grep -v aad3b435b51404ee ntds_hashes.txt | wc -l', 'submit 2', 'submit old_admin'],
      rem: { prompt: 'Which control removes this weakness?', good: 'Enforce "Do not store LAN Manager hash value on next password change" via GPO, then force password resets for affected accounts', bad: ['Increase the minimum password length to 8', 'Rename the Administrator account', 'Enable LM authentication for older printers'], explain: 'LM hashes split passwords into two uppercase 7-character halves and are trivially cracked. The GPO stops storage, but existing LM hashes remain until the password changes, so force resets.' },
      debrief: 'LM is the weakest Windows password representation; even with NTLM present, a stored LM hash undermines the account. Exam tie-ins: password hashing on Windows, legacy protocol risk, GPO hardening.' },

    { title: 'Code Signing: The Update That Was Re-Signed', tags: ['Authenticode', 'code signing', 'supply chain', 'Windows'],
      scenario: 'Wide World Importers\' software deployment tool flagged an auto-update for the warehouse scanner app. Check the Authenticode signatures of the current and new versions and identify who actually signed the update.',
      topology: '  vendor update server ──> SCCM distribution point ──> 450 warehouse handhelds',
      prompt: 'PS C:\\Updates>',
      files: { 'ScannerApp-5.0.exe': '(binary)', 'ScannerApp-5.1.exe': '(binary)' },
      commands: [
        { match: /^(Get-AuthenticodeSignature|sigcheck(\.exe)?)\b.*ScannerApp-5\.0\.exe/i, output: 'SignerCertificate                         Status   Path\n-----------------                         ------   ----\nCN=Northgate Scanner Systems Ltd, O=Nor... Valid    ScannerApp-5.0.exe\nTimeStamper: DigiCert Timestamp 2025' },
        { match: /^(Get-AuthenticodeSignature|sigcheck(\.exe)?)\b.*ScannerApp-5\.1\.exe/i, output: 'SignerCertificate                         Status   Path\n-----------------                         ------   ----\nCN=Northgate Scanner Systrns Ltd, O=Nor... Valid    ScannerApp-5.1.exe\nIssuer: CN=Low-Cost Code Signing CA (issued 2026-11-29)\nNote: certificate is valid, but the publisher name differs from the trusted publisher' },
      ],
      objectives: [
        { id: 'o1', text: 'Check the signature of ScannerApp-5.0.exe.', check: { cmd: /^(Get-AuthenticodeSignature|sigcheck(\.exe)?)\b.*ScannerApp-5\.0\.exe/i } },
        { id: 'o2', text: 'Check the signature of ScannerApp-5.1.exe.', check: { cmd: /^(Get-AuthenticodeSignature|sigcheck(\.exe)?)\b.*ScannerApp-5\.1\.exe/i } },
        { id: 'o3', text: 'Submit the exact publisher CN on the 5.1 update.', check: { submit: /^(CN=)?Northgate Scanner Systrns Ltd$/i } },
      ],
      hints: ['Get-AuthenticodeSignature .\\ScannerApp-5.1.exe', 'Compare the spelling of the publisher name very carefully.', 'Answer: Northgate Scanner Systrns Ltd (note "Systrns").'],
      solution: ['Get-AuthenticodeSignature .\\ScannerApp-5.0.exe', 'Get-AuthenticodeSignature .\\ScannerApp-5.1.exe', 'submit Northgate Scanner Systrns Ltd'],
      rem: { prompt: 'What control would have blocked this look-alike signed update automatically?', good: 'Application control (WDAC/AppLocker) publisher rules pinned to the exact vendor certificate, not just "any valid signature"', bad: ['Trust any binary with a valid signature', 'Disable SmartScreen on the handhelds', 'Allow updates from any distribution point'], explain: 'A valid signature only proves someone with a certificate signed it. Attackers buy certificates in look-alike names. Pin trust to the specific publisher/certificate and verify supply-chain sources.' },
      debrief: 'A typosquatted publisher name ("Systrns") hid a malicious, validly signed update. Exam tie-ins: code signing, supply-chain attacks, application allow-listing.' },

    { title: 'Cipher Suite Audit: Weak Crypto on the Mail Gateway', tags: ['nmap', 'ssl-enum-ciphers', 'RC4', '3DES'],
      scenario: 'Trey Research\'s SMTP gateway must pass a crypto review before onboarding a healthcare partner. Enumerate the TLS cipher suites it offers on port 465 and identify the weakest one.',
      topology: '  Internet MTAs ──SMTPS 465 / STARTTLS 25──> mx1.treyresearch.net',
      files: {},
      commands: [
        { match: /^nmap\s+(?=.*--script\s+ssl-enum-ciphers)(?=.*mx1\.treyresearch\.net)/, output: 'PORT    STATE SERVICE\n465/tcp open  smtps\n| ssl-enum-ciphers:\n|   TLSv1.2:\n|     ciphers:\n|       TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 (secp256r1) - A\n|       TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (secp256r1) - A\n|       TLS_RSA_WITH_3DES_EDE_CBC_SHA (rsa 2048) - C\n|       TLS_RSA_WITH_RC4_128_SHA (rsa 2048) - F\n|     warnings:\n|       64-bit block cipher 3DES vulnerable to SWEET32 attack\n|       Broken cipher RC4 is deprecated by RFC 7465\n|_  least strength: F' },
      ],
      objectives: [
        { id: 'o1', text: 'Enumerate cipher suites on mx1.treyresearch.net:465 with the nmap ssl-enum-ciphers script.', check: { cmd: /^nmap\s+(?=.*--script\s+ssl-enum-ciphers)(?=.*mx1\.treyresearch\.net)/ } },
        { id: 'o2', text: 'Submit the stream cipher that earned an F grade.', check: { submit: /^rc4(_128)?$/i } },
        { id: 'o3', text: 'Submit the name of the attack that affects the 64-bit block cipher.', check: { submit: /^sweet32$/i } },
      ],
      hints: ['nmap -p 465 --script ssl-enum-ciphers mx1.treyresearch.net', 'Read the grades and the warnings section.', 'Answers: RC4 and SWEET32.'],
      solution: ['nmap -p 465 --script ssl-enum-ciphers mx1.treyresearch.net', 'submit RC4', 'submit SWEET32'],
      rem: { prompt: 'Which cipher policy should the gateway enforce?', good: 'Only AEAD suites with forward secrecy (ECDHE + AES-GCM or ChaCha20-Poly1305); remove RC4, 3DES and static-RSA key exchange', bad: ['Keep RC4 because it is fast for email', 'Allow NULL ciphers for partners that cannot do TLS', 'Prefer 3DES because it uses three keys'], explain: 'Forward secrecy (ephemeral ECDHE) protects past sessions if the server key leaks; AEAD ciphers provide confidentiality and integrity together. RC4 and 3DES are deprecated.' },
      debrief: 'Strong certificates do not help if weak suites are negotiable. Exam tie-ins: PFS, AEAD, deprecated algorithms, downgrade risk.' },
  ];
  HASH_LABS.forEach((v, i) => hashLab(i, v));
})();
