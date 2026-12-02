/* Domain 1 — General Security Concepts (12%): Q-016 … Q-037 */
(function () {
  const { mcq, multi, order, match } = window.SECPLUS_Q;
  const E = 'Easy', M = 'Medium', H = 'Hard';

  mcq(16, 1, E, 'A company installs bollards in front of the main entrance of its data center. Which control CATEGORY and TYPE does this represent?',
    ['Physical, preventive', 'Bollards physically stop vehicles from reaching the building, so they are a physical control that prevents an incident.'],
    [['Technical, detective', 'Technical controls are implemented in hardware/software (e.g., IDS); bollards detect nothing.'],
     ['Managerial, deterrent', 'Managerial controls are policies and risk assessments, not concrete posts.'],
     ['Operational, corrective', 'Corrective controls restore systems after an incident; bollards act before one.']]);

  mcq(17, 1, E, 'A security banner on a login screen warns that unauthorized access is prohibited and will be prosecuted. What type of control is this?',
    ['Deterrent', 'A warning discourages an attacker from trying but does not physically or technically stop them.'],
    [['Preventive', 'A banner does not block access; any user can still type credentials.'],
     ['Compensating', 'A compensating control substitutes for a primary control that cannot be implemented.'],
     ['Detective', 'Detective controls identify an event after it occurs (e.g., log review).']]);

  mcq(18, 1, M, 'A legacy SCADA controller cannot be patched. The security team places it on an isolated VLAN with strict ACLs and enhanced monitoring. Which type of control has been implemented?',
    ['Compensating', 'Isolation and monitoring are alternative measures that reduce risk when the primary control (patching) is not possible.'],
    [['Corrective', 'Corrective controls fix the issue after an incident, e.g., restoring from backup.'],
     ['Directive', 'Directive controls instruct behavior, e.g., a policy stating "all systems must be patched".'],
     ['Deterrent', 'Nothing here discourages an attacker psychologically; it limits and watches access.']]);

  match(19, 1, M, 'PBQ — Classify each control by its TYPE.', [
    ['Acceptable use policy that staff must sign', 'Directive', 'A policy tells people what they must or must not do.'],
    ['Restoring a server from the last known-good backup', 'Corrective', 'Restores normal operations after an incident has occurred.'],
    ['Reviewing firewall logs every morning', 'Detective', 'Log review discovers events after they happen.'],
    ['Door lock with badge reader', 'Preventive', 'Stops unauthorized entry before it happens.'],
    ['"Area under video surveillance" sign', 'Deterrent', 'Discourages but does not block or record anything itself.'],
    ['Temporary manual review of payments while the fraud system is down', 'Compensating', 'An alternative control used when the primary control is unavailable.'],
  ], [], 'Control types describe what a control DOES (prevent, deter, detect, correct, compensate, direct). Categories (technical, managerial, operational, physical) describe HOW it is implemented.');

  mcq(20, 1, M, 'In a zero trust architecture, which component makes the decision to grant or deny a subject access to a resource?',
    ['Policy engine (part of the policy decision point)', 'The policy engine evaluates identity, device posture and context against policy, and the policy administrator communicates the decision.'],
    [['Policy enforcement point', 'The PEP sits in the data plane and enforces the decision; it does not make it.'],
     ['Implicit trust zone', 'Zero trust aims to minimize implicit trust zones; they do not make decisions.'],
     ['Data plane switch', 'Switches forward traffic; access decisions are made in the control plane.']]);

  multi(21, 1, H, 'Which TWO components belong to the CONTROL plane of a zero trust architecture? (Choose two.)',
    [['Policy engine', 'Correct. It decides whether access is granted.'],
     ['Policy administrator', 'Correct. It establishes/terminates the session based on the engine\'s decision.']],
    [['Policy enforcement point', 'The PEP is in the data plane and gates actual traffic.'],
     ['Subject/system', 'The requesting user/device lives in the data plane.'],
     ['Implicit trust zone', 'This is the area behind a PEP in the data plane.']],
    'Control plane = adaptive identity, threat scope reduction, policy-driven access control, policy engine and administrator. Data plane = subjects, PEPs, implicit trust zones.');

  mcq(22, 1, E, 'A security team plants a fake AWS access key in a code repository. Any use of that key triggers an alert. What is this deception technique called?',
    ['Honeytoken', 'A honeytoken is fake data/credentials whose use indicates compromise.'],
    [['Honeynet', 'A honeynet is a network of decoy systems.'],
     ['Sinkhole', 'A DNS sinkhole redirects malicious domains to a controlled address.'],
     ['Tarpit', 'A tarpit deliberately slows down connections to waste an attacker\'s time.']]);

  mcq(23, 1, M, 'Before a planned firewall change is approved by the change advisory board, which item is MOST important to include in the request so the change can be safely undone?',
    ['A backout plan', 'A backout plan describes exactly how to revert if the change fails.'],
    [['An impact analysis', 'Important, but it estimates effects rather than providing reversal steps.'],
     ['The maintenance window', 'Scheduling limits impact but does not allow you to undo the change.'],
     ['Stakeholder sign-off', 'Approval is required but does not describe how to revert.']]);

  order(24, 1, M, 'PBQ — Put the change management process steps in order.', [
    ['Submit the change request with scope, impact analysis and backout plan', 'Everything starts with a documented request.'],
    ['CAB reviews and approves the change', 'Owners and the change advisory board evaluate risk and approve.'],
    ['Test the change in a non-production environment', 'Testing validates the change before production.'],
    ['Implement during the approved maintenance window', 'Implementation happens in the agreed window to limit impact.'],
    ['Verify, then update documentation and diagrams', 'Version control and documentation must reflect the new state.'],
  ], 'Change management ensures changes are approved, tested, scheduled, reversible and documented. Skipping documentation leads to configuration drift.', [[0, 2, 1, 3, 4]]);

  mcq(25, 1, E, 'Which encryption type uses the SAME key for encryption and decryption?',
    ['Symmetric', 'AES, ChaCha20 and 3DES use one shared secret key.'],
    [['Asymmetric', 'Asymmetric uses a public/private key pair.'],
     ['Hashing', 'Hashing is one-way and uses no decryption key.'],
     ['Key stretching', 'Key stretching strengthens a weak password into a key; it is not a cipher.']]);

  mcq(26, 1, M, 'Two parties need to agree on a shared session key over an untrusted network without ever sending the key itself. Which algorithm accomplishes this?',
    ['Diffie-Hellman (ECDHE)', 'DH key exchange lets each party compute the same secret from exchanged public values.'],
    [['AES-GCM', 'AES is a symmetric cipher; it needs a key that has already been agreed.'],
     ['SHA-256', 'A hash function cannot establish a shared secret.'],
     ['RSA digital signatures', 'Signatures prove authenticity; they do not by themselves create a shared key.']]);

  mcq(27, 1, M, 'Which of the following provides perfect forward secrecy in TLS?',
    ['Ephemeral key exchange such as ECDHE', 'A new key pair per session means a later compromise of the server\'s private key cannot decrypt recorded sessions.'],
    [['Static RSA key exchange', 'With RSA key transport, stealing the server key decrypts all past captured sessions.'],
     ['Using a 4096-bit certificate', 'Key size increases strength but does not provide forward secrecy.'],
     ['OCSP stapling', 'Stapling speeds up revocation checking only.']]);

  mcq(28, 1, H, 'Password hashes were stolen. Attackers are using precomputed rainbow tables. Which control MOST directly defeats rainbow tables?',
    ['Unique per-user salts', 'A random salt makes every hash unique, so precomputed tables are useless.'],
    [['Increasing password expiration frequency', 'Expiration does not change how the stolen hashes are attacked.'],
     ['Encrypting the database backup', 'The hashes are already stolen; backup encryption is irrelevant.'],
     ['Switching from SHA-256 to SHA-512', 'A bigger unsalted hash can still be precomputed.']],
    'Salting defeats precomputation; key stretching (bcrypt, PBKDF2, Argon2) slows brute force. Use both.');

  mcq(29, 1, M, 'A user sends a signed email. Which key does the RECIPIENT use to verify the signature?',
    ['The sender\'s public key', 'The signature was created with the sender\'s private key, so it is verified with the sender\'s public key.'],
    [['The sender\'s private key', 'Only the sender holds it; recipients never have it.'],
     ['The recipient\'s private key', 'That is used to decrypt messages encrypted to the recipient, not to verify signatures.'],
     ['The recipient\'s public key', 'That is used by others to encrypt messages to the recipient.']]);

  match(30, 1, H, 'PBQ — For each goal, select which key is used.', [
    ['Alice encrypts a message so only Bob can read it', "Bob's public key", 'Encrypt with the recipient\'s public key; only Bob\'s private key can decrypt.'],
    ['Bob decrypts the message from Alice', "Bob's private key", 'The matching private key decrypts.'],
    ['Alice signs a contract', "Alice's private key", 'Signing uses the signer\'s private key, providing non-repudiation.'],
    ['Bob verifies Alice\'s signature', "Alice's public key", 'Anyone can verify with the signer\'s public key.'],
  ], ["Bob's public key", "Alice's private key"], 'Remember: encrypt to the recipient (their public key); sign as yourself (your private key).');

  mcq(31, 1, M, 'A browser must quickly check whether a web server\'s certificate is revoked without downloading a large list. The server includes a time-stamped, CA-signed status in the TLS handshake. What is this called?',
    ['OCSP stapling', 'The server "staples" a signed OCSP response to the handshake.'],
    [['Certificate pinning', 'Pinning hard-codes the expected certificate/key in the client.'],
     ['CRL distribution point', 'A CRL is a full list the client has to download.'],
     ['Key escrow', 'Escrow stores keys with a third party for recovery.']]);

  mcq(32, 1, E, 'Which certificate type secures www.example.com, mail.example.com and shop.example.com with a single certificate, but NOT example.org?',
    ['Wildcard certificate for *.example.com', 'A wildcard covers any single-level subdomain of one domain.'],
    [['Self-signed certificate', 'Self-signed certificates are not trusted by browsers by default.'],
     ['Code-signing certificate', 'Code-signing certificates sign software, not TLS servers.'],
     ['Root certificate', 'Root certificates sign intermediate CAs; they are not installed on web servers.']]);

  mcq(33, 1, M, 'A company requires that private keys used for its internal CA be generated, stored and used inside tamper-resistant hardware that never exports them. Which device should be used?',
    ['Hardware security module (HSM)', 'HSMs are dedicated, tamper-resistant appliances for key generation and cryptographic operations at scale.'],
    [['Trusted Platform Module (TPM)', 'A TPM is a chip on one motherboard used for boot integrity and disk keys, not a CA key store.'],
     ['Self-encrypting drive', 'SEDs encrypt stored data; they do not perform CA signing.'],
     ['Key escrow service', 'Escrow keeps copies of keys, the opposite of never exporting them.']]);

  mcq(34, 1, M, 'A payment processor replaces card numbers with random surrogate values in its analytics database, keeping the mapping in a separate secure vault. Which technique is this?',
    ['Tokenization', 'Tokens have no mathematical relationship to the original data, and the mapping is stored in a vault.'],
    [['Data masking', 'Masking hides part of the value (e.g., ****1234) but does not use a reversible vault mapping.'],
     ['Hashing', 'A hash is derived from the data and is not mapped in a vault.'],
     ['Steganography', 'Steganography hides data inside other media.']]);

  mcq(35, 1, E, 'Hiding a message inside the least significant bits of an image file is an example of:',
    ['Steganography', 'Steganography conceals the existence of data inside another file.'],
    [['Tokenization', 'Tokenization substitutes values with surrogates.'],
     ['Encryption', 'Encryption makes data unreadable, but its existence is obvious.'],
     ['Key stretching', 'Key stretching hardens passwords.']]);

  multi(36, 1, M, 'Which TWO are part of AAA in an authentication system? (Choose two.)',
    [['Authorization', 'Correct. Determines what an authenticated subject may do.'],
     ['Accounting', 'Correct. Records what the subject did (logs, sessions).']],
    [['Availability', 'Availability is part of the CIA triad, not AAA.'],
     ['Anonymization', 'Anonymization is a privacy technique.'],
     ['Attestation', 'Attestation proves state (e.g., device health) but is not one of the three As.']],
    'AAA = Authentication, Authorization, Accounting. RADIUS and TACACS+ are AAA protocols.');

  mcq(37, 1, H, 'An organization compares its current controls against the NIST CSF target profile to identify what is missing before a certification audit. What is this activity called?',
    ['Gap analysis', 'A gap analysis compares current state with a desired framework/target state.'],
    [['Penetration test', 'A pen test actively exploits vulnerabilities.'],
     ['Business impact analysis', 'A BIA identifies critical processes and the impact of their loss.'],
     ['Tabletop exercise', 'A tabletop walks through an incident scenario.']]);
})();
