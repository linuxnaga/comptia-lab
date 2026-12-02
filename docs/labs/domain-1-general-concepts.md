# Labs: 1.0 General Security Concepts

21 labs. Back to the [Lab Guide](../LABS.md).

> **Spoiler warning:** each lab ends with a full solution walkthrough.

- [LAB-003](#lab-003) PKI Triage: The Certificate That Fails the Audit (Beginner)
- [LAB-011](#lab-011) PKI Triage: The Certificate That Expired Overnight (Beginner)
- [LAB-012](#lab-012) PKI Triage: Legacy SHA-1 Signature (Beginner)
- [LAB-013](#lab-013) PKI Triage: A Key Too Short for PCI (Beginner)
- [LAB-014](#lab-014) PKI Triage: The MD5-Signed Storefront (Intermediate)
- [LAB-015](#lab-015) PKI Triage: Hostname Mismatch After Migration (Intermediate)
- [LAB-016](#lab-016) PKI Triage: Self-Signed Git Server (Intermediate)
- [LAB-017](#lab-017) PKI Triage: The Missing Intermediate (Intermediate)
- [LAB-018](#lab-018) PKI Triage: Deprecated Protocol on Checkout (Incident Responder)
- [LAB-019](#lab-019) PKI Triage: Revoked for Key Compromise (Incident Responder)
- [LAB-020](#lab-020) PKI Triage: Wrong Certificate Purpose (Incident Responder)
- [LAB-021](#lab-021) Password Storage Audit: The MD5-crypt Holdout (Beginner)
- [LAB-022](#lab-022) Unsalted Hashes in the Customer Database (Beginner)
- [LAB-023](#lab-023) Integrity Check: Tampered Installer on the Mirror (Beginner)
- [LAB-024](#lab-024) Identify the Hash Types from a Mixed Dump (Intermediate)
- [LAB-025](#lab-025) Release Signing: Which Tarball Is Authentic? (Intermediate)
- [LAB-026](#lab-026) Forged Webhook: Validate the HMAC (Intermediate)
- [LAB-027](#lab-027) Key Stretching Review: PBKDF2 Iterations (Intermediate)
- [LAB-028](#lab-028) NTDS Dump: Legacy LM Hashes Still Stored (Incident Responder)
- [LAB-029](#lab-029) Code Signing: The Update That Was Re-Signed (Incident Responder)
- [LAB-030](#lab-030) Cipher Suite Audit: Weak Crypto on the Mail Gateway (Incident Responder)

---

## LAB-003

### PKI Triage: The Certificate That Fails the Audit

- **Domain:** 1.0 General Security Concepts
- **Difficulty:** Beginner · ~12 min
- **Skills/tools:** openssl, PKI, X.509, hashing
- **Prompt:** `analyst@pki-ws:~/certs$`

**Scenario.** An external PCI ASV scan flagged portal.corp.local with "Weak certificate signature / insufficient key length". The web team copied the deployed certificate (web01.crt) and the CA bundle (chain.pem) to your workstation. Inspect the certificate, document every weakness, and generate a compliant replacement key and CSR for the internal CA.

**Topology**

```text
  Browser ──TLS──> [ LB vip portal.corp.local:443 ] ──> web01 (nginx)
                           presents: web01.crt
  Internal CA hierarchy:  CorpRootCA (offline) ─> CorpIssuingCA-02 (online)
```

**Evidence files:** `web01.crt`, `chain.pem`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Decode web01.crt in human-readable form with openssl. | Command |
| 2 | Submit the hashing algorithm used in the signature that makes it non-compliant. | Submit |
| 3 | Submit the RSA public key length in bits. | Submit |
| 4 | Generate a replacement private key and CSR (RSA >= 2048 or EC) with openssl req. | Command |
| 5 | Answer the revocation question in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. openssl x509 -in web01.crt -noout -text prints every field.
2. Look at "Signature Algorithm" and "Public-Key". SHA-1 is deprecated for signatures; RSA keys must be at least 2048 bits.
3. openssl req -new -newkey rsa:3072 -nodes -keyout portal.key -out portal.csr -sha256

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `openssl x509 -in web01.crt -noout -text` | Shows sha1WithRSAEncryption and a 1024-bit key. |
| 2 | `submit sha1` |  |
| 3 | `submit 1024` |  |
| 4 | `openssl req -new -newkey rsa:3072 -nodes -keyout portal.key -out portal.csr -sha256` | Compliant key + CSR. |
| 5 | `Remediation r1 → B` | OCSP with stapling. |

**Remediation r1:** Once the new certificate is installed, the old one must be revoked. Clients should learn its status in near real time without downloading a large list. Which mechanism do you configure?

Answer: **B. OCSP with OCSP stapling on the web server**

OCSP returns the status of a single certificate on demand, and OCSP stapling lets the server attach a signed, time-stamped OCSP response to the TLS handshake, improving privacy and performance. CRLs are periodically published lists (latency + size). Pinning restricts which certs are accepted but is not a revocation mechanism. Key escrow stores keys with a third party for recovery.

</details>

**Debrief.** You decoded an X.509 certificate, spotted a SHA-1 signature and 1024-bit RSA key (both below current baselines), produced a compliant CSR, and chose OCSP stapling for timely revocation. Exam tie-ins: PKI components (CA, RA, CSR, CRL, OCSP), key lengths, hashing collisions, certificate types (SAN, wildcard), and chain of trust.

---

## LAB-011

### PKI Triage: The Certificate That Expired Overnight

- **Domain:** 1.0 General Security Concepts
- **Difficulty:** Beginner · ~10 min
- **Skills/tools:** openssl, PKI, X.509, expired
- **Prompt:** `analyst@pki-ws:~/certs$`

**Scenario.** Northwind Health: Patients report a full-page browser warning on the appointment portal this morning. The help desk suspects "something with the certificate". The certificate for portal.northwind-health.org has been staged as portal.crt.

**Topology**

```text
  Clients ──TLS 443──> portal.northwind-health.org
  PKI:  Northwind Health Root CA (offline) ─> Northwind Health Issuing CA 01
  OCSP: http://ocsp.northwind-health.org
```

**Evidence files:** `portal.crt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Decode portal.crt in human-readable form with openssl x509. | Command |
| 2 | Submit the date the certificate stopped being valid (YYYY-MM-DD). | Submit |
| 3 | Generate a fresh private key and CSR (RSA >= 2048 or EC) with openssl req. | Command |
| 4 | Choose the correct action in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. Start with: openssl x509 -in portal.crt -noout -text  and read every field slowly.
2. Focus on the field named in the objective: Submit the date the certificate stopped being valid (YYYY-MM-DD).
3. Answer: 2026-11-28.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `openssl x509 -in portal.crt -noout -text` |  |
| 2 | `submit 2026-11-28` |  |
| 3 | `openssl req -new -newkey rsa:3072 -nodes -keyout new.key -out new.csr -sha256 -subj "/CN=portal.northwind-health.org"` |  |
| 4 | `Remediation r1 → A` | Automate issuance and renewal (ACME or a certificate lifecycle manager) with expiry monitoring and alerts at 30/14/7 days |

**Remediation r1:** The certificate simply expired. What prevents this from recurring across 300 web properties?

Answer: **A. Automate issuance and renewal (ACME or a certificate lifecycle manager) with expiry monitoring and alerts at 30/14/7 days**

Public CAs cap TLS certificate lifetimes, and those lifetimes keep getting shorter, so manual renewal does not scale. Automated issuance/renewal plus inventory and expiry alerting is the control. Disabling validation or dropping TLS removes confidentiality and authentication.

</details>

**Debrief.** Issue found: 2026-11-28. Public CAs cap TLS certificate lifetimes, and those lifetimes keep getting shorter, so manual renewal does not scale. Automated issuance/renewal plus inventory and expiry alerting is the control. Disabling validation or dropping TLS removes confidentiality and authentication. Exam tie-ins: certificate fields (subject, SAN, EKU, validity), chain of trust, CRL vs OCSP, key lengths and deprecated hashes/protocols.

---

## LAB-012

### PKI Triage: Legacy SHA-1 Signature

- **Domain:** 1.0 General Security Concepts
- **Difficulty:** Beginner · ~13 min
- **Skills/tools:** openssl, PKI, X.509, sha1
- **Prompt:** `analyst@pki-ws:~/certs$`

**Scenario.** Contoso Logistics: A partner integration fails with "certificate signature algorithm not allowed". Their TLS library rejects legacy hashes. The certificate for track.contoso-logistics.com has been staged as track.crt.

**Topology**

```text
  Clients ──TLS 443──> track.contoso-logistics.com
  PKI:  Contoso Logistics Root CA (offline) ─> Contoso Logistics Issuing CA 01
  OCSP: http://ocsp.contoso-logistics.com
```

**Evidence files:** `track.crt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Decode track.crt in human-readable form with openssl x509. | Command |
| 2 | Submit the hash algorithm used in the certificate signature. | Submit |
| 3 | Generate a fresh private key and CSR (RSA >= 2048 or EC) with openssl req. | Command |
| 4 | Choose the correct action in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. Start with: openssl x509 -in track.crt -noout -text  and read every field slowly.
2. Focus on the field named in the objective: Submit the hash algorithm used in the certificate signature.
3. Answer: sha1.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `openssl x509 -in track.crt -noout -text` |  |
| 2 | `submit sha1` |  |
| 3 | `openssl req -new -newkey rsa:3072 -nodes -keyout new.key -out new.csr -sha256 -subj "/CN=track.contoso-logistics.com"` |  |
| 4 | `Remediation r1 → B` | SHA-1 has practical collision attacks, so an attacker could forge a certificate with the same signature |

**Remediation r1:** Why do clients reject SHA-1 signatures on certificates?

Answer: **B. SHA-1 has practical collision attacks, so an attacker could forge a certificate with the same signature**

Collision resistance is what makes a signed hash trustworthy. SHA-1 collisions (e.g., SHAttered) make forged certificates feasible, so CAs and browsers require SHA-256 or stronger.

</details>

**Debrief.** Issue found: sha1. Collision resistance is what makes a signed hash trustworthy. SHA-1 collisions (e.g., SHAttered) make forged certificates feasible, so CAs and browsers require SHA-256 or stronger. Exam tie-ins: certificate fields (subject, SAN, EKU, validity), chain of trust, CRL vs OCSP, key lengths and deprecated hashes/protocols.

---

## LAB-013

### PKI Triage: A Key Too Short for PCI

- **Domain:** 1.0 General Security Concepts
- **Difficulty:** Beginner · ~16 min
- **Skills/tools:** openssl, PKI, X.509, weakkey
- **Prompt:** `analyst@pki-ws:~/certs$`

**Scenario.** Fabrikam Bank: The quarterly ASV scan for PCI DSS flagged the payments API with "insufficient public key length". The certificate for api.fabrikam-bank.com has been staged as api.crt.

**Topology**

```text
  Clients ──TLS 443──> api.fabrikam-bank.com
  PKI:  Fabrikam Bank Root CA (offline) ─> Fabrikam Bank Issuing CA 01
  OCSP: http://ocsp.fabrikam-bank.com
```

**Evidence files:** `api.crt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Decode api.crt in human-readable form with openssl x509. | Command |
| 2 | Submit the RSA public key size in bits. | Submit |
| 3 | Generate a fresh private key and CSR (RSA >= 2048 or EC) with openssl req. | Command |
| 4 | Choose the correct action in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. Start with: openssl x509 -in api.crt -noout -text  and read every field slowly.
2. Focus on the field named in the objective: Submit the RSA public key size in bits.
3. Answer: 1024.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `openssl x509 -in api.crt -noout -text` |  |
| 2 | `submit 1024` |  |
| 3 | `openssl req -new -newkey rsa:3072 -nodes -keyout new.key -out new.csr -sha256 -subj "/CN=api.fabrikam-bank.com"` |  |
| 4 | `Remediation r1 → C` | ECDSA P-256 (or RSA 3072) generated fresh, never reusing the old private key |

**Remediation r1:** Which replacement key meets current baselines with the best performance for TLS?

Answer: **C. ECDSA P-256 (or RSA 3072) generated fresh, never reusing the old private key**

RSA under 2048 bits is factorable within reach of well-funded attackers. ECC P-256 offers ~128-bit security with small keys and fast handshakes; RSA 3072 is the RSA equivalent. Always generate a new key pair.

</details>

**Debrief.** Issue found: 1024. RSA under 2048 bits is factorable within reach of well-funded attackers. ECC P-256 offers ~128-bit security with small keys and fast handshakes; RSA 3072 is the RSA equivalent. Always generate a new key pair. Exam tie-ins: certificate fields (subject, SAN, EKU, validity), chain of trust, CRL vs OCSP, key lengths and deprecated hashes/protocols.

---

## LAB-014

### PKI Triage: The MD5-Signed Storefront

- **Domain:** 1.0 General Security Concepts
- **Difficulty:** Intermediate · ~19 min
- **Skills/tools:** openssl, PKI, X.509, md5
- **Prompt:** `analyst@pki-ws:~/certs$`

**Scenario.** Tailspin Toys: A pen-test report lists "Certificate signed with a broken hash algorithm" on the storefront. The certificate came from a legacy internal CA. The certificate for shop.tailspintoys.com has been staged as shop.crt.

**Topology**

```text
  Clients ──TLS 443──> shop.tailspintoys.com
  PKI:  Tailspin Toys Root CA (offline) ─> Tailspin Legacy Root 2009
  OCSP: http://ocsp.tailspintoys.com
```

**Evidence files:** `shop.crt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Decode shop.crt in human-readable form with openssl x509. | Command |
| 2 | Submit the broken hash algorithm used in the signature. | Submit |
| 3 | Generate a fresh private key and CSR (RSA >= 2048 or EC) with openssl req. | Command |
| 4 | Choose the correct action in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. Start with: openssl x509 -in shop.crt -noout -text  and read every field slowly.
2. Focus on the field named in the objective: Submit the broken hash algorithm used in the signature.
3. Answer: md5.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `openssl x509 -in shop.crt -noout -text` |  |
| 2 | `submit md5` |  |
| 3 | `openssl req -new -newkey rsa:3072 -nodes -keyout new.key -out new.csr -sha256 -subj "/CN=shop.tailspintoys.com"` |  |
| 4 | `Remediation r1 → D` | Retire the legacy CA, stand up an issuing CA that signs with SHA-256, and reissue every leaf certificate |

**Remediation r1:** The legacy CA itself still signs with MD5. What is the right fix?

Answer: **D. Retire the legacy CA, stand up an issuing CA that signs with SHA-256, and reissue every leaf certificate**

MD5 collisions were used to forge a rogue CA certificate in 2008. If the CA signs with MD5, every certificate it issues is suspect; the CA must be replaced and leaves reissued.

</details>

**Debrief.** Issue found: md5. MD5 collisions were used to forge a rogue CA certificate in 2008. If the CA signs with MD5, every certificate it issues is suspect; the CA must be replaced and leaves reissued. Exam tie-ins: certificate fields (subject, SAN, EKU, validity), chain of trust, CRL vs OCSP, key lengths and deprecated hashes/protocols.

---

## LAB-015

### PKI Triage: Hostname Mismatch After Migration

- **Domain:** 1.0 General Security Concepts
- **Difficulty:** Intermediate · ~10 min
- **Skills/tools:** openssl, PKI, X.509, san
- **Prompt:** `analyst@pki-ws:~/certs$`

**Scenario.** Adatum Energy: After a migration the payments site shows "NET::ERR_CERT_COMMON_NAME_INVALID". The ops team copied the certificate from the main website. The certificate for payments.adatum-energy.net has been staged as payments.crt.

**Topology**

```text
  Clients ──TLS 443──> payments.adatum-energy.net
  PKI:  Adatum Energy Root CA (offline) ─> Adatum Energy Issuing CA 01
  OCSP: http://ocsp.adatum-energy.net
```

**Evidence files:** `payments.crt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Decode payments.crt in human-readable form with openssl x509. | Command |
| 2 | Reproduce the browser error with openssl s_client and -verify_hostname. | Command |
| 3 | Submit the verify return code number reported by openssl. | Submit |
| 4 | Generate a fresh private key and CSR (RSA >= 2048 or EC) with openssl req. | Command |
| 5 | Choose the correct action in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. Start with: openssl x509 -in payments.crt -noout -text  and read every field slowly.
2. Next run: openssl s_client -connect payments.adatum-energy.net:443 -verify_hostname payments.adatum-energy.net
3. Answer: 62.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `openssl x509 -in payments.crt -noout -text` |  |
| 2 | `openssl s_client -connect payments.adatum-energy.net:443 -verify_hostname payments.adatum-energy.net` |  |
| 3 | `submit 62` |  |
| 4 | `openssl req -new -newkey rsa:3072 -nodes -keyout new.key -out new.csr -sha256 -subj "/CN=payments.adatum-energy.net"` |  |
| 5 | `Remediation r1 → A` | Reissue with a Subject Alternative Name list containing payments.adatum-energy.net and www.adatum-energy.net |

**Remediation r1:** Which certificate design fixes this while keeping one certificate for both sites?

Answer: **A. Reissue with a Subject Alternative Name list containing payments.adatum-energy.net and www.adatum-energy.net**

Clients match the hostname against the SAN extension (the CN is legacy). Multi-domain (SAN) or wildcard certificates cover several names; the O field is not used for matching.

</details>

**Debrief.** Issue found: 62. Clients match the hostname against the SAN extension (the CN is legacy). Multi-domain (SAN) or wildcard certificates cover several names; the O field is not used for matching. Exam tie-ins: certificate fields (subject, SAN, EKU, validity), chain of trust, CRL vs OCSP, key lengths and deprecated hashes/protocols.

---

## LAB-016

### PKI Triage: Self-Signed Git Server

- **Domain:** 1.0 General Security Concepts
- **Difficulty:** Intermediate · ~13 min
- **Skills/tools:** openssl, PKI, X.509, selfsigned
- **Prompt:** `analyst@pki-ws:~/certs$`

**Scenario.** Litware Labs: Developers keep clicking through a warning on the internal Git server and CI jobs use "-k" to ignore TLS errors. Security wants it fixed properly. The certificate for git.litware.io has been staged as git.crt.

**Topology**

```text
  Clients ──TLS 443──> git.litware.io
  PKI:  Litware Labs Root CA (offline) ─> Litware Labs Issuing CA 01
  OCSP: http://ocsp.litware.io
```

**Evidence files:** `git.crt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Decode git.crt in human-readable form with openssl x509. | Command |
| 2 | Validate the certificate with openssl verify. | Command |
| 3 | Submit the openssl verify error number. | Submit |
| 4 | Generate a fresh private key and CSR (RSA >= 2048 or EC) with openssl req. | Command |
| 5 | Choose the correct action in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. Start with: openssl x509 -in git.crt -noout -text  and read every field slowly.
2. Next run: openssl verify git.crt
3. Answer: 18.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `openssl x509 -in git.crt -noout -text` |  |
| 2 | `openssl verify git.crt` |  |
| 3 | `submit 18` |  |
| 4 | `openssl req -new -newkey rsa:3072 -nodes -keyout new.key -out new.csr -sha256 -subj "/CN=git.litware.io"` |  |
| 5 | `Remediation r1 → B` | Issue it from the internal enterprise CA whose root is distributed to all managed devices, then remove every "-k/--insecure" flag |

**Remediation r1:** What is the BEST long-term fix for internal services like this?

Answer: **B. Issue it from the internal enterprise CA whose root is distributed to all managed devices, then remove every "-k/--insecure" flag**

Self-signed certificates cannot be validated against a trust anchor, so users learn to ignore warnings (enabling on-path attacks). An internal PKI with a trusted root provides validation without public CA costs.

</details>

**Debrief.** Issue found: 18. Self-signed certificates cannot be validated against a trust anchor, so users learn to ignore warnings (enabling on-path attacks). An internal PKI with a trusted root provides validation without public CA costs. Exam tie-ins: certificate fields (subject, SAN, EKU, validity), chain of trust, CRL vs OCSP, key lengths and deprecated hashes/protocols.

---

## LAB-017

### PKI Triage: The Missing Intermediate

- **Domain:** 1.0 General Security Concepts
- **Difficulty:** Intermediate · ~16 min
- **Skills/tools:** openssl, PKI, X.509, chain
- **Prompt:** `analyst@pki-ws:~/certs$`

**Scenario.** Proseware Insurance: Desktop browsers load the claims site fine, but Android apps and the partner's Java client fail with "unable to find valid certification path". The certificate for claims.proseware.co has been staged as claims.crt.

**Topology**

```text
  Clients ──TLS 443──> claims.proseware.co
  PKI:  Proseware Insurance Root CA (offline) ─> Proseware Issuing CA G2
  OCSP: http://ocsp.proseware.co
```

**Evidence files:** `claims.crt`, `root.pem`, `intermediate.pem`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Decode claims.crt in human-readable form with openssl x509. | Command |
| 2 | Verify the leaf against root.pem only, reproducing the client failure. | Command |
| 3 | Submit the CN of the CA certificate the server fails to send. | Submit |
| 4 | Build a full chain file (leaf followed by intermediate) for the web server. | Command |
| 5 | Choose the correct action in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. Start with: openssl x509 -in claims.crt -noout -text  and read every field slowly.
2. Next run: openssl verify -CAfile root.pem claims.crt
3. Answer: Proseware Issuing CA G2.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `openssl x509 -in claims.crt -noout -text` |  |
| 2 | `openssl verify -CAfile root.pem claims.crt` |  |
| 3 | `submit Proseware Issuing CA G2` |  |
| 4 | `cat claims.crt intermediate.pem > fullchain.pem` |  |
| 5 | `Remediation r1 → C` | Browsers often fetch or cache missing intermediates (AIA chasing); strict clients require the server to send the full chain |

**Remediation r1:** Why did desktop browsers work while apps failed?

Answer: **C. Browsers often fetch or cache missing intermediates (AIA chasing); strict clients require the server to send the full chain**

The server must present leaf + intermediate(s). Browsers may paper over the gap with cached intermediates or AIA fetching, which hides the misconfiguration until a strict client connects.

</details>

**Debrief.** Issue found: Proseware Issuing CA G2. The server must present leaf + intermediate(s). Browsers may paper over the gap with cached intermediates or AIA fetching, which hides the misconfiguration until a strict client connects. Exam tie-ins: certificate fields (subject, SAN, EKU, validity), chain of trust, CRL vs OCSP, key lengths and deprecated hashes/protocols.

---

## LAB-018

### PKI Triage: Deprecated Protocol on Checkout

- **Domain:** 1.0 General Security Concepts
- **Difficulty:** Incident Responder · ~19 min
- **Skills/tools:** openssl, PKI, X.509, tls1
- **Prompt:** `analyst@pki-ws:~/certs$`

**Scenario.** Woodgrove Retail: The certificate itself is compliant, but a PCI assessor says the checkout server still negotiates deprecated protocol versions. Find the weakest protocol it accepts and harden the nginx configuration. The certificate for checkout.woodgrove.shop has been staged as checkout.crt.

**Topology**

```text
  Clients ──TLS 443──> checkout.woodgrove.shop
  PKI:  Woodgrove Retail Root CA (offline) ─> Woodgrove Retail Issuing CA 01
  OCSP: http://ocsp.woodgrove.shop
```

**Evidence files:** `checkout.crt`, `nginx.conf`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Decode checkout.crt in human-readable form with openssl x509. | Command |
| 2 | Probe the server with openssl s_client forcing TLS 1.0 (-tls1). | Command |
| 3 | Submit the lowest protocol version the server accepts (as openssl names it). | Submit |
| 4 | Restrict nginx to TLS 1.2 and 1.3 with sed -i on nginx.conf. | Command |
| 5 | Choose the correct action in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. Start with: openssl x509 -in checkout.crt -noout -text  and read every field slowly.
2. Next run: openssl s_client -connect checkout.woodgrove.shop:443 -tls1
3. Answer: TLSv1.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `openssl x509 -in checkout.crt -noout -text` |  |
| 2 | `openssl s_client -connect checkout.woodgrove.shop:443 -tls1` |  |
| 3 | `submit TLSv1` |  |
| 4 | `sed -i 's/ssl_protocols .*/ssl_protocols TLSv1.2 TLSv1.3;/' nginx.conf` |  |
| 5 | `Remediation r1 → D` | Disable SSL 3.0, TLS 1.0 and 1.1; allow TLS 1.2 with AEAD ciphers and prefer TLS 1.3 |

**Remediation r1:** Which statement about protocol hardening is correct?

Answer: **D. Disable SSL 3.0, TLS 1.0 and 1.1; allow TLS 1.2 with AEAD ciphers and prefer TLS 1.3**

TLS 1.0/1.1 are deprecated (RFC 8996) and prohibited for PCI DSS. Certificate strength does not compensate for weak protocol/cipher negotiation.

</details>

**Debrief.** Issue found: TLSv1. TLS 1.0/1.1 are deprecated (RFC 8996) and prohibited for PCI DSS. Certificate strength does not compensate for weak protocol/cipher negotiation. Exam tie-ins: certificate fields (subject, SAN, EKU, validity), chain of trust, CRL vs OCSP, key lengths and deprecated hashes/protocols.

---

## LAB-019

### PKI Triage: Revoked for Key Compromise

- **Domain:** 1.0 General Security Concepts
- **Difficulty:** Incident Responder · ~10 min
- **Skills/tools:** openssl, PKI, X.509, revoked
- **Prompt:** `analyst@pki-ws:~/certs$`

**Scenario.** Wide World Importers: Threat intel says a former contractor leaked a private key. Before rotating anything, confirm the status of the VPN portal certificate with the CA's OCSP responder. The certificate for vpn.wwimporters.com has been staged as vpn.crt.

**Topology**

```text
  Clients ──TLS 443──> vpn.wwimporters.com
  PKI:  Wide World Importers Root CA (offline) ─> Wide World Importers Issuing CA 01
  OCSP: http://ocsp.wwimporters.com
```

**Evidence files:** `vpn.crt`, `issuer.pem`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Decode vpn.crt in human-readable form with openssl x509. | Command |
| 2 | Query the OCSP responder for vpn.crt using issuer.pem. | Command |
| 3 | Submit the revocation reason returned by OCSP. | Submit |
| 4 | Generate a fresh private key and CSR (RSA >= 2048 or EC) with openssl req. | Command |
| 5 | Choose the correct action in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. Start with: openssl x509 -in vpn.crt -noout -text  and read every field slowly.
2. Next run: openssl ocsp -issuer issuer.pem -cert vpn.crt -url http://ocsp.wwimporters.com
3. Answer: keyCompromise.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `openssl x509 -in vpn.crt -noout -text` |  |
| 2 | `openssl ocsp -issuer issuer.pem -cert vpn.crt -url http://ocsp.wwimporters.com` |  |
| 3 | `submit keyCompromise` |  |
| 4 | `openssl req -new -newkey rsa:3072 -nodes -keyout new.key -out new.csr -sha256 -subj "/CN=vpn.wwimporters.com"` |  |
| 5 | `Remediation r1 → A` | Generate a brand-new key pair on the appliance (or HSM), issue a new certificate, and investigate how the old key leaked |

**Remediation r1:** The certificate is revoked for key compromise. What must happen with the replacement?

Answer: **A. Generate a brand-new key pair on the appliance (or HSM), issue a new certificate, and investigate how the old key leaked**

Revocation for keyCompromise means the private key must never be used again. Reusing the CSR reuses the key. Revocation is permanent (except "certificateHold").

</details>

**Debrief.** Issue found: keyCompromise. Revocation for keyCompromise means the private key must never be used again. Reusing the CSR reuses the key. Revocation is permanent (except "certificateHold"). Exam tie-ins: certificate fields (subject, SAN, EKU, validity), chain of trust, CRL vs OCSP, key lengths and deprecated hashes/protocols.

---

## LAB-020

### PKI Triage: Wrong Certificate Purpose

- **Domain:** 1.0 General Security Concepts
- **Difficulty:** Incident Responder · ~13 min
- **Skills/tools:** openssl, PKI, X.509, eku
- **Prompt:** `analyst@pki-ws:~/certs$`

**Scenario.** Trey Research: An admin requested a certificate for the lab-information system but picked the wrong template in the CA web form. TLS clients reject it with "unsupported certificate purpose". The certificate for lims.treyresearch.net has been staged as lims.crt.

**Topology**

```text
  Clients ──TLS 443──> lims.treyresearch.net
  PKI:  Trey Research Root CA (offline) ─> Trey Research Issuing CA 01
  OCSP: http://ocsp.treyresearch.net
```

**Evidence files:** `lims.crt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Decode lims.crt in human-readable form with openssl x509. | Command |
| 2 | Submit the Extended Key Usage value present in the certificate. | Submit |
| 3 | Generate a fresh private key and CSR (RSA >= 2048 or EC) with openssl req. | Command |
| 4 | Choose the correct action in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. Start with: openssl x509 -in lims.crt -noout -text  and read every field slowly.
2. Focus on the field named in the objective: Submit the Extended Key Usage value present in the certificate.
3. Answer: Code Signing.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `openssl x509 -in lims.crt -noout -text` |  |
| 2 | `submit Code Signing` |  |
| 3 | `openssl req -new -newkey rsa:3072 -nodes -keyout new.key -out new.csr -sha256 -subj "/CN=lims.treyresearch.net"` |  |
| 4 | `Remediation r1 → B` | Restrict templates by role: only approved web-server templates (EKU serverAuth) are available to server admins, with RA approval |

**Remediation r1:** How should the CA prevent this class of mistake?

Answer: **B. Restrict templates by role: only approved web-server templates (EKU serverAuth) are available to server admins, with RA approval**

EKU constrains what a certificate may be used for. Template permissions and registration-authority review enforce least privilege in the PKI; an "everything" certificate would let a web admin sign code.

</details>

**Debrief.** Issue found: Code Signing. EKU constrains what a certificate may be used for. Template permissions and registration-authority review enforce least privilege in the PKI; an "everything" certificate would let a web admin sign code. Exam tie-ins: certificate fields (subject, SAN, EKU, validity), chain of trust, CRL vs OCSP, key lengths and deprecated hashes/protocols.

---

## LAB-021

### Password Storage Audit: The MD5-crypt Holdout

- **Domain:** 1.0 General Security Concepts
- **Difficulty:** Beginner · ~10 min
- **Skills/tools:** shadow, john, MD5-crypt, hashing
- **Prompt:** `analyst@crypto-lab:~/case$`

**Scenario.** Northwind Health is migrating its Linux fleet to a hardened baseline. An auditor exported /etc/shadow from the legacy app server app07 (authorized under the audit charter). Identify which account still uses an obsolete hash scheme and prove the risk with an authorized dictionary test.

**Topology**

```text
  app07 (RHEL 6, legacy) ──export──> audit workstation (offline)
  Scheme IDs: $1$=MD5-crypt  $5$=SHA-256-crypt  $6$=SHA-512-crypt  $y$=yescrypt
```

**Evidence files:** `shadow.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Review shadow.txt and the hash scheme prefixes. | Command |
| 2 | Submit the account that uses MD5-crypt ($1$). | Submit |
| 3 | Run the authorized dictionary test with john against shadow.txt. | Command |
| 4 | Submit the number of days since epoch when that password was last changed (field 3). | Submit |
| 5 | Choose the best remediation in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. grep '\$1\$' shadow.txt  (or just read the prefixes)
2. john --wordlist=rockyou.txt shadow.txt ; field 3 of the shadow line is the last-change day.
3. Answers: legacy_ftp and 17201.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `cat shadow.txt` |  |
| 2 | `submit legacy_ftp` |  |
| 3 | `john --wordlist=rockyou.txt shadow.txt` |  |
| 4 | `submit 17201` |  |
| 5 | `Remediation r1 → C` | Disable or re-provision it, force a new strong password stored with yescrypt/SHA-512-crypt, and enforce password aging |

**Remediation r1:** Best fix for the legacy_ftp account?

Answer: **C. Disable or re-provision it, force a new strong password stored with yescrypt/SHA-512-crypt, and enforce password aging**

MD5-crypt is fast to brute force on GPUs. Modern adaptive schemes (yescrypt, SHA-512-crypt with high rounds, bcrypt, Argon2) add cost; stale service accounts should be disabled or rotated.

</details>

**Debrief.** Hash prefixes reveal the algorithm; MD5-crypt plus a 2015 password fell in seconds. Exam tie-ins: salting, key stretching, password aging, and why fast hashes are unsuitable for passwords.

---

## LAB-022

### Unsalted Hashes in the Customer Database

- **Domain:** 1.0 General Security Concepts
- **Difficulty:** Beginner · ~14 min
- **Skills/tools:** MD5, salting, awk, uniq
- **Prompt:** `analyst@crypto-lab:~/case$`

**Scenario.** A bug-bounty researcher reported that a backup of the Tailspin Toys customer table was publicly readable. You have the users.csv extract. Determine how passwords are stored and whether identical passwords can be spotted at a glance.

**Topology**

```text
  shop-db01 (MySQL) ──nightly dump──> misconfigured bucket (now closed)
```

**Evidence files:** `users.csv`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Count how many times each hash appears (awk/cut + sort + uniq -c). | Command |
| 2 | Submit how many customers share the most common hash. | Submit |
| 3 | Submit the hashing algorithm used (32 hex characters, no salt). | Submit |
| 4 | Choose the best remediation in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. awk -F, '{print $3}' users.csv | sort | uniq -c
2. The most common hash appears 3 times. 32 hex characters with no salt = MD5.
3. Answers: 3 and md5.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `awk -F, '{print $3}' users.csv \| sort \| uniq -c` |  |
| 2 | `submit 3` |  |
| 3 | `submit md5` |  |
| 4 | `Remediation r1 → D` | Use a unique random salt per user with an adaptive algorithm (Argon2id or bcrypt), and force resets for all exposed accounts |

**Remediation r1:** How should the application store passwords?

Answer: **D. Use a unique random salt per user with an adaptive algorithm (Argon2id or bcrypt), and force resets for all exposed accounts**

Without salts, identical passwords produce identical hashes and precomputed rainbow tables apply. Salts make each hash unique; adaptive algorithms slow brute force. Encoding is not protection.

</details>

**Debrief.** Identical hashes exposed shared passwords instantly (5f4dcc... is the MD5 of "password"). Exam tie-ins: salting, rainbow tables, key stretching, hashing vs encoding vs encryption.

---

## LAB-023

### Integrity Check: Tampered Installer on the Mirror

- **Domain:** 1.0 General Security Concepts
- **Difficulty:** Beginner · ~18 min
- **Skills/tools:** sha256sum, integrity, supply chain
- **Prompt:** `analyst@crypto-lab:~/case$`

**Scenario.** Contoso Logistics mirrors vendor installers internally. An EDR alert fired when a technician ran one of them. Use the vendor-published SHA256SUMS to find which mirrored file was modified.

**Topology**

```text
  vendor.example (publishes SHA256SUMS + signature) ──sync──> mirror01 ──> technicians
```

**Evidence files:** `SHA256SUMS`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Verify every file against SHA256SUMS in one command. | Command |
| 2 | Submit the file name that failed verification. | Submit |
| 3 | Confirm the checksum list itself is authentic with gpg --verify SHA256SUMS.sig. | Command |
| 4 | Choose the best remediation in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. sha256sum -c SHA256SUMS checks all listed files.
2. A hash list is only trustworthy if it is signed: gpg --verify SHA256SUMS.sig SHA256SUMS
3. Answer: agent-setup-7.2.msi

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `sha256sum -c SHA256SUMS` |  |
| 2 | `submit agent-setup-7.2.msi` |  |
| 3 | `gpg --verify SHA256SUMS.sig SHA256SUMS` |  |
| 4 | `Remediation r1 → A` | Quarantine it, hunt for hosts that executed it (by hash), and investigate how the mirror was modified |

**Remediation r1:** Next step for the tampered installer?

Answer: **A. Quarantine it, hunt for hosts that executed it (by hash), and investigate how the mirror was modified**

A hash mismatch against a signed manifest proves modification. Treat it as an incident: scope executions, preserve the file, and fix the mirror compromise.

</details>

**Debrief.** Hashes give integrity only when the reference hashes are authentic, hence the GPG signature on SHA256SUMS. Exam tie-ins: integrity, digital signatures, supply-chain attacks.

---

## LAB-024

### Identify the Hash Types from a Mixed Dump

- **Domain:** 1.0 General Security Concepts
- **Difficulty:** Intermediate · ~10 min
- **Skills/tools:** hashid, NTLM, bcrypt, identification
- **Prompt:** `analyst@crypto-lab:~/case$`

**Scenario.** Incident responders at Fabrikam Bank recovered a text file of hashes from an attacker's staging folder. Identify the formats so the team knows which systems they came from and how urgent rotation is.

**Topology**

```text
  attacker staging share \\fs02\tmp$  ──recovered──> IR workstation
```

**Evidence files:** `hashes.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Run hashid against hashes.txt. | Command |
| 2 | Submit the line number of the Windows NTLM hash. | Submit |
| 3 | Submit the bcrypt cost factor used on line 1. | Submit |
| 4 | Choose the best remediation in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. hashid hashes.txt
2. NTLM is 32 hex characters (MD4 of UTF-16LE). bcrypt is $2b$<cost>$...
3. Answers: 2 and 12.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `hashid hashes.txt` |  |
| 2 | `submit 2` |  |
| 3 | `submit 12` |  |
| 4 | `Remediation r1 → B` | The NTLM hash: it is unsalted and can be used directly in pass-the-hash attacks without cracking |

**Remediation r1:** Which hash in the dump represents the most urgent risk and why?

Answer: **B. The NTLM hash: it is unsalted and can be used directly in pass-the-hash attacks without cracking**

NTLM hashes are password-equivalent on Windows networks (pass-the-hash). bcrypt and SHA-512-crypt with high rounds are deliberately slow. Rotate the NTLM account immediately and look for lateral movement.

</details>

**Debrief.** Hash formats leak their origin and strength. Exam tie-ins: NTLM vs Kerberos, pass-the-hash, adaptive hashing (bcrypt cost, rounds).

---

## LAB-025

### Release Signing: Which Tarball Is Authentic?

- **Domain:** 1.0 General Security Concepts
- **Difficulty:** Intermediate · ~14 min
- **Skills/tools:** gpg, digital signature, non-repudiation
- **Prompt:** `analyst@crypto-lab:~/case$`

**Scenario.** Litware Labs distributes two release candidates of an internal tool. A developer claims one was rebuilt on their laptop "just to fix a typo". Verify both detached signatures to find out which artifact the release key really signed.

**Topology**

```text
  release-signing HSM (key 0x4E2D7C1A9B33F610) ──signs──> artifacts on files.litware.io
```

**Evidence files:** `tool-2.4.0.tar.gz.asc`, `tool-2.4.1.tar.gz.asc`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Verify the 2.4.0 signature. | Command |
| 2 | Verify the 2.4.1 signature. | Command |
| 3 | Submit the version whose artifact no longer matches its signature. | Submit |
| 4 | Choose the best remediation in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. gpg --verify <file>.asc <file>
2. Look for "BAD signature".
3. Answer: 2.4.1

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `gpg --verify tool-2.4.0.tar.gz.asc tool-2.4.0.tar.gz` |  |
| 2 | `gpg --verify tool-2.4.1.tar.gz.asc tool-2.4.1.tar.gz` |  |
| 3 | `submit 2.4.1` |  |
| 4 | `Remediation r1 → C` | The artifact changed after signing; only the holder of the private key can produce a valid signature, so the rebuild is not an authorized release |

**Remediation r1:** What does the BAD signature prove?

Answer: **C. The artifact changed after signing; only the holder of the private key can produce a valid signature, so the rebuild is not an authorized release**

A signature binds the signer to exact content (integrity + authenticity + non-repudiation). Any modification invalidates it. Re-sign only through the controlled release process.

</details>

**Debrief.** Detached signatures prove origin and integrity. Exam tie-ins: digital signatures, non-repudiation, code signing, key custody in HSMs.

---

## LAB-026

### Forged Webhook: Validate the HMAC

- **Domain:** 1.0 General Security Concepts
- **Difficulty:** Intermediate · ~18 min
- **Skills/tools:** HMAC, openssl dgst, integrity, authentication
- **Prompt:** `analyst@crypto-lab:~/case$`

**Scenario.** Woodgrove Retail receives payment webhooks signed with HMAC-SHA256 using a shared secret. Two webhooks marked an order as "paid". Recompute the HMACs to find the forged request.

**Topology**

```text
  payment provider ──HTTPS POST + X-Signature──> webhook.woodgrove.shop
```

**Evidence files:** `req-7731.json`, `req-7732.json`, `headers.txt`, `secret.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Compute the HMAC-SHA256 of req-7731.json with the shared secret. | Command |
| 2 | Compute the HMAC-SHA256 of req-7732.json. | Command |
| 3 | Submit the order ID of the forged webhook. | Submit |
| 4 | Choose the best remediation in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. openssl dgst -sha256 -hmac whsec_CHANGE_ME_42 req-7731.json
2. Compare each output to headers.txt.
3. Answer: W-7732

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `openssl dgst -sha256 -hmac whsec_CHANGE_ME_42 req-7731.json` |  |
| 2 | `openssl dgst -sha256 -hmac whsec_CHANGE_ME_42 req-7732.json` |  |
| 3 | `submit W-7732` |  |
| 4 | `Remediation r1 → D` | Reject any request whose HMAC does not match using a constant-time comparison, include a timestamp to block replays, and keep the secret in a vault |

**Remediation r1:** How should the webhook endpoint handle signatures going forward?

Answer: **D. Reject any request whose HMAC does not match using a constant-time comparison, include a timestamp to block replays, and keep the secret in a vault**

HMAC provides integrity and authentication with a shared key. Constant-time comparison avoids timing leaks; timestamps/nonces prevent replay; secrets belong in a vault, not in files.

</details>

**Debrief.** HMAC = hash + secret key: it authenticates the sender and detects tampering. Exam tie-ins: integrity, MACs vs digital signatures, replay protection.

---

## LAB-027

### Key Stretching Review: PBKDF2 Iterations

- **Domain:** 1.0 General Security Concepts
- **Difficulty:** Intermediate · ~10 min
- **Skills/tools:** PBKDF2, key stretching, grep, configuration
- **Prompt:** `analyst@crypto-lab:~/case$`

**Scenario.** Adatum Energy's customer portal hashes passwords with PBKDF2. A code review flagged the configuration as "too weak". Find the iteration count and the salt length the app uses.

**Topology**

```text
  portal-app (Java) ──> config/security.yml
```

**Evidence files:** `security.yml`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Search security.yml for the hashing parameters with grep. | Command |
| 2 | Submit the configured iteration count. | Submit |
| 3 | Submit the salt length in bytes. | Submit |
| 4 | Choose the best remediation in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. grep -A4 password_hashing security.yml  (or grep -E "iterations|salt" security.yml)
2. OWASP guidance for PBKDF2-HMAC-SHA256 is in the hundreds of thousands of iterations; salts should be at least 16 bytes.
3. Answers: 1000 and 4.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `grep -E "iterations\|salt" security.yml` |  |
| 2 | `submit 1000` |  |
| 3 | `submit 4` |  |
| 4 | `Remediation r1 → A` | Raise PBKDF2 to ~600,000 iterations (or migrate to Argon2id) with 16+ byte random salts, rehashing on next login |

**Remediation r1:** What change best strengthens this configuration?

Answer: **A. Raise PBKDF2 to ~600,000 iterations (or migrate to Argon2id) with 16+ byte random salts, rehashing on next login**

Key stretching multiplies the attacker's cost per guess; 1000 iterations is decades out of date. Salts must be unique and random (16+ bytes). Rehash transparently at next successful login.

</details>

**Debrief.** Key stretching and salting work together: salts defeat precomputation, iterations slow brute force. Exam tie-ins: PBKDF2, bcrypt, Argon2, salting.

---

## LAB-028

### NTDS Dump: Legacy LM Hashes Still Stored

- **Domain:** 1.0 General Security Concepts
- **Difficulty:** Incident Responder · ~14 min
- **Skills/tools:** LM hash, NTLM, Active Directory, grep -v
- **Prompt:** `analyst@crypto-lab:~/case$`

**Scenario.** During an authorized red-team engagement at Proseware Insurance, the team extracted NTDS hashes from a domain controller backup. LM hashes should be disabled domain-wide. Find which accounts still have a real LM hash (not the empty-LM placeholder).

**Topology**

```text
  DC01/DC02 (Windows Server) ──backup──> red team evidence vault (encrypted)
```

**Evidence files:** `ntds_hashes.txt`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Filter out the empty-LM placeholder (aad3b435b51404ee...) with grep -v. | Command |
| 2 | Submit how many accounts still store an LM hash. | Submit |
| 3 | Submit the privileged-sounding account among them. | Submit |
| 4 | Choose the best remediation in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. grep -v aad3b435b51404ee ntds_hashes.txt
2. Count the remaining lines (or add | wc -l).
3. Answers: 2 and old_admin.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `grep -v aad3b435b51404ee ntds_hashes.txt` |  |
| 2 | `grep -v aad3b435b51404ee ntds_hashes.txt \| wc -l` |  |
| 3 | `submit 2` |  |
| 4 | `submit old_admin` |  |
| 5 | `Remediation r1 → B` | Enforce "Do not store LAN Manager hash value on next password change" via GPO, then force password resets for affected accounts |

**Remediation r1:** Which control removes this weakness?

Answer: **B. Enforce "Do not store LAN Manager hash value on next password change" via GPO, then force password resets for affected accounts**

LM hashes split passwords into two uppercase 7-character halves and are trivially cracked. The GPO stops storage, but existing LM hashes remain until the password changes, so force resets.

</details>

**Debrief.** LM is the weakest Windows password representation; even with NTLM present, a stored LM hash undermines the account. Exam tie-ins: password hashing on Windows, legacy protocol risk, GPO hardening.

---

## LAB-029

### Code Signing: The Update That Was Re-Signed

- **Domain:** 1.0 General Security Concepts
- **Difficulty:** Incident Responder · ~18 min
- **Skills/tools:** Authenticode, code signing, supply chain, Windows
- **Prompt:** `PS C:\Updates>`

**Scenario.** Wide World Importers' software deployment tool flagged an auto-update for the warehouse scanner app. Check the Authenticode signatures of the current and new versions and identify who actually signed the update.

**Topology**

```text
  vendor update server ──> SCCM distribution point ──> 450 warehouse handhelds
```

**Evidence files:** `ScannerApp-5.0.exe`, `ScannerApp-5.1.exe`

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Check the signature of ScannerApp-5.0.exe. | Command |
| 2 | Check the signature of ScannerApp-5.1.exe. | Command |
| 3 | Submit the exact publisher CN on the 5.1 update. | Submit |
| 4 | Choose the best remediation in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. Get-AuthenticodeSignature .\ScannerApp-5.1.exe
2. Compare the spelling of the publisher name very carefully.
3. Answer: Northgate Scanner Systrns Ltd (note "Systrns").

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `Get-AuthenticodeSignature .\ScannerApp-5.0.exe` |  |
| 2 | `Get-AuthenticodeSignature .\ScannerApp-5.1.exe` |  |
| 3 | `submit Northgate Scanner Systrns Ltd` |  |
| 4 | `Remediation r1 → C` | Application control (WDAC/AppLocker) publisher rules pinned to the exact vendor certificate, not just "any valid signature" |

**Remediation r1:** What control would have blocked this look-alike signed update automatically?

Answer: **C. Application control (WDAC/AppLocker) publisher rules pinned to the exact vendor certificate, not just "any valid signature"**

A valid signature only proves someone with a certificate signed it. Attackers buy certificates in look-alike names. Pin trust to the specific publisher/certificate and verify supply-chain sources.

</details>

**Debrief.** A typosquatted publisher name ("Systrns") hid a malicious, validly signed update. Exam tie-ins: code signing, supply-chain attacks, application allow-listing.

---

## LAB-030

### Cipher Suite Audit: Weak Crypto on the Mail Gateway

- **Domain:** 1.0 General Security Concepts
- **Difficulty:** Incident Responder · ~10 min
- **Skills/tools:** nmap, ssl-enum-ciphers, RC4, 3DES
- **Prompt:** `analyst@crypto-lab:~/case$`

**Scenario.** Trey Research's SMTP gateway must pass a crypto review before onboarding a healthcare partner. Enumerate the TLS cipher suites it offers on port 465 and identify the weakest one.

**Topology**

```text
  Internet MTAs ──SMTPS 465 / STARTTLS 25──> mx1.treyresearch.net
```

**Objectives**

| # | Objective | Type |
|---|---|---|
| 1 | Enumerate cipher suites on mx1.treyresearch.net:465 with the nmap ssl-enum-ciphers script. | Command |
| 2 | Submit the stream cipher that earned an F grade. | Submit |
| 3 | Submit the name of the attack that affects the 64-bit block cipher. | Submit |
| 4 | Choose the best remediation in the Remediation panel. | Remediation |

**Hints (−15 XP each)**

1. nmap -p 465 --script ssl-enum-ciphers mx1.treyresearch.net
2. Read the grades and the warnings section.
3. Answers: RC4 and SWEET32.

<details>
<summary><b>Solution walkthrough (spoilers)</b></summary>

| Step | Command / action | Notes |
|---|---|---|
| 1 | `nmap -p 465 --script ssl-enum-ciphers mx1.treyresearch.net` |  |
| 2 | `submit RC4` |  |
| 3 | `submit SWEET32` |  |
| 4 | `Remediation r1 → D` | Only AEAD suites with forward secrecy (ECDHE + AES-GCM or ChaCha20-Poly1305); remove RC4, 3DES and static-RSA key exchange |

**Remediation r1:** Which cipher policy should the gateway enforce?

Answer: **D. Only AEAD suites with forward secrecy (ECDHE + AES-GCM or ChaCha20-Poly1305); remove RC4, 3DES and static-RSA key exchange**

Forward secrecy (ephemeral ECDHE) protects past sessions if the server key leaks; AEAD ciphers provide confidentiality and integrity together. RC4 and 3DES are deprecated.

</details>

**Debrief.** Strong certificates do not help if weak suites are negotiable. Exam tie-ins: PFS, AEAD, deprecated algorithms, downgrade risk.
