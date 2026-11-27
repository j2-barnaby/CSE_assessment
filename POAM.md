# Plan of Action & Milestones (POA&M) – Accepted Risks

Required by the scenario: *"In any instance where compliance with the STIG or NIST guidelines is not possible a justification must be provided and where possible the timeline for a fix."*

This register defines the **R-xx** references used in the post-remediation checklists ([`evidence/05-retest/stig-after/`](evidence/05-retest/stig-after/)). Every rule still **Open** after remediation (98 of 412: 3 high, 80 medium, 15 low) maps to exactly one item below. Nothing is open without a justification.

**Timeline basis:** dates are counted from handover on **10 Dec 2026**. "Before production" means before the service handles real Company X / DoD data. The lab build is a demonstration environment.

**Why most remaining items are open:** they need things a two-container lab can't provide (a FIPS-validated crypto module, a DoD PKI certificate, a SIEM, a PIV/CAC/MFA provider) or organisational processes (ISSO approval, PPSM registration, backup policy). Every finding that *the code or configuration* could fix has been fixed.

---

## Summary

| ID | Risk | Rules open | Highest severity | Residual risk | Target date |
|---|---|---|---|---|---|
| R-01 | Crypto module not FIPS 140-validated | 7 | High | Low | 10 Mar 2027 (90 days) |
| R-02 | TLS certificate from a private CA, not DoD PKI | 3 | Medium | Low | Before production |
| R-03 | Unfixed CVEs in Flask image (no Debian fix yet) | 2* | Medium | Low | Ongoing: within 30 days of each fix |
| R-04 | Unfixed CVEs in nginx image (no Alpine fix yet) | 2* | Medium | Low | Ongoing: within 30 days of each fix |
| R-05 | No central log management, alerting or audit reduction | 34 | Medium | Medium | 10 Mar 2027 (90 days) |
| R-06 | No MFA / PIV / CAC | 8 | Medium | Medium | Before production |
| R-07 | No password change, expiry or history | 8 | Medium | Low | 9 Jan 2027 (30 days) |
| R-08 | Self-registration without ISSO approval | 1 | Medium | Medium | Before production |
| R-09 | TLS private key protected by file permissions only | 1 | Medium | Low | Before production |
| R-10 | Password reveal toggle (closed – see note) | 0 | – | – | Closed |
| R-11 | Network architecture (DMZ) not defined | 4 | Medium | Low | Before production |
| R-12 | *Not used: identifier retired during reassessment* | – | – | – | – |
| R-13 | Organisational / procedural controls (PPSM, CM, decommissioning, etc.) | 23 | High | Low | Before production |
| R-14 | Consent banner; custom seccomp/AppArmor; minimal image | 8 | Medium | Low | 9 Jan 2027 (30 days) |
| R-15 | No backup of encrypted data volume | 2 | Medium | Medium | 9 Jan 2027 (30 days) |
| R-16 | Telnet (23/tcp) open on the lab host VM (finding F-08) | n/a (host) | Medium–High | Low (lab) | Immediately on any non-lab host |

\* R-03 and R-04 share the same four patching rules. All *available* patches are applied, so 2 rules are closed and 2 stay open only because upstream fixes don't exist yet.

---

## R-01 – Cryptographic module is not FIPS 140-validated

- **Rules:** ASD V-222555 (CAT I), V-222570, V-222571, V-222572, V-222583; Web SRG V-206390 (CAT I), V-206391, V-206399, V-239371
- **Issue:** Every algorithm used is FIPS-approved: AES-256-GCM (SP 800-38D), PBKDF2-HMAC-SHA256 (SP 800-132), SHA-384, ECDSA P-384, and TLS 1.2/1.3 AES-GCM suites (SP 800-52r2). But the libraries (`cryptography` 50.0.2 and Alpine/Debian OpenSSL) are not CMVP-validated *modules*. The STIG requires a validated module, not just approved algorithms.
- **Why not fixed now:** Validated OpenSSL builds come with a FIPS-enabled OS base (e.g. Red Hat UBI with FIPS mode, or a FIPS provider build). Neither is free, and both are impractical in the lab.
- **Compensating controls:** approved algorithms only; TLS 1.0/1.1, CBC, RSA key exchange and ChaCha20 all rejected (see `evidence/04-remediation/step3/step3_results.txt`); 256-bit random keys from `os.urandom` (the kernel CSPRNG).
- **Fix:** rebuild both images on a FIPS-validated base and enable the OpenSSL FIPS provider; verify with `openssl list -providers`.
- **Target:** 10 Mar 2027.

## R-02 – Certificate not issued by a DoD-approved CA

- **Rules:** ASD V-222584; Web SRG V-264356, V-264357
- **Issue:** `gen_certs.sh` creates a self-signed ECDSA P-384 / SHA-384 certificate for `localhost`. Browsers warn, and clients can't chain it to DoD PKI.
- **Why not fixed now:** DoD PKI certificates are only issued to registered DoD systems.
- **Compensating controls:** key is generated locally, `chmod 640` (owner and the nginx group only), mounted read-only into nginx and never baked into the image; 365-day validity.
- **Fix:** request a server certificate from the Company X / DoD PKI CA and replace `certs/nginx.crt` and `nginx.key`. No code change needed.
- **Target:** before production.

## R-03 / R-04 – CVEs with no fix available yet

- **Rules:** ASD V-222614, V-222669, V-222670; Web SRG V-206443
- **Status:** `apt-get upgrade` (Flask) and `apk upgrade` (nginx) are applied at build time. **0 Critical, 0 fixable Critical/High** remain (`evidence/05-retest/2.6-grype/grype_summary.txt`).
  - **R-03 (Flask image):** 226 matches; 0 Critical; 77 High. The OpenSSL fixes aren't published in Debian trixie-security yet. OpenSSL is **not on the attack path**: Flask has *no network interface* (`network_mode: none`), and TLS terminates in nginx.
  - **R-04 (nginx image):** 4 unique High OpenSSL CVEs; no fix in Alpine. Reachability analysis (`evidence/04-remediation/step4/cve_analysis_step4.md`) shows none is reachable: they affect AES-GCM-SIV, CMS and the QUIC *client*, none of which nginx uses. EPSS is 0.3–0.4%.
- **Compensating controls:** non-root, zero capabilities, read-only filesystems, no shell tools in the Flask runtime (pip removed).
- **Fix / timeline:** rescan weekly with Grype; rebuild and redeploy within **30 days** of an upstream fix (the Web SRG V-206443 window). Automating this in CI is a natural next step.

## R-05 – Central logging, alerting and audit reduction

- **Rules (34):** ASD V-222417–V-222420, V-222422, V-222480–V-222496, V-222502, V-222506, V-222507, V-222617, V-222621, V-222668; Web SRG V-206366, V-206370, V-206371, V-206421, V-206423, V-206424, V-264339, V-264340
- **Issue:** Audit records are complete: UTC timestamps, user, source and destination IP, event, outcome, and a request ID shared with nginx. They're stored as one JSON object per line in a protected volume (`chmod 750`, owned by appuser). But nothing ships them off the host, raises alerts, signs them, or provides report and reduction tools.
- **Why not fixed now:** this needs an organisational SIEM (Splunk, Elastic or similar) and an alert route to the SA/ISSO.
- **Compensating controls:** the JSON format is SIEM-ready; filtering with standard tools is demonstrated (`evidence/04-remediation/step5/step5_results.txt`); log-injection is neutralised; keys and passwords are never logged.
- **Design decision (V-222486):** the app keeps running if auditing fails. For a file service, availability was prioritised over shutting down, and this needs ISSO sign-off.
- **Fix:** forward the `app_logs` volume and nginx stdout to the SIEM (Fluent Bit sidecar); configure 75% storage, failure and account-event alerts; enable hash-chaining or signing on the collector.
- **Target:** 10 Mar 2027.

## R-06 – No multi-factor authentication / PIV / CAC

- **Rules:** ASD V-222523–V-222527; Web SRG V-206423, V-264343, V-264344
- **Issue:** Users sign in with a username and password only.
- **Compensating controls:** passwords of at least 15 characters; PBKDF2-SHA256 with 600,000 iterations and a salt; lockout after 3 failures in 15 minutes; nginx rate limiting (HTTP 429); 15-minute idle and 8-hour absolute session timeouts; at most 3 sessions per user.
- **Fix:** put the service behind the organisation's identity provider (SAML/OIDC with CAC/PIV), or add TOTP as an interim measure.
- **Target:** before production.

## R-07 – Password lifecycle (change, expiry, history)

- **Rules:** ASD V-222541, V-222544, V-222545, V-222546; Web SRG V-264345–V-264348
- **Issue:** There's no password change page, no 180-day expiry and no 5-password history.
- **Note:** current NIST SP 800-63B guidance advises *against* forced periodic expiry. The STIG still requires it, so it's recorded as open rather than argued away.
- **Fix:** a change-password route (re-authenticate, check against the last 5 hashes), plus a `password_changed` timestamp checked at login. It becomes unnecessary if R-06 moves authentication to an IdP.
- **Target:** 9 Jan 2027.

## R-08 – Account management process

- **Rule:** ASD V-222619
- **Issue:** Users register themselves. Nobody (ISSO) approves new accounts.
- **Compensating controls:** each user only sees, decrypts and deletes their own files, even when holding another user's key (`evidence/04-remediation/step6/step6_results.txt`, test 8); accounts inactive for 35 days are disabled.
- **Fix:** disable open registration; add an admin approval queue, or provision accounts from the IdP (R-06).
- **Target:** before production.

## R-09 – TLS private key storage

- **Rule:** Web SRG V-264357
- **Issue:** The TLS key is protected by file permissions (640, owner and nginx group only; read-only mount), not an HSM or key vault.
- **Fix:** store it in the organisation's key vault or HSM and inject it at deploy time.
- **Target:** before production (together with R-02).

## R-10 – Password display (closed)

- **Rule:** ASD V-222554 (CAT I): **Not a Finding.** Password fields are masked. The optional "show" toggle needs a click, hides itself again after 10 seconds and on submit, in line with the NIST SP 800-63B usability guidance. It's kept here only so the reference in the checklist resolves.

## R-11 – Network architecture

- **Rules:** ASD V-222671; Web SRG V-206386, V-264358, V-264359
- **Issue:** the DMZ placement, which IP nginx binds to, and the firewall rules depend on the target network, which isn't defined for the lab.
- **Already done:** only 80 (redirect only) and 443 (TLS) are published; Flask has no network at all.
- **Fix:** bind nginx to the DMZ interface IP and document the firewall rules at deployment.
- **Target:** before production.

## R-13 – Organisational and procedural controls

- **Rules (23):** ASD V-222519, V-222621–V-222623, V-222628–V-222633, V-222636, V-222637, V-222639, V-222649, V-222653–V-222655, V-222657, V-222659 (CAT I: decommissioning), V-222660, V-222663, V-222673; Web SRG V-206416
- **Issue:** These are process requirements, such as PPSM CAL registration, configuration-management plan, security training, code-review sign-off, incident response, and a decommissioning procedure. They can't be met by changing the software.
- **Partly evidenced already:** this repository *is* a version-controlled change record, every change has a commit and before/after evidence, and security testing was repeated after each change.
- **Fix:** Company X ISSO / programme office to produce and approve the documents.
- **Target:** before production.

## R-14 – Hardening extras

- **Rules:** ASD V-222434–V-222436 (DoD Notice and Consent Banner), V-222517 (allow-list execution policy), V-222616; Web SRG V-206379, V-264361, V-264363
- **Fix:**
  - Add the standard DoD consent banner to `login.html`, with acceptance before login.
  - Apply a custom seccomp/AppArmor profile (Docker's default profile currently applies).
  - Move the Flask image to a distroless base, which would also remove most R-03 CVEs.
- **Target:** 9 Jan 2027.

## R-15 – Backup

- **Rules:** ASD V-222638, V-222640
- **Issue:** The `encrypted_data` volume (ciphertext plus the SQLite metadata DB) isn't backed up. Backups only contain ciphertext, because keys are never stored server-side, but losing the volume still loses users' files.
- **Fix:** nightly `docker run --volumes-from` tar to protected off-host storage; quarterly restore test.
- **Target:** 9 Jan 2027.

## R-16 – Telnet open on the lab host (F-08)

- **Source:** Part 1 finding F-08, confirmed again after remediation (`evidence/05-retest/2.7-network/network_local_after.txt`: `23/tcp open telnet`).
- **Why accepted here:** the service runs on the **host VM**, not in either container, so it's outside the application's scope. Telnet sends credentials in clear text, though, so on any real host it must go.
- **Fix:** `sudo systemctl disable --now inetd` (or remove `telnetd`); verify with `nmap -p23`.
- **Target:** immediately on any non-lab host.
