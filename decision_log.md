# Decision Log – Remediation, Retest & Evaluation (Part 2)

Records every finding from Part 1, the decision taken (mitigate or accept), why, and the evidence that it worked.

- Part 1 baseline: [`evidence/01-Baseline/decision_log.md`](evidence/01-Baseline/decision_log.md)
- Part 1 findings (ranked): [`evidence/03-triage/triage findings/evidence index.md`](evidence/03-triage/triage%20findings/evidence%20index.md)
- Accepted risks and fix timelines: [`POAM.md`](POAM.md)

**Approach.** Fix in order of risk (backdoor → crypto → transport → platform → logging → access control). After **every** step, rerun the relevant Part 1 tests and keep the output in `evidence/04-remediation/stepN/`. Where a retest failed, change the fix and test again (step 3 took two iterations). Finish with a full retest using the same tools as Part 1, plus a full STIG reassessment.

---

## 1. Findings register – final status

| ID | Finding (Part 1) | Severity | Decision | Final status | Fixed in |
|---|---|---|---|---|---|
| F-01 | Weak XOR encryption, one-byte key | Critical | Mitigate | ✅ Mitigated | D-03 |
| F-02 | Encryption key in HTTP responses and logs | High | Mitigate | ✅ Mitigated | D-04, D-08 |
| F-03 | Decrypted command run with `subprocess` / `shell=True` | High | Mitigate | ✅ Mitigated | D-01 |
| F-04 | Hard-coded API licence key in source | High | Mitigate | ✅ Mitigated | D-01 |
| F-05 | `API_CHECK` token embedded in the base image | High | Mitigate | ✅ Mitigated | D-02 |
| F-06 | Path traversal → unintended file write | High | Mitigate | ✅ Mitigated | D-05 |
| F-07 | No TLS on nginx :443; Flask reachable directly | High | Mitigate | ✅ Mitigated | D-06 |
| F-08 | Telnet open on port 23 (host VM) | Medium–High | **Accept** (out of app scope) | ⚠️ Accepted (R-16) | D-12 |
| F-09 | Flask runs as root, little hardening | Medium–High | Mitigate | ✅ Mitigated | D-07 |
| F-10 | Vulnerable / outdated packages (Grype) | High–Critical | Mitigate + accept remainder | ✅ 0 Critical, 0 fixable C/H; remainder accepted (R-03/R-04) | D-02 |
| F-11 | No authentication | Medium | Mitigate | ✅ Mitigated | D-10 |
| F-12 | Unsafe file handling during decryption | Medium | Mitigate | ✅ Mitigated | D-05, D-10 |
| F-13 | Duplicate filenames overwrite files | Medium | Mitigate | ✅ Mitigated | D-05 |
| F-14 | DEBUG logging and verbose errors | Medium | Mitigate | ✅ Mitigated; central SIEM accepted (R-05) | D-08 |
| F-15 | Missing nginx security headers; version shown | Low–Medium | Mitigate | ✅ Mitigated | D-09 |
| F-16 | Flask binds to all interfaces | Low–Medium | Mitigate | ✅ Mitigated | D-06 |
| F-17 | Files lost when containers are recreated | Low–Medium | Mitigate | ✅ Mitigated | D-05 |

**New issues found during remediation** (the brief asks for these):
- **N-01** *(step 3, iteration 1)*: Flask was still reachable from the host on its container IP even on an `internal: true` network. Fixed in iteration 2 (D-06).
- **N-02** *(design consequence of D-03)*: the server never stores keys, so a user who loses a key loses that file permanently. Accepted as a deliberate trade-off; the UI warns that the key is shown only once.
- **N-03** *(step 4)*: a host bind mount for logs broke under the non-root user. Replaced with a named volume owned by `appuser` (D-07).

---

## 2. Decisions

### D-01 – Remove the backdoor and hard-coded key   (F-03, F-04)
- **Options:**
  - (a) Unset `$API_CHECK` but keep the code: rejected, because the backdoor needs only one variable to come back.
  - (b) Swap `shell=True` for an argument list: rejected, because the code has no legitimate function to preserve.
  - (c) **Delete it: chosen.**
- **Why:** At startup the code decrypts and runs a command hidden in the image (Bandit B602 ×2, High). The command sends every log line containing "encrypted", including each file's key, to an external canarytokens URL. ASD V-222604 (CAT I), V-222511.
- **Evidence:** `evidence/04-remediation/step1/` (Bandit High 2 → 0; `API_CHECK` empty); `evidence/05-retest/2.1-code/code_patterns_before_after.txt`.
- **Residual:** any keys logged by the original app should be treated as stolen.

### D-02 – Replace and patch the base images   (F-05, F-10)
- **Options:**
  - (a) Keep `majidockerid/uwe:application3` and clean `.bashrc`: rejected, because an image that has shipped one backdoor can't be trusted, and it carried 863 CVE matches (51 Critical).
  - (b) **Official `python:3.13-slim`, pinned by digest, with `apt-get upgrade` and pip removed after install: chosen** for Flask.
  - (c) **`nginxinc/nginx-unprivileged:alpine` with `apk upgrade`: chosen** for nginx (non-root by design).
- **Why:** trusted provenance; ASD V-222614, Web SRG V-206443.
- **Result (same day, same Grype DB):**
  - Flask: 863 → 226 matches; Critical 51 → **0**; fixable Critical/High 183 → **0**.
  - nginx: Critical 1 → **0**.
- **Remaining CVEs:** no upstream fix exists. Reachability analysis shows the nginx OpenSSL CVEs aren't on the attack path, and the Flask container has no network. Accepted: R-03/R-04, rebuild within 30 days of a fix.
- **Note on numbers:** Part 1's scan found 847, and the same image found 863 a day later because the CVE database updates daily. We compare like-for-like (863) and treat this as evidence that scanning must repeat.
- **Evidence:** `evidence/05-retest/2.6-grype/grype_summary.txt`, `evidence/04-remediation/step4/cve_analysis_step4.md`.

### D-03 – Replace XOR with AES-256-GCM   (F-01)
- **Options:**
  - (a) Fernet (AES-128-CBC + HMAC): workable, but 128-bit and not the NIST-named mode.
  - (b) Passphrase-derived key: users choose weak passphrases.
  - (c) **AES-256-GCM with a random 256-bit key per file, a 96-bit random nonce, and the file ID as associated data: chosen.**
- **Why:** NIST SP 800-38D; GCM gives confidentiality *and* integrity, so tampering is detected. Binding the file ID as associated data stops ciphertext being swapped between files. ASD V-222587, V-222572.
- **Key handling:** the key is returned once to the uploader and never stored or logged, so the server alone can't decrypt anything (trade-off N-02).
- **Evidence:** `step2_results.txt`: round trip with matching SHA-256; wrong key rejected; brute-forcing all 256 XOR keys now fails; stored size = plaintext + 12-byte nonce + 16-byte tag.
- **Residual:** module not FIPS-validated (R-01).

### D-04 – Stop disclosing keys and paths   (F-02)
- **Why:** the baseline response included the server file path, and the log held the key in plain text.
- **Change:** the response contains only the key (once, over TLS), a file ID and a cleaned filename; no server path. The audit log never records keys (D-08).
- **Evidence:** `step5_results.txt` §5 (key not in log); `evidence/05-retest/2.8-manual/key_response_after.txt`.

### D-05 – Safe file storage   (F-06, F-12, F-13, F-17)
- **Change:**
  - Store files under a random UUID in `/data`. The user's filename is cleaned and kept only as metadata in SQLite, so a filename can never become a path.
  - Limit names to 200 characters.
  - Limit uploads to 10 MB in both Flask (`MAX_CONTENT_LENGTH`) and nginx (`client_max_body_size`).
  - Return a clean HTTP 400 for a missing file field.
  - Put `/data` on a named volume so files survive a restart.
- **Evidence:**
  - `evidence/05-retest/2.8-manual/manual_tests_summary_after.txt`: traversal stored as `etc_passwd`, duplicates get separate IDs, 11 MB upload gives 413, missing field gives 400.
  - `step2_results.txt` §13: files persist across a restart.

### D-06 – Enforce TLS and isolate Flask   (F-07, F-16) – *two iterations*
- **TLS:** TLS 1.2 and 1.3 only.
  - TLS 1.2: ECDHE with AES-GCM only.
  - TLS 1.3: `TLS_AES_256_GCM_SHA384` and `TLS_AES_128_GCM_SHA256`, set with `ssl_conf_command`, because `ssl_ciphers` doesn't control TLS 1.3 in nginx.
  - ECDSA P-384 certificate; curves secp384r1 and prime256v1; session tickets off; HSTS.
  - Port 80 only redirects to HTTPS, and plain HTTP sent to 443 is refused.
- **Insight:** the supplied config suggested `TLS_CHACHA20_POLY1305_SHA256` as "NIST recommended". It isn't in NIST SP 800-52r2, so we excluded it.
- **Iteration 1:** Flask moved to an `internal: true` Docker network. **The retest failed:** `http://172.20.0.2:5000` still returned 200 from the host (N-01), because Linux hosts can route to container bridge IPs.
- **Iteration 2:** Flask runs under gunicorn on a **Unix socket** with `network_mode: none`. nginx reaches it through a shared volume. Flask now has no network interface at all, so it can't be reached directly and can't make outbound connections, which would also have blocked the original data exfiltration. This also fixes F-16 (binding to all interfaces).
- **Evidence:** `step3_iteration1_results.txt` vs `step3_results.txt`; `evidence/05-retest/2.7-network/`; `evidence/05-retest/2.9-traffic/plaintext_before_after.txt` (plaintext upload fields on the wire: 7 → 0).
- **Residual:** self-signed certificate (R-02).

### D-07 – Container hardening   (F-09, F-15 dev-server part)
- **Change:**
  - Flask runs as `appuser` (uid 10001) and nginx as uid 101.
  - Read-only root filesystems; `/tmp` as a `noexec` tmpfs.
  - `cap_drop: ALL`; `no-new-privileges`; setuid bits stripped.
  - Memory, CPU and process limits; healthchecks with automatic restart.
  - gunicorn replaces the Flask development server.
  - Logs moved to a named volume (N-03).
- **Why:** ASD V-222430 (CAT I, excessive permissions), Web SRG V-206433.
- **Evidence:** `step4_results.txt`: effective capabilities 0; writes to the root filesystem fail; killing gunicorn → restarted automatically.

### D-08 – STIG-compliant audit logging   (F-14, F-02)
- **Change:**
  - One JSON object per event, recording what, when (UTC, millisecond precision), who, source IP, destination, outcome and a request ID.
  - nginx logs the same request ID together with the TLS version and cipher.
  - Startup and shutdown events are recorded.
  - Spoofed `X-Forwarded-For` headers are ignored, and log injection is neutralised.
  - INFO level instead of DEBUG; generic error messages that include a request ID for support.
  - Logs are owned by appuser with mode 750.
- **Why:** ASD V-222446–V-222499 (audit content), V-222468, V-222500, V-222610; Web SRG V-206356–V-206365, V-206425.
- **Evidence:** `step5_results.txt` §1–§11.
- **Residual:** no central SIEM or alerting (R-05).

### D-09 – nginx security headers and information leakage   (F-15)
- **Change:**
  - `server_tokens off`.
  - Headers: HSTS, Content-Security-Policy, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy`, `Permissions-Policy`.
  - Login rate limiting: 20 requests per minute, burst 10, then HTTP 429.
- **Evidence:** `step3_results.txt` §4; `step6_results.txt` §15; `evidence/05-retest/2.7-network/network_local_after.txt`; external retest in D-14.

### D-10 – Authentication and per-user access control   (F-11, F-12)
- **Options:**
  - (a) Accept the risk: rejected, because anyone on the network could upload and decrypt.
  - (b) nginx basic auth: no per-user ownership, and weak session control.
  - (c) **Application accounts: chosen.**
- **Change:**
  - Passwords: at least 15 characters; stored as PBKDF2-SHA256 with 600,000 iterations and a salt.
  - Lockout after 3 failures in 15 minutes; constant-time handling of unknown usernames.
  - Server-side sessions; `__Host-` cookie set to Secure, HttpOnly and SameSite.
  - CSRF tokens on every form.
  - Timeouts: 15 minutes idle, 8 hours absolute; at most 3 sessions per user; logout destroys the session on the server.
  - Accounts inactive for 35 days are disabled; previous sign-in shown to the user.
  - **Per-user file ownership:** another user can't list, decrypt or delete your file, even with your key.
- **Why:** Web SRG V-206355; ASD V-222387–V-222392, V-222425, V-222432, V-222437, V-222536–V-222542, V-222575–V-222579, V-222603.
- **Evidence:** `step6_results.txt`, 16 tests; `evidence/05-retest/3.0-auth/f11_test_result_after.txt` (unauthenticated upload → 401).
- **Residual:** no MFA (R-06), password lifecycle (R-07), self-registration (R-08).

### D-11 – Extended functionality and user experience
- **Change:**
  - A working decrypt-and-download feature, which the original only had as a TODO.
  - Dashboard listing your files, with delete.
  - Key shown once with a copy button and a warning.
  - Clear success and error pages instead of raw JSON.
  - Registration, login and logout pages; consistent styling.
- **Why:** the brief requires "full functionality and … additional or extended functionality"; the scenario requires encryption *and* decryption.
- **Evidence:** `step6_results.txt` §7; `templates/`, `static/`.

### D-12 – Telnet on the lab host   (F-08)
- **Decision:** Accept for the lab (R-16).
- **Why:** the service runs on the host VM, not in either container, so changing the application can't fix it. Retesting confirms it's still open on the host. The fix (disable `telnetd`) is documented for any non-lab host.

### D-13 – STIG reassessment method
- **Change:**
  - Reviewed **all 412 rules** across ASD STIG V6R5 and Web Server SRG V4R5. Part 1 had reviewed only the 20 found open; 392 were unreviewed.
  - Each rule records evidence or a justification.
  - Every rule still open is linked to a POA&M item with a date.
- **Result:**

| | Part 1 | After |
|---|---|---|
| Part 1 open findings | 20 | **0** (all 20 → Not a Finding) |
| Not reviewed | 392 | **0** |
| Not a Finding | 0 | 238 |
| Not Applicable | 0 | 76 |
| Open (all with a POA&M item) | 20 | 98 (3 high, 80 medium, 15 low) |

The total open count goes *up* because 392 previously unreviewed rules were assessed for the first time, not because anything got worse. The 98 open rules need infrastructure or organisational processes (see POA&M).

- **Evidence:** `evidence/05-retest/stig-after/` (`.cklb` files plus `stig_reassessment_summary.csv`).

### D-14 – External retest from an attacker VM (27 Nov 2026)
- **Method:**
  - `final-app/retest_remote.sh`, run from a separate **Kali VM** (192.168.65.130) against the app VM (192.168.65.128) across the virtual network, as Part 1 did.
  - Same tools and flags as Part 1 (nmap `-sTV -p-` and `ssl-enum-ciphers`, sslscan, gobuster/ffuf with `dirb/common.txt`). Tool versions are recorded in the output.
  - Kali's clock was corrected to Europe/London first, so timestamps line up with the app's audit log.

| Test | Part 1 (17 Nov) | Final (27 Nov) |
|---|---|---|
| Open ports | 22, 23, 443 (plain HTTP) | 22, 23, 80 (redirect only), 443 (TLS) |
| Server banner | `nginx 1.31.8` | `nginx` (version hidden) |
| Protocols (sslscan) | all disabled (no TLS) | TLS 1.2 + 1.3 only; SSLv2/3, TLS 1.0/1.1 disabled |
| Cipher suites | none | 4 AES-GCM suites, ECDHE P-384; nmap grade A |
| ChaCha20-Poly1305 (not in SP 800-52r2) | – | rejected |
| Plain HTTP to :443 | 200 OK | 400 |
| http://host/ | port closed | 301 → https |
| Direct Flask :5000 | reachable | blocked |
| Anonymous content (ffuf) | `/` 200, `/upload` 405 | all routes → `/login`; `/upload` needs auth |
| Login brute force | unlimited | 400 (CSRF) then 429 after burst of 10 |
| Security headers / cookie | none | HSTS, CSP, XFO, nosniff, Referrer-Policy; `__Host-` Secure HttpOnly SameSite=Strict |
| Telnet 23/tcp (host) | open | open: host service, accepted as R-16 |

- **Result:** every network-level finding from Part 1 that belongs to the application is closed. The only remaining exposure is the host's telnet service, which is outside the application and recorded in the POA&M.
- **Evidence:** `evidence/05-retest/2.7-network/retest_remote_20261127_1954/`

---

## 3. Before / after summary

| Metric | Before (original) | After (final) |
|---|---|---|
| Backdoor / exfiltration at startup | Yes | **Removed** |
| Encryption at rest | 1-byte XOR (256 keys) | **AES-256-GCM**, per-file 256-bit key |
| Key in logs / server path in response | Yes / Yes | **No / No** |
| Decrypt function | Missing (TODO) | **Working**, per-user |
| Transport | Plain HTTP on 443 | **TLS 1.2/1.3, NIST suites only**, HTTP → HTTPS redirect, HSTS |
| Plaintext upload fields visible on the wire | 7 | **0** |
| External scan: TLS grade / protocols | no TLS | **A** / TLS 1.2 + 1.3 only |
| Server version disclosed | `nginx 1.31.8` | **hidden** |
| Flask reachable directly | Yes (`172.x:5000`) | **No** (no network interface) |
| Authentication | None (anyone could upload) | **Accounts + lockout + CSRF + timeouts** (unauthenticated → 401) |
| Runs as root | Yes | **No** (uid 10001 / 101; 0 capabilities; read-only filesystems) |
| Bandit High | 2 | **0** |
| Grype Flask: total / Critical | 863 / 51 | 226 / **0** |
| Grype nginx: Critical | 1 | **0** |
| Fixable Critical/High CVEs | 183 + 1 | **0** |
| Files survive restart | No | **Yes** |
| STIG: Part 1 open findings | 20 | **0** |
| STIG rules reviewed | 20 of 412 | **412 of 412** |
