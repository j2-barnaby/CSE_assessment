# Part 2 – Presentation screenshots

Screenshots taken on 27 Nov 2026 for the Part 2 presentation. Terminal screenshots show the timestamped prompt with the student ID, so each command's time and machine is visible.

- **App VM:** UWEcyberVM (192.168.65.128), running `final-app/`
- **Attacker VM:** Kali (192.168.65.130), used for the external retest

| File | What it shows | Proves | Slide | Related evidence |
|---|---|---|---|---|
| `01-backdoor.png` | `API_CHECK` payload printed from the original image; empty (`[]`) in the final image | Malicious startup payload removed (F-03, F-05) | Fix 1 | `evidence/04-remediation/step1/`, `02-vulnerability_findings/2.4-docker-image-inspection/` |
| `02-encryption.png` | Hex dump of a stored file: XOR (byte `1a` repeats for every space, so key `0x3a` is readable) vs AES-256-GCM (no pattern; 43 bytes = 15 plaintext + 12 nonce + 16 tag) | Weak XOR replaced with authenticated encryption (F-01) | Fix 2 | `02-vulnerability_findings/2.8-manual_testing/stored_XOR_file.enc`, `05-retest/2.8-manual/stored_AES_file.enc` |
| `03-tls-iterations.png` | TLS retest: iteration 1 (internal Docker network) Flask still reachable, HTTP 200; iteration 2 (Unix socket, no network) blocked | Iterative fix: retest failure led to a second design (F-07, F-16) | Fix 3 | `04-remediation/step3/step3_iteration1_results.txt`, `step3_results.txt` |
| `04-tls-browser.png` | Firefox Page Info: TLS 1.3, `TLS_AES_256_GCM_SHA384`, 256-bit keys; certificate verified by "Company X" (self-signed, accepted risk R-02) | NIST SP 800-52r2 suite in use from a real browser | Fix 3 | `final-app/nginx.conf`, `POAM.md` R-02 |
| `05a-password-rejected.png` | Registration rejected by the **server**: missing uppercase and special character; password fields cleared | Password policy enforced server-side (ASD V-222536–V-222540) | – (demo) | `04-remediation/step6/step6_results.txt` §2 |
| `05b0-before-upload.png` | First sign-in notice; new user sees 0 files; upload limits shown | Previous-logon notice (V-222437); per-user file isolation | – | `step6_results.txt` §8, §11 |
| `05b-key-once.png` | Key shown once after upload, with warning that it isn't stored on the server | Key never stored or logged (F-02); improved UX | Fix 5 | `step2_results.txt` §1, §12 |
| `05c-dashboard.png` | Dashboard: file listed with size and UTC timestamp, decrypt and delete | Extended functionality (decrypt was a TODO in the original) | Fix 5 | `final-app/templates/dashboard.html` |
| `05d-generic-login-error.png` | Failed sign-in shows one generic message (no hint whether username, password or lockout) | No information disclosure (V-222600); lockout notice (V-222432) | – | `step6_results.txt` §10 |
| `05f-decrypted.png` | Original and decrypted file: same text, identical SHA-256 hashes | Encrypt → decrypt round trip is lossless | Fix 2 | `step2_results.txt` §3 |
| `06-hardening.png` | Flask runs as `uid=10001(appuser)` with `CapEff: 0000000000000000`; nginx as `uid=101` | Non-root, zero Linux capabilities (F-09, V-222430) | Fix 4 | `04-remediation/step4/step4_results.txt` |
| `07-audit-log.png` | JSON audit record of a real decrypt: UTC timestamp, user, source/destination IP, path, outcome, request ID, no key | STIG audit content; key no longer logged (F-02, F-14) | Fix 4 | `04-remediation/step5/step5_results.txt` |
| `08-kali-sslscan.png` | sslscan from Kali: SSLv2/3, TLS 1.0/1.1 disabled; TLS 1.2/1.3 enabled; four AES-GCM suites on P-384 | External network retest matches internal results | Retest | `05-retest/2.7-network/retest_remote_20261127_1954/` |
| `09-stig-counts.png` | Checklist counts: before 392 not reviewed and 20 open; after 238 not a finding, 76 not applicable, 98 open | All Part 1 opens closed; all 412 rules reviewed | Compliance | `05-retest/stig-after/stig_reassessment_summary.csv`, `POAM.md` |
