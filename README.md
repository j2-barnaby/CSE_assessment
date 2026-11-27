# CSE Assessment – Secure File Encryption Service

UFCE87-15-3 Cyber Security Engineering: group security assessment and remediation of a Flask + nginx file encryption application for "Company X".

## Contribution

| Student name | Student number | Agreed contribution (%) | Presentation / demonstration section |
|---|---|---|---|
| Joby Barnaby | _TBC_ | _TBC_ | Part 1: baseline, vulnerability assessment, compliance triage |
| Robin Young | _TBC_ | _TBC_ | Part 2: remediation, retest, STIG reassessment, evaluation |
| **Total** | | **100%** | |

Repository: https://github.com/j2-barnaby/CSE_assessment

## Results at a glance

| | Original | Final |
|---|---|---|
| Encryption at rest | 1-byte XOR | AES-256-GCM |
| Transport | Plain HTTP on 443 | TLS 1.2/1.3, NIST SP 800-52r2 suites only |
| Authentication | None | Accounts, lockout, CSRF, session timeouts |
| Malicious startup code | Present (exfiltrates keys) | Removed |
| Critical CVEs (Flask / nginx) | 51 / 1 | 0 / 0 |
| Bandit High | 2 | 0 |
| STIG rules reviewed / Part 1 opens closed | 20 of 412 / – | 412 of 412 / 20 of 20 |

Full comparison: [`decision_log.md`](decision_log.md) §3. Accepted risks: [`POAM.md`](POAM.md).

## Repository layout

| Path | Contents |
|---|---|
| `original-app/` | Application **as supplied**, unchanged, kept for comparison. ⚠️ Contains a backdoor; do not run on a networked host. |
| `final-app/` | Remediated application |
| `final-app/gen_certs.sh` | Creates the lab TLS certificate (ECDSA P-384) |
| `final-app/stepN_evidence.sh` | Retest script run after each remediation step |
| `final-app/retest_local.sh`, `retest_remote.sh` | Full retest from the app VM and from the attacker VM |
| `evidence/01-Baseline/` – `03-triage/` | Part 1: baseline, vulnerability findings, STIG triage |
| `evidence/04-remediation/stepN/` | Output of each step's retest |
| `evidence/05-retest/` | Final retest, mirroring `02-vulnerability_findings/`, plus updated STIG checklists in `stig-after/` |
| `decision_log.md` | Findings register, decisions with alternatives considered, before/after summary |
| `POAM.md` | Accepted risks (R-01 – R-16) with justification and fix timeline |
| `genai_log.md` | Declaration of generative AI use |

## Running the final application

```bash
cd final-app
./gen_certs.sh                 # first time only: creates certs/nginx.crt + nginx.key
docker compose up --build -d
# open https://localhost (accept the self-signed certificate warning), register, then upload
```

To see every code change: `git diff --no-index original-app/flask_app.py final-app/flask_app.py`
