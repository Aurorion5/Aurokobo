# AuroKobo: End-to-End Mobile-Money Account Takeover Investigation

> **How to read this report.** AuroKobo is a fictional Nigerian mobile-money app, built on OWASP Juice Shop in a lab I run myself. Nothing here comes from a real incident or real customer data. Each finding carries an evidence class: **O** observed in the lab, **S** scenario (assumed, such as the SIM swap), **I** illustrative, **T** theoretical (not tested). The Respond, Recover and Govern sections are class T.


## Evidence classes

- **O Observed:** recorded in a file in `evidence/`.
- **S Scenario:** part of the story, assumed, not observed (the SIM swap, and the "attacker" being my own browser).
- **I Illustrative:** an example that shows an idea, not a result.
- **T Theoretical:** reasoned, not tested.

## 1. Summary

AuroKobo is a fictional Nigerian mobile-money app that I built on OWASP Juice Shop and watched with Wazuh. I simulated an account takeover from my own browser, starting from an assumed SIM swap (a scenario, not tested, because Juice Shop has no SMS step). The attacker guesses the password, uses the account recovery page to set a new one, logs in, and spends from the wallet. In my first four runs, Wazuh only flagged the failed logins, as generic level 5 alerts. The password reset, the login after it and the checkout raised nothing (EV-A-0001 to EV-A-0004, EV-D3-0008). After I wrote three custom rules, the same chain raised a level 10 alert for the reset and level 12 alerts for the login and the checkout, about two seconds after each request (EV-D3-0011). Wazuh still cannot tell whose account it is, whether a checkout was paid by card or from the wallet, or an attacker who changes address between steps, which I have not tested.

## 2. Scope and set-up

- Fictional app: AuroKobo, a mobile-money style wallet, built on stock OWASP Juice Shop v20.3.0 (pinned).
- Monitoring: Wazuh 4.14.7 in Docker in a GitHub Codespace. A sensor agent reads Juice Shop's access log from a shared read-only volume.
- Starting condition (S): a SIM swap is assumed. Juice Shop has no phone or SMS step, so the swap is not simulated.
- The "attacker" is my own browser against my own lab (S). No real accounts or money were involved.
- Built from the repository on a fresh Codespace: see the evidence index (EV-P0-0019, EV-D3-0006, EV-D3-0007).

## 3. Timeline

Only the requests that matter to the story are listed. Page-load requests are left out. Alert times are when Wazuh processed the line, usually one to three seconds after the request.

### Slice 1: failed logins

Window: 2026-12-12T12:59:07Z to 2026-12-12T13:01:22Z (UTC). Source: `EV-A-s1-failed-logins.txt`. Run: before the custom rules.

| Time (UTC) | Type | What | Status or level |
|---|---|---|---|
| 13:00:16 | Request | Login rejected: `POST /rest/user/login` | 401 |
| 13:00:17 | Alert | rule 31101: Web server 400 error code. | L5 |
| 13:00:36 | Request | Login rejected: `POST /rest/user/login` | 401 |
| 13:00:37 | Request | Login rejected: `POST /rest/user/login` | 401 |
| 13:00:37 | Alert | rule 31101: Web server 400 error code. | L5 |
| 13:00:39 | Request | Login rejected: `POST /rest/user/login` | 401 |
| 13:00:39 | Alert | rule 31101: Web server 400 error code. | L5 |
| 13:00:41 | Alert | rule 31101: Web server 400 error code. | L5 |
| 13:00:43 | Request | Login rejected: `POST /rest/user/login` | 401 |
| 13:00:43 | Alert | rule 31101: Web server 400 error code. | L5 |
| 13:00:45 | Request | Login rejected: `POST /rest/user/login` | 401 |
| 13:00:45 | Alert | rule 31101: Web server 400 error code. | L5 |
| 13:00:46 | Request | Login rejected: `POST /rest/user/login` | 401 |
| 13:00:47 | Alert | rule 31101: Web server 400 error code. | L5 |

### Slice 2: account recovery

Window: 2026-12-12T13:08:05Z to 2026-12-12T13:09:59Z (UTC). Source: `EV-A-s2-recovery.txt`. Run: before the custom rules.

| Time (UTC) | Type | What | Status or level |
|---|---|---|---|
| 13:08:18 | Request | Security question lookup: `GET /rest/user/security-question?email=tester1@aurokobo.test` | 200 |
| 13:08:34 | Request | Security question lookup: `GET /rest/user/security-question?email=admin` | 200 |
| 13:08:38 | Request | Security question lookup: `GET /rest/user/security-question?email=tester1@aurokobo.test` | 304 |
| 13:09:05 | Request | Password reset completed: `POST /rest/user/reset-password` | 200 |
| 13:09:16 | Request | Security question lookup: `GET /rest/user/security-question?email=tester1@aurokobo.test` | 304 |
| 13:09:28 | Request | Login succeeded: `POST /rest/user/login` | 200 |

- Completed reset to successful login: 23 s (13:09:05 to 13:09:28)

### Slice 3: card checkout (the file name says wallet, but this order was paid by card)

Window: 2026-12-12T13:12:18Z to 2026-12-12T13:17:06Z (UTC). Source: `EV-A-s3-wallet-spend.txt`. Run: before the custom rules.

| Time (UTC) | Type | What | Status or level |
|---|---|---|---|
| 13:12:30 | Request | Login succeeded: `POST /rest/user/login` | 200 |
| 13:14:26 | Request | Payment card added: `POST /api/Cards/` | 201 |
| 13:14:34 | Request | Wallet top-up: `PUT /rest/wallet/balance` | 200 |
| 13:16:08 | Request | Checkout: `POST /rest/basket/6/checkout` | 200 |

### Slice 4: checkout paid from the wallet

Window: 2026-12-12T13:22:16Z to 2026-12-12T13:24:14Z (UTC). Source: `EV-A-s4-wallet-spend.txt`. Run: before the custom rules.

| Time (UTC) | Type | What | Status or level |
|---|---|---|---|
| 13:22:57 | Request | Checkout: `POST /rest/basket/6/checkout` | 200 |

### Slice 5: live run with custom rules (the reset failed in this run)

Window: 2026-12-12T13:43:07Z to 2026-12-12T13:46:53Z (UTC). Source: `EV-A-s5-detected-run.txt`. Run: with the custom rules active.

| Time (UTC) | Type | What | Status or level |
|---|---|---|---|
| 13:43:51 | Request | Login rejected: `POST /rest/user/login` | 401 |
| 13:43:51 | Alert | rule 31101: Web server 400 error code. | L5 |
| 13:43:54 | Request | Login rejected: `POST /rest/user/login` | 401 |
| 13:43:55 | Alert | rule 31101: Web server 400 error code. | L5 |
| 13:43:57 | Request | Login rejected: `POST /rest/user/login` | 401 |
| 13:43:57 | Alert | rule 31101: Web server 400 error code. | L5 |
| 13:43:59 | Request | Login rejected: `POST /rest/user/login` | 401 |
| 13:43:59 | Alert | rule 31101: Web server 400 error code. | L5 |
| 13:44:01 | Request | Login rejected: `POST /rest/user/login` | 401 |
| 13:44:03 | Request | Login rejected: `POST /rest/user/login` | 401 |
| 13:44:03 | Alert | rule 31101: Web server 400 error code. | L5 |
| 13:44:03 | Alert | rule 31101: Web server 400 error code. | L5 |
| 13:44:14 | Request | Security question lookup: `GET /rest/user/security-question?email=t` | 200 |
| 13:44:16 | Request | Security question lookup: `GET /rest/user/security-question?email=tester1@aurokobo.test` | 304 |
| 13:45:05 | Request | Password reset rejected: `POST /rest/user/reset-password` | 401 |
| 13:45:05 | Alert | rule 31101: Web server 400 error code. | L5 |
| 13:45:14 | Request | Login succeeded: `POST /rest/user/login` | 200 |
| 13:45:15 | Alert | rule 100101: AuroKobo: successful login after repeated failed requests from the same source. | L12 |
| 13:45:46 | Request | Checkout: `POST /rest/basket/6/checkout` | 200 |

### Slice 6: live run with custom rules (full chain)

Window: 2026-12-12T13:49:55Z to 2026-12-12T13:53:43Z (UTC). Source: `EV-A-s6-reset-and-spend.txt`. Run: with the custom rules active.

| Time (UTC) | Type | What | Status or level |
|---|---|---|---|
| 13:50:42 | Request | Security question lookup: `GET /rest/user/security-question?email=tester1@aurokobo.test` | 304 |
| 13:51:15 | Request | Password reset rejected: `POST /rest/user/reset-password` | 401 |
| 13:51:15 | Alert | rule 31101: Web server 400 error code. | L5 |
| 13:51:27 | Request | Password reset rejected: `POST /rest/user/reset-password` | 401 |
| 13:51:29 | Alert | rule 31101: Web server 400 error code. | L5 |
| 13:51:40 | Request | Password reset rejected: `POST /rest/user/reset-password` | 401 |
| 13:51:41 | Alert | rule 31101: Web server 400 error code. | L5 |
| 13:51:55 | Request | Password reset rejected: `POST /rest/user/reset-password` | 401 |
| 13:51:57 | Alert | rule 31101: Web server 400 error code. | L5 |
| 13:52:19 | Request | Password reset completed: `POST /rest/user/reset-password` | 200 |
| 13:52:21 | Alert | rule 100100: AuroKobo: password reset completed through the recovery flow. | L10 |
| 13:52:42 | Request | Login succeeded: `POST /rest/user/login` | 200 |
| 13:52:43 | Alert | rule 100101: AuroKobo: successful login after repeated failed requests from the same source. | L12 |
| 13:53:13 | Request | Checkout: `POST /rest/basket/6/checkout` | 200 |
| 13:53:15 | Alert | rule 100102: AuroKobo: checkout or wallet top-up shortly after a password reset from the same source. | L12 |

- First rejected reset attempt to completed reset: 64 s (13:51:15 to 13:52:19)
- Completed reset to successful login: 23 s (13:52:19 to 13:52:42)
- Completed reset to checkout: 54 s (13:52:19 to 13:53:13)

## 4. What Wazuh saw, before and after the custom rules

Before = slices 1 to 4. After = slices 5 and 6.

| Step | Rule that covers it | Before: requests | Before: alerts | After: requests | After: alerts |
|---|---|---|---|---|---|
| Rejected request (401) | 31101 | 7 | 7 | 11 | 11 |
| Password reset completed | 100100 | 1 | 0 | 1 | 1 |
| Successful login | 100101 | 2 | 0 | 2 | 2 |
| Checkout | 100102 | 2 | 0 | 2 | 1 |
| Payment card added | none | 1 | no rule | 0 | no rule |
| Wallet top-up | none | 1 | no rule | 0 | no rule |
| Security question lookup | none | 4 | no rule | 3 | no rule |

A step with more requests than alerts is not always a miss. 100100, 100101 and 100102 are sequence rules and fire only after the earlier step (see EV-D3-0010, where a checkout with no recent reset raised no alert).

All alerts by rule:

| Rule | Level | Description | Before | After |
|---|---|---|---|---|
| 100100 | 10 | AuroKobo: password reset completed through the recovery flow. | 0 | 1 |
| 100101 | 12 | AuroKobo: successful login after repeated failed requests from the same source. | 0 | 2 |
| 100102 | 12 | AuroKobo: checkout or wallet top-up shortly after a password reset from the same source. | 0 | 1 |
| 31101 | 5 | Web server 400 error code. | 7 | 11 |

Before the custom rules, the three steps that mattered had no alerts at all: 0 alerts for 5 requests (the reset, two logins and two checkouts). They all landed on built-in rule 31108, "Ignored URLs (simple queries)", which is level 0 (EV-D3-0008). Now each step has a rule. 100100 caught the reset (1 of 1), 100101 caught both logins (2 of 2), and 100102 caught the checkout that followed a reset (1 of 2). The checkout with no recent reset did not alert (EV-D3-0010), which is what I wanted, because the rule is about the sequence and not about checkouts in general. Three things are still invisible: adding a card, topping up the wallet, and looking up the security question. They have no rule and are still level 0. All three of my rules also depend on the whole chain coming from the same address.

## 5. ATT&CK mapping (my judgement; IDs checked at attack.mitre.org on 13 Dec 2026)

| Technique | Where it shows | Class | Evidence |
|---|---|---|---|
| T1451 SIM Card Swap (Mobile matrix) | Assumed starting condition | S | none (assumed) |
| T1110 Brute Force | Repeated rejected logins and wrong security answers | O for the requests, S for the intent | EV-A-0001, EV-D3-0011 |
| T1098 Account Manipulation | Password changed through the recovery flow | O | EV-A-0002, EV-D3-0011 |
| T1078 Valid Accounts | Login with the new password | O | EV-A-0002 |
| T1657 Financial Theft | Checkout and wallet use after the takeover | O for the requests, S for the theft (no real money) | EV-A-0003, EV-A-0004, EV-D3-0011 |
| T1595.002 Vulnerability Scanning | The label the built-in rule 31151 gives a burst of 14 or more failures. This is Wazuh's label, not my judgement. | O | EV-D3-0005 |

## 6. NIST CSF 2.0 mapping (Respond, Recover and Govern rows are class T, see docs/respond-and-govern.md)

| Function | What this project did | Evidence | Status |
|---|---|---|---|
| Govern (GV) | Roles, severity levels and notification duties for the fictional company (GV.OC, GV.RR, GV.PO) | EV-G-0001, `docs/respond-and-govern.md` sections 1, 2 and 6 | drafted, class T |
| Identify (ID) | Surveyed the app's money-moving and account-recovery functions | `docs/M3-functionality-survey.md` | drafted |
| Protect (PR) | Changes that would have stopped or slowed this takeover (PR.AA) | EV-G-0001, section 7 | drafted, class T |
| Detect (DE) | Telemetry from the app log into Wazuh (DE.CM). Custom rules 100100 to 100102 for the takeover sequence (DE.AE). | EV-D3-0003, EV-D3-0006, EV-D3-0007, EV-D3-0009, EV-D3-0010, EV-D3-0011 | done and tested on two live runs |
| Respond (RS) | What to do for each alert, what evidence to keep, who is told (RS.MA, RS.AN, RS.CO, RS.MI) | EV-G-0001, sections 3, 4 and 6 | drafted, not carried out |
| Recover (RC) | Restoring access, refunds and customer updates (RC.RP, RC.CO) | EV-G-0001, section 5 | drafted, class T |

## 7. Limits (review before publishing)

- The Juice Shop access log has no request bodies, usernames or payment method. A failed login cannot be tied to an account, and a checkout paid by card looks the same as one paid from the wallet (EV-A-0003 and EV-A-0004: both 200, 45 bytes).
- The custom rules key on source address and sequence. An attacker who changes address between steps would not match. This was not tested.
- Rule 100101 counts any 4xx from the same source, including wrong security answers (EV-D3-0011). That helps here but would be noisy on a real site.
- The recovery question lookup is still level 0 (EV-D3-0008).
- The thresholds (5 failures, 15 minutes, 30 minutes) are my judgement. They were tested on recorded lines (EV-D3-0009) and two live runs. The exact minimum count that triggers 100101 was not tested.
- Automatic installation of the rules on a fresh build was observed once (EV-D3-0012): the setup log shows "Rules are live", and replaying the test lines fired the expected rules. The live attack run was not repeated on that build.

## 8. Respond, Govern and Recover

Drafted in `docs/respond-and-govern.md`. This is class T: none of it was carried out in the lab. The notification duties come from secondary sources and need to be checked against the legal texts before this report is published.

## 9. Evidence index

| ID | Date | Class | What it shows | File |
|---|---|---|---|---|
| EV-P0-0001 | 2026-11-07 | O | Four Wazuh containers Up after clean rebuild (M1) | `EV-P0-0001-wazuh-running.txt` |
| EV-P0-0002 | 2026-11-07 | O | Juice Shop answers HTTP 200 on port 3000 | `EV-P0-0002-juiceshop-http.txt` |
| EV-P0-0003 | 2026-11-07 | O | docker stats snapshot (Juice Shop row not shown) | `EV-P0-0003-docker-stats.txt` |
| EV-P0-0004 | 2026-11-16 | O | Juice Shop docker logs (recreated; the original was never saved) | `EV-P0-0004-juiceshop-logs.txt` |
| EV-P0-0005 | 2026-11-07 | O | docker exec ls failed: no ls in the image | `EV-P0-0005-juiceshop-logdir.txt` |
| EV-P0-0006 | 2026-11-07 | O | docker stats: Juice Shop 1.51% and dashboard 2.31% | `EV-P0-0006-docker-stats-named.txt` |
| EV-P0-0007 | 2026-11-16 | O | Containers and free -h with Juice Shop stopped | `EV-P0-0007-full-snapshot.txt` |
| EV-P0-0008 |  |  | not used | `` |
| EV-P0-0009 | 2026-11-16 | O | FAILED test: requests sent while Juice Shop was stopped (000) | `EV-P0-0009-access-log-test.txt` |
| EV-P0-0010 | 2026-11-16 | O | FAILED test: requests 15 s after start; app needs 20+ s | `EV-P0-0010-access-log-test.txt` |
| EV-P0-0011 | 2026-11-16 | O | Container status and timestamped logs after restart (listening 20:26:51 UTC) | `EV-P0-0011-juiceshop-after-restart.txt` |
| EV-P0-0012 | 2026-11-16 | O | Three search requests then access log read from outside the container | `EV-P0-0012-access-log-test.txt` |
| EV-P0-0013 | 2026-11-16 | O | docker stats and free -h with Juice Shop running (3.6 GiB available) | `EV-P0-0013-full-snapshot.txt` |
| EV-P0-0014 | 2026-11-16 | O | Raw access log: 3 lines and no GET / lines; sha256 d315101630b585f9488fb2948d75f0b33452a14282f11159d9e5b561dc1a1d6e | `EV-P0-0014-access-log.raw` |
| EV-P0-0015 | 2026-11-16 | O | Juice Shop version 20.3.0 and challenge count by category (116 total) | `EV-P0-0015-juiceshop-version-challenges.txt` |
| EV-P0-0016 | 2026-11-16 | O | Challenge names touching accounts and money (24 matches; keyword filter only) | `EV-P0-0016-account-related-challenges.txt` |
| EV-P0-0018 | 2026-12-05 | O | Template copy verified: 24 files and the same fingerprint as the old repo | `EV-P0-0018-template-copy-verified.txt` |
| EV-P0-0017 | 2026-12-05 | O | Juice Shop v20.3.0 added to the override: five containers Up; image fingerprint saved in the file | `EV-P0-0017-lab-with-juiceshop.txt` |
| EV-P0-0019 | 2026-12-05 | O | Fresh Codespace built from the repo: five containers Up including Juice Shop with no manual steps; password secret not yet rotated | `EV-P0-0019-fresh-codespace-lab-up.txt` |
| EV-P0-0020 | 2026-12-05 | O | First browser session in the access log: 125 requests from registration to two orders | `EV-P0-0020-first-browser-session.txt` |
| EV-P0-0021 | 2026-12-05 | O | Same log with two public IPs and the Codespace host replaced; original sha256 f36d31aec2570bad9acdb7667504030702932c032c221e3b8153516c529a3492 (original not committed) | `EV-P0-0021-access-log.sanitised` |
| EV-D3-0001 | 2026-12-12 | O | Wazuh logtest on real Juice Shop lines: web-accesslog decoder; failed login gives rule 31101 level 5; checkout gives rule 31108 level 0 (no alert) | `EV-D3-0001-logtest-decode.txt` |
| EV-D3-0002 | 2026-12-12 | O | First telemetry check: sensor enrolled; 6 failed logins sent; 0 events arrived (sensor had just started) | `EV-D3-0002-telemetry-path.txt` |
| EV-D3-0003 | 2026-12-12 | O | Recheck: 6 events archived and 6 level-5 alerts (rule 31101) from agent juiceshop-sensor | `EV-D3-0003-telemetry-recheck.txt` |
| EV-D3-0004 | 2026-12-12 | O | Diagnosis: config block persisted; sensor sees the log volume; logcollector analysing the file; archives enabled | `EV-D3-0004-telemetry-diagnosis.txt` |
| EV-D3-0005 | 2026-12-12 | O | Burst of 16 failed logins from one IP raised rule 31151 level 10 once (Multiple web server 400 error codes from same source ip; ATT&CK T1595.002) | `EV-D3-0005-burst-31151.txt` |
| EV-D3-0006 | 2026-12-12 | O | Fresh Codespace built from commit fb7cf2b: setup.sh ran the wiring step unaided (creation log line 12:46:10Z) | `EV-D3-0006-fresh-build-wiring.txt` |
| EV-D3-0007 | 2026-12-12 | O | Same fresh build: canary plus 6 failed logins gave 7 archived events and 6 level-5 alerts (rule 31101); agent IDs differ from the earlier build | `EV-D3-0007-fresh-build-telemetry.txt` |
| EV-A-0001 | 2026-12-12 | O | Slice 1: 7 failed logins to the customer account from one browser in about 30 seconds; 7 level-5 alerts (rule 31101); no level 10 burst alert; log has no account name | `EV-A-s1-failed-logins.txt` |
| EV-A-0003 | 2026-12-12 | O | Slice 3: login then card added then wallet top-up (0 to 100) then basket checkout paid by card (wallet stayed 100; order total 2.98); Wazuh raised no alerts | `EV-A-s3-wallet-spend.txt` |
| EV-A-0004 | 2026-12-12 | O | Slice 4: basket checkout paid from the wallet (order total 2.98; balance 100 to 97.02); the checkout request looks identical to the card checkout in slice 3 (200 and 45 bytes); Wazuh raised no alerts | `EV-A-s4-wallet-spend.txt` |
| EV-A-0002 | 2026-12-12 | O | Slice 2: security-question lookup and password reset (POST reset-password 200) then a successful login 23 seconds later from the same IP; Wazuh raised no alerts | `EV-A-s2-recovery.txt` |
| EV-D3-0008 | 2026-12-12 | O | Baseline: rule tester on real lines from slices 2 and 3; reset and login and top-up and card and checkout all match 31108 (level 0) and the security-question lookup matches 31100 (level 0) | `EV-D3-0008-baseline-classification.txt` |
| EV-D3-0009 | 2026-12-12 | O | Custom rules 100100 100101 100102 installed and tested with the rule tester on recorded lines: all three fired as expected and both controls stayed at 31108 level 0 (replay of recorded lines; not yet live alerting) | `EV-D3-0009-rule-tests.txt` |
| EV-D3-0010 | 2026-12-12 | O | Live run with custom rules active: 6 failed logins and 1 failed reset raised 7 level-5 alerts then the successful login raised rule 100101 (level 12); the reset failed (401) so 100100 and 100102 were not exercised; a checkout with no recent reset raised no alert | `EV-A-s5-detected-run.txt` |
| EV-D3-0011 | 2026-12-12 | O | Live run 2 with custom rules active: 4 wrong reset answers (401) then a successful reset raised 100100 (level 10) then the login raised 100101 (level 12) then the checkout raised 100102 (level 12); alerts arrived about 2 seconds after each request; 100101 also counted failures from the earlier run | `EV-A-s6-reset-and-spend.txt` |
