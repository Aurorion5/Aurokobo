# AuroKobo: End-to-End Mobile-Money Account Takeover Investigation

> **About this report:** AuroKobo is a fictional Nigerian mobile-money application I built on OWASP Juice Shop and monitored with Wazuh in my own lab. This investigation does not involve a real incident, customer, bank or financial transaction. I've classified the evidence throughout the report to distinguish what I actually observed from what I assumed or only proposed. The Respond, Recover and Govern sections are proposals (class T); I did not implement or test them.

## Evidence classes

- **O – Observed:** Recorded in a file in `evidence/` and verified in the lab.
- **S – Scenario:** An assumption used to build the investigation, not something I tested (the SIM swap and the attacker's identity, for example).
- **I – Illustrative:** An example used to explain an idea, not an actual result.
- **T – Theoretical:** Proposed or reasoned through, but not tested.

## Incident report analysis

This section is laid out as a Summary, then the five NIST CSF functions, then Reflections. The "Class" column says whether each entry was observed (O), assumed (S) or only proposed (T). The detail behind every entry is in the investigation record, sections 1 to 9.

| Function | Entry | Class |
|---|---|---|
| Summary | AuroKobo is a fictional mobile-money app built on OWASP Juice Shop and monitored with Wazuh in my own lab. I simulated an account takeover: repeated failed logins and wrong security answers, a password reset through the recovery flow, a login with the new password, and a checkout. A SIM swap is the assumed starting point and was not simulated. Before I wrote custom rules, Wazuh raised only generic level 5 alerts for the failed requests and nothing for the reset, the login or the checkout. With three custom rules installed, a full run raised a level 10 alert for the reset and level 12 alerts for the login and the checkout, one to two seconds after each request (EV-D3-0011). No real customer, bank or money is involved. | O, with S for the SIM swap |
| Identify | The assets are the account recovery, login and checkout functions of the fictional app, and the access log that Wazuh reads. A password reset needed only a security-question answer, and in the full run the reset went through after four rejected attempts, so nothing locked the account at that point (EV-D3-0011). The access log has no request bodies and no consistent account identifier, which limits what Wazuh can tell about who was targeted (`docs/M3-functionality-survey.md`). | O |
| Protect | Proposed only. I did not change the app. The changes I would make are: tell the customer on every password reset by a channel other than SMS, do not allow a reset with a security question alone, hold the first wallet payment after a reset, and put the account identifier in the access log (`docs/respond-and-govern.md`, section 7). | T |
| Detect | Done and tested. I connected the Juice Shop access log to Wazuh and wrote three rules: 100100 (password reset completed, level 10), 100101 (successful login after repeated failed requests from the same source, level 12) and 100102 (checkout or wallet top-up shortly after a reset from the same source, level 12). They fired in the live run and in a replay on a freshly built Codespace (EV-D3-0011, EV-D3-0012, EV-D3-0014). They depend on the source address and the order of events, and 100101 counts any rejected 4xx request, so they would be noisy and easy to evade in a real application. | O |
| Respond | Proposed only. The playbook sets actions by alert level: check with the customer on another channel, end the session, freeze the wallet, and keep the log lines and order numbers. None of it was carried out in the lab (`docs/respond-and-govern.md`, sections 2 to 4). | T |
| Recover | Proposed only. Give access back after identity is checked by something other than the SIM or a security question, reverse or refund affected transactions by policy, sign out all sessions, and watch the account for a set period (`docs/respond-and-govern.md`, section 5). | T |

**Reflections and notes**

- The built-in rules saw the failed requests but ignored the steps that mattered. The reset, the login and the checkout all matched rule 31108, which is level 0 (EV-D3-0008). The gap was in what the rules looked at, not in the logs.
- The rules look for a sequence, so a checkout with no recent reset correctly raised nothing (EV-D3-0010).
- Rule 100101 needs five failures within 15 minutes, but the full run had only four. The rule also counted failures from the earlier run, so I have not shown that four are enough.
- The Wazuh dashboard went into a login loop on Codespaces and I did not find the cause (EV-D3-0013). I used the manager's alert files instead.
- The notification duties in the playbook come from secondary sources and need checking against the legal texts before anyone relies on them.

## Incident report

These parts cover the type of attack, how it works, the protocol involved, documenting the incident and one remediation. Where a standard question does not fit this incident, I say so instead of forcing an answer.

### Part 1: Type of attack

One potential explanation for the account takeover in this scenario is a credential-guessing attack on the account recovery flow, followed by use of the account.

The logs show that:

- repeated `POST /rest/user/login` and `POST /rest/user/reset-password` requests were rejected with 401 from one source;
- a `reset-password` request then returned 200, followed by a successful `POST /rest/user/login` (200);
- a checkout (`POST /rest/basket/.../checkout`, 200) followed within about a minute (EV-D3-0011).

This event could be an account takeover that uses brute force (T1110) against the security question, then a password change through the recovery flow (T1098), then use of the valid account (T1078). The intent is assumed (S). The requests are observed (O).

### Part 2: How the attack works against the application

The three-way handshake and SYN flood questions that appear in standard incident reports do not apply here. This was not a denial of service and the app stayed up throughout. The harm was to one account, not to availability. The steps were:

1. **Guess.** The attacker sends wrong security answers (and wrong passwords) until one is accepted. Each wrong attempt is a 401, which Wazuh sees as a generic level 5 alert (rule 31101).
2. **Take over.** The attacker uses the correct answer to reset the password through the recovery flow, then logs in with the new password. Without custom rules, Wazuh raised nothing for these two steps (EV-D3-0008).
3. **Use.** The attacker pays for something from the account. Without custom rules, this also raised nothing.

What the logs indicate: the first step is visible as a burst of 401s from one address, and steps 2 and 3 are visible only as ordinary successful requests. That is why the custom rules look at the order of events and not at single requests.

### Part 3: The protocol involved

The protocol is HTTP between the browser and Juice Shop. Wazuh does not see the network traffic. It reads the Juice Shop access log (Apache log format), so everything in this report comes from the method, the path, the status code and the response size of each request. The log has no request bodies.

### Part 4: Incident documentation

- **Time the incident occurred:** the runs took place on 12 December 2026 (UTC). The full-chain run with the custom rules was between 13:49:55 and 13:53:43.
- **How the team became aware:** this is a lab, so I started each run myself and I knew when it began. In a real deployment, the first sign would be the level 12 alert for rule 100101 or 100102.
- **What I did to investigate:** I sent the requests from my own browser against my own lab, captured the access log lines and the Wazuh alerts for each run, removed real IP addresses, and recorded each file in the evidence register with a checksum. I compared the first four runs, before the custom rules, with the two runs after.
- **Key findings:** before the rules, the reset, login and checkout raised no alerts. After the rules, each raised an alert one to two seconds after its request. A checkout without a recent reset raised nothing. The full detail is in the investigation record, sections 3 and 4.
- **Likely cause:** the takeover was possible because a reset needed only a security-question answer and nothing told the customer. The monitoring gap was that the built-in rules ignore successful requests (rule 31108, level 0).

### Part 5: Remediation

Do not allow a password reset on a security-question answer alone. Require a second proof of identity that does not depend on the SIM, such as a code sent through the app, because repeated guessing only works when one guessable answer is enough. This is class T. I did not implement or test it.

## Investigation record

The sections below are the full record behind the report above: summary, set-up, timeline, detection results, ATT&CK and NIST mapping, limitations and the evidence index.

## 1. Summary

I built AuroKobo as a fictional Nigerian mobile-money application using OWASP Juice Shop and monitored its activity with Wazuh. The investigation follows a simulated account takeover, starting with an assumed SIM swap. Since Juice Shop has no phone or SMS verification step, I did not simulate the SIM swap itself.

The scenario follows an attacker attempting to gain access to an account through repeated password guesses, using the account recovery process to change the password, logging in with the new password and eventually making a purchase.

My first four runs exposed a gap in the monitoring. Wazuh detected the failed login attempts, but only raised generic level 5 alerts. The successful password reset, the subsequent login and the checkout activities were not detected by the existing rules (EV-A-0001 to EV-A-0004, EV-D3-0008).

I wanted to see whether I could improve that detection using the application logs already available to me. I therefore wrote three custom Wazuh rules to identify the different stages of the takeover.

With the rules installed, a full run produced a level 10 alert when the password reset was completed, followed by level 12 alerts for the successful login and checkout. Each alert appeared one to two seconds after its corresponding request (EV-D3-0011).

The results show that the custom rules can identify the sequence I designed them to detect. However, there are still limitations. The logs do not consistently identify the account involved, and Wazuh cannot distinguish a card payment from a wallet payment. I have not tested what happens when an attacker changes source address between steps.

## 2. Scope and set-up

The investigation was conducted using the following environment:

- **Application:** AuroKobo, a fictional Nigerian mobile-money application built on stock OWASP Juice Shop v20.3.0 (pinned).
- **Monitoring:** Wazuh 4.14.7 running in Docker within GitHub Codespaces.
- **Telemetry:** A sensor agent reads the Juice Shop access log through a shared read-only volume.
- **Starting condition (S):** A SIM swap is assumed as the starting point. Juice Shop does not have a phone or SMS verification step, so this part of the scenario was not simulated.
- **Attack environment (S):** I used my own browser against my own private lab. No real customer accounts or money were involved.

I also wanted the environment to be reproducible rather than something that only worked on the original Codespace where I built it. I rebuilt the project from the repository in fresh Codespaces and verified that the setup script could bring up the lab, connect the application logs to Wazuh and install the custom rules without requiring manual configuration (EV-P0-0019, EV-D3-0006, EV-D3-0007, EV-D3-0012, EV-D3-0014).

## 3. Timeline

This section follows the requests and alerts that were relevant to the investigation. I have left out ordinary page-loading requests to keep the timeline focused on the account takeover.

All times are UTC. Alert times represent when Wazuh processed the corresponding log entry, which was generally one to three seconds after the request.

### Slice 1: Failed logins

**Window:** 2026-12-12T12:59:07Z to 2026-12-12T13:01:22Z  
**Source:** `EV-A-s1-failed-logins.txt`  
**Run:** Before the custom rules.

| Time (UTC) | Type | What | Status or level |
|---|---|---|---|
| 13:00:16 | Request | Login rejected: `POST /rest/user/login` | 401 |
| 13:00:17 | Alert | Rule 31101: Web server 400 error code. | L5 |
| 13:00:36 | Request | Login rejected: `POST /rest/user/login` | 401 |
| 13:00:37 | Request | Login rejected: `POST /rest/user/login` | 401 |
| 13:00:37 | Alert | Rule 31101: Web server 400 error code. | L5 |
| 13:00:39 | Request | Login rejected: `POST /rest/user/login` | 401 |
| 13:00:39 | Alert | Rule 31101: Web server 400 error code. | L5 |
| 13:00:41 | Alert | Rule 31101: Web server 400 error code. | L5 |
| 13:00:43 | Request | Login rejected: `POST /rest/user/login` | 401 |
| 13:00:43 | Alert | Rule 31101: Web server 400 error code. | L5 |
| 13:00:45 | Request | Login rejected: `POST /rest/user/login` | 401 |
| 13:00:45 | Alert | Rule 31101: Web server 400 error code. | L5 |
| 13:00:46 | Request | Login rejected: `POST /rest/user/login` | 401 |
| 13:00:47 | Alert | Rule 31101: Web server 400 error code. | L5 |

The failed login attempts were detected, but Wazuh treated them as individual web server errors. There was no custom detection to connect them to the account takeover scenario.

### Slice 2: Account recovery

**Window:** 2026-12-12T13:08:05Z to 2026-12-12T13:09:59Z  
**Source:** `EV-A-s2-recovery.txt`  
**Run:** Before the custom rules.

| Time (UTC) | Type | What | Status or level |
|---|---|---|---|
| 13:08:18 | Request | Security question lookup: `GET /rest/user/security-question?email=tester1@aurokobo.test` | 200 |
| 13:08:34 | Request | Security question lookup: `GET /rest/user/security-question?email=admin` | 200 |
| 13:08:38 | Request | Security question lookup: `GET /rest/user/security-question?email=tester1@aurokobo.test` | 304 |
| 13:09:05 | Request | Password reset completed: `POST /rest/user/reset-password` | 200 |
| 13:09:16 | Request | Security question lookup: `GET /rest/user/security-question?email=tester1@aurokobo.test` | 304 |
| 13:09:28 | Request | Login succeeded: `POST /rest/user/login` | 200 |

- Time between completed password reset and successful login: **23 seconds** (13:09:05 to 13:09:28).

The recovery process and the subsequent successful login both appeared in the access log. However, neither raised an alert under the existing rules.

### Slice 3: Card checkout (the evidence file is named wallet spend, but this order was paid by card)

**Window:** 2026-12-12T13:12:18Z to 2026-12-12T13:17:06Z  
**Source:** `EV-A-s3-wallet-spend.txt`  
**Run:** Before the custom rules.

| Time (UTC) | Type | What | Status or level |
|---|---|---|---|
| 13:12:30 | Request | Login succeeded: `POST /rest/user/login` | 200 |
| 13:14:26 | Request | Payment card added: `POST /api/Cards/` | 201 |
| 13:14:34 | Request | Wallet top-up: `PUT /rest/wallet/balance` | 200 |
| 13:16:08 | Request | Checkout: `POST /rest/basket/6/checkout` | 200 |

Although this run included a wallet top-up, the actual checkout was paid by card. I kept this distinction because it became important when comparing the application logs from the two payment methods.

### Slice 4: Checkout paid from the wallet

**Window:** 2026-12-12T13:22:16Z to 2026-12-12T13:24:14Z  
**Source:** `EV-A-s4-wallet-spend.txt`  
**Run:** Before the custom rules.

| Time (UTC) | Type | What | Status or level |
|---|---|---|---|
| 13:22:57 | Request | Checkout: `POST /rest/basket/6/checkout` | 200 |

This was a separate checkout, this time paid directly from the wallet. Comparing it with Slice 3 showed that both payment methods produced the same checkout request in the access log.

### Slice 5: Live run with custom rules (the reset failed in this run)

**Window:** 2026-12-12T13:43:07Z to 2026-12-12T13:46:53Z  
**Source:** `EV-A-s5-detected-run.txt`  
**Run:** With the custom rules active.

| Time (UTC) | Type | What | Status or level |
|---|---|---|---|
| 13:43:51 | Request | Login rejected: `POST /rest/user/login` | 401 |
| 13:43:51 | Alert | Rule 31101: Web server 400 error code. | L5 |
| 13:43:54 | Request | Login rejected: `POST /rest/user/login` | 401 |
| 13:43:55 | Alert | Rule 31101: Web server 400 error code. | L5 |
| 13:43:57 | Request | Login rejected: `POST /rest/user/login` | 401 |
| 13:43:57 | Alert | Rule 31101: Web server 400 error code. | L5 |
| 13:43:59 | Request | Login rejected: `POST /rest/user/login` | 401 |
| 13:43:59 | Alert | Rule 31101: Web server 400 error code. | L5 |
| 13:44:01 | Request | Login rejected: `POST /rest/user/login` | 401 |
| 13:44:03 | Request | Login rejected: `POST /rest/user/login` | 401 |
| 13:44:03 | Alert | Rule 31101: Web server 400 error code. | L5 |
| 13:44:03 | Alert | Rule 31101: Web server 400 error code. | L5 |
| 13:44:14 | Request | Security question lookup: `GET /rest/user/security-question?email=t` | 200 |
| 13:44:16 | Request | Security question lookup: `GET /rest/user/security-question?email=tester1@aurokobo.test` | 304 |
| 13:45:05 | Request | Password reset rejected: `POST /rest/user/reset-password` | 401 |
| 13:45:05 | Alert | Rule 31101: Web server 400 error code. | L5 |
| 13:45:14 | Request | Login succeeded: `POST /rest/user/login` | 200 |
| 13:45:15 | Alert | Rule 100101: AuroKobo: successful login after repeated failed requests from the same source. | L12 |
| 13:45:46 | Request | Checkout: `POST /rest/basket/6/checkout` | 200 |

This run did not complete the full recovery sequence because the password reset was rejected. However, the successful login still triggered rule 100101.

That was useful because it showed that the detection rule could identify a successful login following repeated failed requests, even when the password reset rule did not fire.

### Slice 6: Live run with custom rules (full chain)

**Window:** 2026-12-12T13:49:55Z to 2026-12-12T13:53:43Z  
**Source:** `EV-A-s6-reset-and-spend.txt`  
**Run:** With the custom rules active.

| Time (UTC) | Type | What | Status or level |
|---|---|---|---|
| 13:50:42 | Request | Security question lookup: `GET /rest/user/security-question?email=tester1@aurokobo.test` | 304 |
| 13:51:15 | Request | Password reset rejected: `POST /rest/user/reset-password` | 401 |
| 13:51:15 | Alert | Rule 31101: Web server 400 error code. | L5 |
| 13:51:27 | Request | Password reset rejected: `POST /rest/user/reset-password` | 401 |
| 13:51:29 | Alert | Rule 31101: Web server 400 error code. | L5 |
| 13:51:40 | Request | Password reset rejected: `POST /rest/user/reset-password` | 401 |
| 13:51:41 | Alert | Rule 31101: Web server 400 error code. | L5 |
| 13:51:55 | Request | Password reset rejected: `POST /rest/user/reset-password` | 401 |
| 13:51:57 | Alert | Rule 31101: Web server 400 error code. | L5 |
| 13:52:19 | Request | Password reset completed: `POST /rest/user/reset-password` | 200 |
| 13:52:21 | Alert | Rule 100100: AuroKobo: password reset completed through the recovery flow. | L10 |
| 13:52:42 | Request | Login succeeded: `POST /rest/user/login` | 200 |
| 13:52:43 | Alert | Rule 100101: AuroKobo: successful login after repeated failed requests from the same source. | L12 |
| 13:53:13 | Request | Checkout: `POST /rest/basket/6/checkout` | 200 |
| 13:53:15 | Alert | Rule 100102: AuroKobo: checkout or wallet top-up shortly after a password reset from the same source. | L12 |

The full sequence was finally detected.

- First rejected reset attempt to completed reset: **64 seconds** (13:51:15 to 13:52:19).
- Completed reset to successful login: **23 seconds** (13:52:19 to 13:52:42).
- Completed reset to checkout: **54 seconds** (13:52:19 to 13:53:13).

One caution about rule 100101 in this run. The rule needs five rejected requests from the same source within 15 minutes, and this run had only four rejected resets. The rule also counted the rejected requests from the earlier run (Slice 5, 13:43 to 13:45), which fall inside the 15 minutes before the 13:52:42 login. I worked this out from the rule settings and the timestamps and did not check which events Wazuh counted. So this run does not show that four failures are enough (EV-D3-0011).

This was the run I needed to verify that all three custom rules could work together during a live simulation. The alerts followed the expected sequence, and their timestamps were consistent with the requests recorded in the application log.

## 4. What Wazuh detected before and after the custom rules

I compared the first four runs, which took place before the custom rules were installed, with the two live runs conducted after installation.

**Before:** Slices 1–4.  
**After:** Slices 5–6.

| Step | Rule that covers it | Before: requests | Before: alerts | After: requests | After: alerts |
|---|---|---:|---:|---:|---:|
| Rejected request (401) | 31101 | 7 | 7 | 11 | 11 |
| Password reset completed | 100100 | 1 | 0 | 1 | 1 |
| Successful login | 100101 | 2 | 0 | 2 | 2 |
| Checkout | 100102 | 2 | 0 | 2 | 1 |
| Payment card added | None | 1 | No rule | 0 | No rule |
| Wallet top-up | None | 1 | No rule | 0 | No rule |
| Security question lookup | None | 4 | No rule | 3 | No rule |

A difference between the number of requests and alerts does not automatically mean that a detection failed. Rules 100100, 100101 and 100102 depend on the order of events and the conditions surrounding them. They are not intended to alert on every password reset, login or checkout (see EV-D3-0010, where a checkout without a recent password reset did not trigger an alert).

### Alerts by rule

| Rule | Level | Description | Before | After |
|---|---:|---|---:|---:|
| 100100 | 10 | AuroKobo: password reset completed through the recovery flow. | 0 | 1 |
| 100101 | 12 | AuroKobo: successful login after repeated failed requests from the same source. | 0 | 2 |
| 100102 | 12 | AuroKobo: checkout or wallet top-up shortly after a password reset from the same source. | 0 | 1 |
| 31101 | 5 | Web server 400 error code. | 7 | 11 |

Before introducing the custom rules, the five requests that mattered to the investigation (one completed password reset, two successful logins and two checkouts) raised no alerts. They matched the built-in rule 31108, *Ignored URLs (simple queries)*, which is level 0 (EV-D3-0008).

After introducing the rules, the results changed:

- Rule 100100 detected the completed password reset (1 of 1).
- Rule 100101 detected both successful logins (2 of 2).
- Rule 100102 detected the checkout that followed a recent password reset (1 of 2).

The other checkout (in Slice 5) did not trigger rule 100102 because there was no recent password reset before it. This was intentional. I wanted the rule to identify a checkout occurring as part of a suspicious sequence, not flag every checkout as a potential attack (EV-D3-0010).

There are still activities that the current rules do not cover. Adding a payment card, topping up the wallet and looking up a security question remain undetected. These events have no custom rule and stay at level 0.

Another important limitation is that all three custom rules depend on the events coming from the same source address. This affects how well they can follow an attacker who changes addresses between stages.

## 5. ATT&CK mapping

The following mapping reflects my assessment of the simulated activity. I checked the technique IDs against attack.mitre.org on 13 December 2026. The page for T1657 would not open for me, so its ID and name are confirmed only from a search listing, and I have not confirmed its tactic.

| Technique | Where it shows | Class | Evidence |
|---|---|---|---|
| T1451 SIM Card Swap (Mobile matrix) | Assumed starting condition | S | None (assumed) |
| T1110 Brute Force | Repeated rejected logins and wrong security answers | O for the requests, S for the intent | EV-A-0001, EV-D3-0011 |
| T1098 Account Manipulation | Password changed through the recovery flow | O | EV-A-0002, EV-D3-0011 |
| T1078 Valid Accounts | Login with the new password | O | EV-A-0002 |
| T1657 Financial Theft | Checkout and wallet use after the takeover | O for the requests, S for the theft (no real money) | EV-A-0003, EV-A-0004, EV-D3-0011 |
| T1595.002 Vulnerability Scanning | The label assigned by built-in rule 31151 to a burst of 14 or more failures. This is Wazuh's classification, not my own assessment. | O | EV-D3-0005 |

The mapping distinguishes between what the lab actually recorded and what the scenario assumes. For example, the requests associated with the password reset and checkout were observed, but no real financial theft or SIM swap took place.

## 6. NIST CSF 2.0 mapping

I used NIST CSF 2.0 to organise the investigation across the six functions. Not every function was implemented or tested. In particular, the Govern, Respond and Recover activities are documented proposals rather than completed lab exercises.

| Function | What this project did | Evidence | Status |
|---|---|---|---|
| Govern (GV) | Defined roles, severity levels and notification duties for the fictional company (GV.OC, GV.RR, GV.PO). | EV-G-0001, `docs/respond-and-govern.md` sections 1, 2 and 6 | Proposed, class T |
| Identify (ID) | Surveyed the application's account recovery and money-moving functions. | `docs/M3-functionality-survey.md` | Limited survey completed |
| Protect (PR) | Proposed changes that could have stopped or slowed the takeover (PR.AA). | EV-G-0001, section 7 | Proposed, class T |
| Detect (DE) | Connected application logs to Wazuh (DE.CM) and developed custom rules 100100–100102 to identify the takeover sequence (DE.AE). | EV-D3-0003, EV-D3-0006, EV-D3-0007, EV-D3-0009, EV-D3-0010, EV-D3-0011, EV-D3-0012, EV-D3-0014 | Done and tested on two live runs |
| Respond (RS) | Proposed actions for each alert, evidence preservation and notification responsibilities (RS.MA, RS.AN, RS.CO, RS.MI). | EV-G-0001, sections 3, 4 and 6 | Proposed, not carried out |
| Recover (RC) | Proposed access restoration, refunds and customer communication procedures (RC.RP, RC.CO). | EV-G-0001, section 5 | Proposed, class T |

The Detect function received the most hands-on attention because it was the main focus of the lab. The other functions helped me consider what would happen beyond generating an alert, but those recommendations still need implementation and testing.

## 7. Limitations

The investigation produced useful results, but there are limitations worth stating clearly. These affect what the current rules can detect and how far I can apply the findings outside this lab.

- **Limited application logs:** The Juice Shop access log does not contain request bodies or payment methods, and it has no consistent account identifier across login, recovery and checkout. An email address appears only in the security question lookup URLs. So I cannot tell which account a failed login or a reset targeted, and a checkout paid by card looks identical to one paid from the wallet. In both recorded cases, the checkout returned HTTP 200 with a response length of 45 bytes (EV-A-0003 and EV-A-0004).

- **Dependence on source address:** The custom rules rely on the source address and the order of events. An attacker who changes addresses between the recovery, login and checkout stages would not match the same sequence. I have not tested this scenario.

- **Broad failure matching:** Rule 100101 counts any rejected 4xx request from the same source, including incorrect security answers. This worked within the scenario, but it could generate noisy results in a real application (EV-D3-0011).

- **Security question lookup:** The recovery question lookup remains at level 0. The current rules do not identify or alert on this activity (EV-D3-0008).

- **Untested threshold boundary:** The thresholds of five failures, 15 minutes and 30 minutes were based on my judgement. I tested the rules against recorded log lines (EV-D3-0009) and two live runs, but I have not established the exact minimum number of failures needed to trigger rule 100101. In Slice 6 the login alert also counted failures from the earlier run, so that run cannot settle it.

- **Fresh-build verification:** I observed the automatic installation of the log wiring and custom rules on a fresh Codespace (EV-D3-0012). The setup log confirmed that the sensor was active and the rules were live. Replaying the test lines produced the expected alerts, but I did not repeat the full live attack on that particular fresh build. I built a second fresh Codespace after changing `setup.sh` to stop when the password secret is missing (EV-D3-0014). That build succeeded with the secret set. I did not test the stop-on-missing-secret path on a full build.

- **Dashboard access:** The Wazuh dashboard entered a login loop when accessed through Codespaces port forwarding (EV-D3-0013). I investigated the issue but could not establish its cause. I therefore used the Wazuh manager's alert files to examine and verify the events. The other findings in this report do not depend on dashboard access.

These limitations are important because the results demonstrate that the rules work under the conditions I tested. They do not establish how accurately they would detect account takeover attempts in a production mobile-money application.

## 8. Respond, Govern and Recover

I wrote the proposed response playbook and governance recommendations in `docs/respond-and-govern.md`. None of it was carried out in the lab.

The document considers what a fictional mobile-money company should do after receiving an account takeover alert, including investigation, evidence preservation, incident response, customer communication, access restoration and recovery.

However, I have not implemented or tested these procedures in the lab. They remain class T.

The notification responsibilities discussed in the document were drawn from secondary sources rather than direct examination of the relevant legal texts. They should therefore be verified against the applicable legislation and regulatory requirements before being relied upon.

## 9. Evidence index

Every major finding in this report is linked to an evidence file. I assigned each file an ID and a class so that it is easier to distinguish recorded observations from assumptions and untested proposals.

| ID | Date | Class | What it shows | File |
|---|---|---|---|---|
| EV-P0-0001 | 2026-11-07 | O | Four Wazuh containers Up after clean rebuild (M1) | `EV-P0-0001-wazuh-running.txt` |
| EV-P0-0002 | 2026-11-07 | O | Juice Shop answers HTTP 200 on port 3000 | `EV-P0-0002-juiceshop-http.txt` |
| EV-P0-0003 | 2026-11-07 | O | Docker stats snapshot (Juice Shop row not shown) | `EV-P0-0003-docker-stats.txt` |
| EV-P0-0004 | 2026-11-16 | O | Juice Shop Docker logs (recreated; original was never saved) | `EV-P0-0004-juiceshop-logs.txt` |
| EV-P0-0005 | 2026-11-07 | O | `docker exec ls` failed: no `ls` in the image | `EV-P0-0005-juiceshop-logdir.txt` |
| EV-P0-0006 | 2026-11-07 | O | Docker stats: Juice Shop 1.51% and dashboard 2.31% | `EV-P0-0006-docker-stats-named.txt` |
| EV-P0-0007 | 2026-11-16 | O | Containers and `free -h` with Juice Shop stopped | `EV-P0-0007-full-snapshot.txt` |
| EV-P0-0008 | | | Not used | |
| EV-P0-0009 | 2026-11-16 | O | FAILED test: requests sent while Juice Shop was stopped (000) | `EV-P0-0009-access-log-test.txt` |
| EV-P0-0010 | 2026-11-16 | O | FAILED test: requests 15 seconds after start; app needs 20+ seconds | `EV-P0-0010-access-log-test.txt` |
| EV-P0-0011 | 2026-11-16 | O | Container status and timestamped logs after restart (listening 20:26:51 UTC) | `EV-P0-0011-juiceshop-after-restart.txt` |
| EV-P0-0012 | 2026-11-16 | O | Three search requests, followed by access log read from outside the container | `EV-P0-0012-access-log-test.txt` |
| EV-P0-0013 | 2026-11-16 | O | Docker stats and free -h with Juice Shop running (3.6 GiB available) | `EV-P0-0013-full-snapshot.txt` |
| EV-P0-0014 | 2026-11-16 | O | Raw access log: 3 lines and no GET / lines; SHA-256 d315101630b585f9488fb2948d75f0b33452a14282f11159d9e5b561dc1a1d6e | `EV-P0-0014-access-log.raw`; `EV-P0-0014-access-log-summary.txt` |
| EV-P0-0015 | 2026-11-16 | O | Juice Shop version 20.3.0 and challenge count by category (116 total) | `EV-P0-0015-juiceshop-version-challenges.txt` |
| EV-P0-0016 | 2026-11-16 | O | Challenge names touching accounts and money (24 matches; keyword filter only) | `EV-P0-0016-account-related-challenges.txt` |
| EV-P0-0018 | 2026-12-05 | O | Template copy verified: 24 files and the same fingerprint as the old repo | `EV-P0-0018-template-copy-verified.txt` |
| EV-P0-0017 | 2026-12-05 | O | Juice Shop v20.3.0 added to the override: five containers Up; image fingerprint saved in the file | `EV-P0-0017-lab-with-juiceshop.txt` |
| EV-P0-0019 | 2026-12-05 | O | Fresh Codespace built from the repo: five containers Up, including Juice Shop, with no manual steps; password secret not yet rotated | `EV-P0-0019-fresh-codespace-lab-up.txt` |
| EV-P0-0020 | 2026-12-05 | O | First browser session in the access log: 125 requests from registration to two orders | `EV-P0-0020-first-browser-session.txt` |
| EV-P0-0021 | 2026-12-05 | O | Same log with two public IPs and the Codespace host replaced; original SHA-256 f36d31aec2570bad9acdb7667504030702932c032c221e3b8153516c529a3492 (original not committed) | `EV-P0-0021-access-log.sanitised` |
| EV-D3-0001 | 2026-12-12 | O | Wazuh logtest on real Juice Shop lines: web-accesslog decoder; failed login gives rule 31101 level 5; checkout gives rule 31108 level 0 (no alert) | `EV-D3-0001-logtest-decode.txt` |
| EV-D3-0002 | 2026-12-12 | O | First telemetry check: sensor enrolled; 6 failed logins sent; 0 events arrived (sensor had just started) | `EV-D3-0002-telemetry-path.txt` |
| EV-D3-0003 | 2026-12-12 | O | Recheck: 6 events archived and 6 level-5 alerts (rule 31101) from agent juiceshop-sensor | `EV-D3-0003-telemetry-recheck.txt` |
| EV-D3-0004 | 2026-12-12 | O | Diagnosis: config block persisted; sensor sees the log volume; logcollector analysing the file; archives enabled | `EV-D3-0004-telemetry-diagnosis.txt` |
| EV-D3-0005 | 2026-12-12 | O | Burst of 16 failed logins from one IP raised rule 31151 level 10 once (Multiple web server 400 error codes from same source IP; ATT&CK T1595.002) | `EV-D3-0005-burst-31151.txt` |
| EV-D3-0006 | 2026-12-12 | O | Fresh Codespace built from commit fb7cf2b: setup.sh ran the wiring step without assistance (creation log line 12:46:10Z) | `EV-D3-0006-fresh-build-wiring.txt` |
| EV-D3-0007 | 2026-12-12 | O | Same fresh build: canary plus 6 failed logins gave 7 archived events and 6 level-5 alerts (rule 31101); agent IDs differ from the earlier build | `EV-D3-0007-fresh-build-telemetry.txt` |
| EV-A-0001 | 2026-12-12 | O | Slice 1: 7 failed logins to the customer account from one browser in about 30 seconds; 7 level-5 alerts (rule 31101); no level 10 burst alert; log has no account name | `EV-A-s1-failed-logins.txt` |
| EV-A-0003 | 2026-12-12 | O | Slice 3: login, card added, wallet top-up (0 to 100), then basket checkout paid by card (wallet stayed at 100; order total 2.98); Wazuh raised no alerts | `EV-A-s3-wallet-spend.txt` |
| EV-A-0004 | 2026-12-12 | O | Slice 4: basket checkout paid from the wallet (order total 2.98; balance 100 to 97.02); checkout request looks identical to the card checkout in Slice 3 (200 and 45 bytes); Wazuh raised no alerts | `EV-A-s4-wallet-spend.txt` |
| EV-A-0002 | 2026-12-12 | O | Slice 2: security-question lookup and password reset (POST reset-password 200), followed by successful login 23 seconds later from the same IP; Wazuh raised no alerts | `EV-A-s2-recovery.txt` |
| EV-D3-0008 | 2026-12-12 | O | Baseline: rule tester on real lines from Slices 2 and 3; reset, login, top-up, card and checkout all match 31108 (level 0), while security-question lookup matches 31100 (level 0) | `EV-D3-0008-baseline-classification.txt` |
| EV-D3-0009 | 2026-12-12 | O | Custom rules 100100, 100101 and 100102 installed and tested with the rule tester on recorded lines: all three fired as expected and both controls stayed at 31108 level 0 (replay of recorded lines; not yet live alerting) | `EV-D3-0009-rule-tests.txt` |
| EV-D3-0010 | 2026-12-12 | O | Live run with custom rules active: 6 failed logins and 1 failed reset raised 7 level-5 alerts, then successful login raised rule 100101 (level 12); reset failed (401), so 100100 and 100102 were not exercised; checkout with no recent reset raised no alert | `EV-A-s5-detected-run.txt` |
| EV-D3-0011 | 2026-12-12 | O | Live run 2 with custom rules active: 4 wrong reset answers (401), followed by successful reset triggering 100100 (level 10), login triggering 100101 (level 12) and checkout triggering 100102 (level 12); alerts arrived 1 to 2 seconds after each request; 100101 also counted failures from the earlier run | `EV-A-s6-reset-and-spend.txt` |
| EV-G-0001 | 2026-12-12 | T | Proposed response playbook and governance notes; nothing in it was carried out in the lab; notification duties come from secondary sources and must be checked against the texts | `docs/respond-and-govern.md` |
| EV-D3-0012 | 2026-12-13 | O | Fresh Codespace built from the repo: setup log shows log wiring and rules installation, ending with Sensor is Active and Rules are live; 6 failed logins gave 6 level-5 alerts; `scripts/test-rules.sh` replay fired 100100, 100101 and 100102, while both controls stayed at level 0; live attack run was not repeated on this build | `EV-D3-0012-fresh-build-rules.txt` |
| EV-D3-0013 | 2026-12-15 | O | Dashboard login loop observed on a fresh Codespace with a clean password: terminal login returned 200 and browser login POST also returned 200, but the next page request returned to the login page and several session calls returned 401; cause not found; no other evidence depends on the dashboard | `EV-D3-0013-dashboard-login-loop.txt` |
| EV-D3-0014 | 2026-12-19 | O | Second fresh Codespace build, after `setup.sh` was changed to stop when the password secret is missing: setup log ends with Rules OK, Sensor is Active and Rules are live, outcome success; 6 failed logins returned 401 and raised level 5 alerts; `scripts/test-rules.sh` replay fired 100100, 100101 and 100102 while both controls stayed at level 0; the stop-on-missing-secret path was not exercised on this build; live attack run was not repeated; the file holds the second run of the two check scripts | `EV-D3-0014-fresh-build-credential-check.txt` |

---

**Final note:** The main outcome of this project was not simply getting Wazuh to generate more alerts. I wanted to understand what the application was recording, identify where the existing monitoring fell short and see whether I could use those logs to detect a sequence of suspicious activities.

The custom rules improved detection within the conditions I tested. They also exposed how much the quality of detection depends on the telemetry an application makes available. There is still work to do, particularly around account identification, payment visibility and detection across changing source addresses.

Those are limitations I can now identify and work towards addressing.