# Respond, Recover and Govern (proposed, not tested)

Class T (theoretical) unless marked. Nothing in this file was carried out in the lab. The lab proves detection only (see the report, sections 3 and 4).

## 1. Assumptions (S)

- AuroKobo is a fictional Nigerian payment company. I have not decided its licence category. The regulator duties in section 6 are only the ones I could confirm in published sources, and the licence category decides which apply.
- People (fictional): a SOC analyst (me), an incident lead, a customer support lead, a compliance officer, an engineer on call.
- A SIM swap is assumed, so a one-time code sent by SMS cannot be trusted as proof of identity.

## 2. Severity from alert level (my choice, not a standard)

| Wazuh level | Alerts | Meaning here | Action |
|---|---|---|---|
| 5 | 31101 | One rejected request | Counted. No action alone. |
| 10 | 100100 | Password reset completed through the recovery flow | Analyst checks within the shift whether the customer asked for it. |
| 12 | 100101, 100102 | Login after repeated failures, or money moving after a reset | Incident lead told at once. The steps in section 3 start. |

## 3. What to do for each alert

### 100100: password reset completed

- Check: did the customer ask for it? Contact them on a channel that is not the phone number, because of the SIM swap assumption.
- Check: were there rejected requests (31101) from the same source address in the last 15 minutes?
- Do: if the customer did not ask for it, treat it as a takeover and follow the 100102 steps.

### 100101: successful login after repeated failed requests

- Check: is there a 100100 from the same source just before it?
- Do: end the session and make the customer prove who they are again before the account is used.

### 100102: checkout or wallet top-up after a reset

- Do: hold outgoing payments for the account and freeze the wallet while identity is checked.
- Do: call the customer on another channel.
- Do: keep the order numbers and the log lines (section 4).

## 4. Preserve evidence

- Copy the access log lines and the Wazuh alerts for the window and record their sha256, as this project already does.
- Build the timeline with the report generator.

## 5. Recover

- Give access back only after identity is verified by something other than the SIM or a security question alone.
- Reverse or refund affected transactions according to policy.
- Sign out all sessions and change the recovery answer.
- Watch the account closely for a set period (30 days is my number; policy would set it).

## 6. Notification (from secondary sources: verify against the texts before relying on it)

- NDPA 2023, section 40: a processor tells the controller. The controller tells the Nigeria Data Protection Commission within 72 hours of becoming aware of a breach likely to risk people's rights and freedoms, and tells affected people immediately if the risk is high. My sources disagree on whether this covers every controller or only those "of major importance".
- CBN: the 2018 framework for deposit money banks and payment service providers, section 5.6, says to report all cyber incidents, successful or not, within 24 hours of detection. Its own appendix template says the first six hours. A 2024 framework exists for deposit money banks and payment service banks. I could not confirm which applies to which licence, so I would plan to the shorter time.
- Does an account takeover count as a personal data breach? It involves unauthorised access to a customer's account data, so it probably does. That is for the compliance officer to decide, not the analyst.
- The 48-hour rule in the NCC Internet Code of Practice 2026 is for internet access providers and does not apply here.

## 7. Protect: changes that would have stopped or slowed this

- Tell the customer on every password reset, by a channel other than SMS.
- Do not allow a reset with a security question alone.
- Hold the first wallet payment after a reset for a short time, or ask for re-verification.
- Put the account identifier in the access log so a failed login can be tied to an account.
- Add a rule for the security question lookup (still level 0, EV-D3-0008).

## 8. NIST CSF 2.0 mapping

| Category | Where in this file |
|---|---|
| GV.OC Organizational Context | Section 6 (legal and regulatory context) |
| GV.RR Roles, Responsibilities, and Authorities | Section 1 |
| GV.PO Policy | Sections 2 and 6 |
| PR.AA Identity Management, Authentication, and Access Control | Section 7 |
| RS.MA Incident Management | Section 3 |
| RS.AN Incident Analysis | Section 4 |
| RS.CO Incident Response Reporting and Communication | Section 6 |
| RS.MI Incident Mitigation | Section 3 (the Do steps) |
| RC.RP Incident Recovery Plan Execution | Section 5 |
| RC.CO Incident Recovery Communication | Sections 5 and 6 |
| ID.IM Improvement | Section 7 and the report's limits section |