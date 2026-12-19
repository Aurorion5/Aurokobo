# M3: Functionality survey (OWASP Juice Shop 20.3.0)

Basis: hands-on browser session on 2026-12-05 with a throwaway account, cross-checked against the access log (EV-P0-0020). Class O unless stated.

| Capability | Result | How checked |
|---|---|---|
| Register | Works; email, password and one security question | Browser; log: POST /api/Users/ 201, POST /api/SecurityAnswers/ 201 |
| Failed login | Returns 401 | Log: POST /rest/user/login 401 (21:27:29, before the account existed) |
| Login | Works | Log: POST /rest/user/login 200 |
| Digital wallet | Exists; starts at 0 | Browser; log: GET /rest/wallet/balance |
| Fund wallet | Works with a made-up card; 0 to 100 | Browser; log: POST /api/Cards/ 201, PUT /rest/wallet/balance 200 |
| Pay by card | Works; wallet unchanged at 100 | Browser; log: POST /rest/basket/6/checkout 200 |
| Pay from wallet | Works; debit equals order total (2.99 + 0.99 = 3.98; 100 to 96.02) | Order confirmation, order e95f-6c1f05d3e57a9537; log: second checkout |
| Send money to another user | Not found in the UI (not confirmed absent) | Browser |
| Change password | Asks for the current password | Browser only |
| Two-factor | Authenticator app (QR code); no SMS | Browser only |
| Forgotten password | Form asks for email, security answer and new password; no phone step seen | Browser only |
| Security question list | Full list not recorded | Not needed: each account has one security question, set at registration |

The wallet purchase above is from the 5 December session. The wallet checkout in the incident report (Slice 4, EV-A-0004, 12 December) is a different order in a different session: total 2.98, balance 100 to 97.02, order e95f-4d41df5f931fefd1.

## What this means for the AuroKobo story
- A balance exists that can be funded and spent, so there is something to drain. Moving money between users was not found, so the takeover runs used spending (checkout), not transferring (EV-A-0003, EV-A-0004, EV-D3-0010, EV-D3-0011).
- Nothing in the app uses a phone number, so the SIM swap stays a scenario assumption (class S).
- The recovery path (security question) was the takeover route in the runs. It was tested in EV-A-0002, EV-D3-0010 and EV-D3-0011.

## What the access log shows
- Records the method, path and status; shows failed logins as 401.
- Does not show request contents (amounts, payment method) and has no consistent account identifier across login, recovery and checkout. An email address appears only in security question lookup URLs. The card and wallet checkouts look identical.
- Shows the client's source address: the Docker gateway for local curl, and the visitor's real public address when reached through the Codespaces URL (two different addresses appeared within one session).