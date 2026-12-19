# AuroKobo

**An end-to-end investigation of a simulated account takeover in a fictional Nigerian mobile-money application.**

AuroKobo is a hands-on security investigation that follows an account takeover from the initial scenario through attack simulation, detection, investigation and reporting.

The project uses OWASP Juice Shop as the application under investigation and Wazuh for security monitoring and detection. It also brings in MITRE ATT&CK and NIST CSF 2.0 to give the investigation a wider security and governance context.

The scenario begins with an assumed SIM-swap incident that leads to an account takeover. This is a simulated starting condition, not something reproduced in Juice Shop, since the application does not have a phone or SMS authentication flow. Everything else takes place within my own private lab. No real accounts, customers, phone numbers, financial institutions or companies are involved.

AuroKobo also grew out of my earlier Wazuh SOC lab.

## Findings

My first four runs exposed a gap in the detection process. Wazuh recorded the failed login attempts as generic level 5 alerts, but the password reset, the successful login and the checkout raised no alerts at all. These observations are documented in EV-A-0001 to EV-A-0004 and EV-D3-0008.

I worked on three custom detection rules to address this.

On the full run, the password reset generated a level 10 alert, while the subsequent login and checkout each generated a level 12 alert. All three alerts appeared approximately two seconds after their respective requests (EV-D3-0011).

The rules are:

| Rule ID | Alert level | Detection |
|---|---:|---|
| 100100 | 10 | Successful password reset through the account recovery flow |
| 100101 | 12 | Successful login following repeated failed requests from the same source |
| 100102 | 12 | Checkout or wallet top-up shortly after a password reset from the same source |

These results show that the custom rules can identify the selected sequence of activities in the lab. They do not establish that the same rules will detect every account takeover scenario.

## Project files

The main investigation materials are available in the following locations:

- **Incident report:** `report/AUROKOBO-INCIDENT-REPORT.md`
- **Interactive investigation timeline:** `report/timeline.html` (download and open in a browser).
- **Proposed response, recovery and governance playbook (not tested):** `docs/respond-and-govern.md`
- **Custom Wazuh detection rules:** `overrides/local_rules.xml`
- **Evidence register:** `evidence/EVIDENCE-REGISTER.csv`

## Project stages

| Stage | What I worked on | Status |
|---|---|---|
| Environment setup | Wazuh and OWASP Juice Shop lab, including log integration and automatic installation of custom rules when rebuilt from this repository (EV-P0-0019, EV-D3-0006, EV-D3-0012, EV-D3-0014). | Completed |
| Build and assess | Reviewed the application's main functions in a limited survey and documented the findings in `docs/M3-functionality-survey.md`. | Completed (limited survey) |
| Attack simulation | Ran six tests covering individual stages and the full simulated sequence, and mapped the relevant activities to MITRE ATT&CK. | Completed |
| Detection | Developed three custom Wazuh rules, tested them and ran them against the full scenario. | Completed |
| Investigation and reporting | Documented the incident and created an interactive timeline covering all six runs. | Completed |
| Respond, Recover and Govern | Wrote a proposed response and recovery playbook and governance notes. | Written as a proposal (theoretical, not tested) |

## Limitations and things I could not establish

There are some important limitations to the results.

- Juice Shop's access log has no consistent account identifier across login, recovery and checkout. An email address appears only in security question lookup URLs. The detection rules therefore rely on source addresses and the sequence of events, rather than identifying the account involved.
- The logs do not distinguish between a checkout paid for with a card and one paid for from a wallet.
- I did not test what happens when an attacker changes their source address between the different stages of the scenario.
- Rule 100101 can count rejected requests other than failed password attempts, including incorrect security answers. I have not established the minimum number of failures needed to trigger it. In the full run it also counted failures from the earlier run, so that run does not settle the question.
- Each scenario was run once in a small lab environment. The results demonstrate the behaviour of the rules under these conditions, not their detection accuracy against real-world attacks.
- The Respond, Recover and Govern materials remain theoretical. The notification obligations discussed in them were drawn from secondary sources and still need to be checked against the relevant legal texts.
- I encountered a login loop when accessing the Wazuh dashboard through Codespaces port forwarding (EV-D3-0013). I could not establish its cause. For this investigation, I examined the manager's alert files directly instead of relying on the dashboard.

These limitations matter because a detection rule working in a controlled environment is not the same as proving that it will work reliably in production. I have kept that distinction throughout the project.

## Evidence and methodology

I have tried to make the investigation traceable rather than ask anyone to take my findings at face value.

Where a claim is supported by a file, the corresponding evidence is referenced. Where something comes from my own observation in the browser, I identify it as such.

Evidence files use individual IDs, for example `EV-P0-0014`, which are recorded in `evidence/EVIDENCE-REGISTER.csv`.

I use four evidence classifications:

- **O – Observed:** Something I executed and observed in the lab.
- **S – Scenario:** An assumption used to construct the investigation.
- **I – Illustrative:** An example provided for explanation, not a measured result.
- **T – Theoretical:** Reasoning, calculations or recommendations that have not been tested.

Failed tests and unsuccessful attempts are also retained. I do not want the evidence to show only the parts that worked.

Logs containing personal information, including my public IP address, are sanitised before they are committed to the repository. The original, unsanitised versions are never committed.

## Run it yourself

You can rebuild the lab from this repository using GitHub Codespaces.

1. Add a Codespaces secret named `WAZUH_ADMIN_PASSWORD`. The password should contain only letters, numbers, periods (`.`) and hyphens (`-`). Make sure the repository is allowed to access the secret. Setup stops with an error if the secret is missing or uses other characters.
2. Create a Codespace from this repository. The setup process builds the lab, connects the Juice Shop logs to Wazuh and installs the custom detection rules. Allow it to finish before proceeding.
3. Wait about a minute after setup finishes. Then run `bash scripts/check-telemetry.sh`, which sends six failed logins to Juice Shop as a test and shows the alerts Wazuh raised, and `bash scripts/test-rules.sh`, which replays real log lines through the custom rules.
4. `PERSISTENCE.md` explains the one secret the setup needs and how the archives shipper behaves after a Codespace is paused or resumed.

## Tools and frameworks

The project uses:

* Wazuh 4.14.7 for security monitoring and detection.
* OWASP Juice Shop 20.3.0 as the fictional mobile-money application's vulnerable test environment.
* Docker Compose to manage the lab services.
* GitHub Codespaces as the development and testing environment.
* Python 3 for generating investigation reports and supporting documents.

The investigation also draws on MITRE ATT&CK for attack mapping and NIST CSF 2.0 for the wider security and governance context.

## Safety

OWASP Juice Shop is deliberately vulnerable. This is intentional for the purpose of the investigation, but it also means the application should only be run inside a private lab environment.

Do not make the Juice Shop Codespaces port public. Keep the environment private and use it only for authorised testing.

The Wazuh administrator password is supplied through a GitHub Codespaces secret. It is not stored in the repository's scripts or configuration files.

## Licence

My original work in this repository, including the scripts, detection rules, reports, documents and evidence, is licensed under the MIT Licence. See `LICENSE` for the full terms.

There is one exception: `overrides/docker-compose.override.yml` carries a Wazuh copyright and licensing notice and remains subject to that notice (GPLv2).

Wazuh and OWASP Juice Shop are separate projects. They keep their own licences and are not part of this repository.