# AuroKobo

**An end-to-end investigation of a simulated account takeover on a fictional Nigerian mobile-money app.**

AuroKobo follows one incident through every stage: building the target, attacking it, detecting the attack in Wazuh, investigating it, and reporting the findings against NIST CSF 2.0.

The scenario starts after a simulated SIM-swap account takeover. The SIM swap is an assumed starting condition. No real person, phone number, bank or company is involved. Everything else is done in a private lab. The project grew out of my Wazuh SOC lab.

## Stages and status

| Stage | Output | Status |
|---|---|---|
| Environment | Wazuh and OWASP Juice Shop lab, rebuilt from this repo | Working |
| Build and assess | Weakness findings, with evidence | Started |
| Attack | Account takeover run, mapped to MITRE ATT&CK | Planned |
| Detect | Wazuh detection rule, kept in this repo | Planned |
| Respond | Incident timeline and root cause | Planned |
| Govern | Findings mapped to NIST CSF 2.0, with recommendations | Planned |
| Report | Interactive timeline of the whole incident | Planned |

Juice Shop starts automatically with the rest of the lab on a fresh build (EV-P0-0019). I update this table as each stage is finished and its evidence is committed.

## Evidence and method

Claims point to a file in `evidence/`, or say plainly when they rest only on my own observation in the browser. Each file has an ID such as `EV-P0-0014` and is listed in `evidence/EVIDENCE-REGISTER.csv`. Each ID carries a class:

- **O** Observed: run and seen in the lab.
- **S** Scenario: an assumption the story depends on.
- **I** Illustrative: an example, not a measurement.
- **T** Theoretical: reasoning or maths, not tested here.

Failed tests are kept in the evidence. Raw logs carry a SHA-256 fingerprint. Logs that contain personal details, such as my public IP address, are sanitised before commit, and the fingerprint of the original is recorded.

## Tools

Wazuh 4.14.7, OWASP Juice Shop 20.3.0, Docker Compose and GitHub Codespaces. Planned: Burp Suite Community, MITRE ATT&CK and NIST CSF 2.0.

## Safety

Juice Shop is deliberately vulnerable. Run it only in a private lab, and never make its Codespaces port public. The Wazuh admin password comes from a Codespaces secret and is not stored in the repo's scripts or config files.