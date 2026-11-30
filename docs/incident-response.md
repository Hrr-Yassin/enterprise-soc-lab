# Incident management and response

`scripts/socctl.py` turns level 8+ alerts and intelligence matches into incidents. It groups open cases by detection, endpoint and primary entity, and links TI enrichment to the original alert. Classification combines detection severity, asset criticality, and a simulated-exercise label. Timelines record assignment, correlated alerts, notes, actions, and closure.

| Role | Case and response access |
| --- | --- |
| L1 analyst | Read alerts and cases, triage, and add notes |
| L2 analyst | Investigate, assign and update cases, and request response |
| Incident responder | Approve scoped requests, execute and verify response, roll back, and close cases |
| Auditor | Read-only review, including the audit trail |
| Administrator | Full lab access |

An operator requests a playbook action for an endpoint and target. A different operator approves it. The CLI checks the separate approval record against the request scope before it calls the Wazuh active-response API. The incident responder records the endpoint's execution result, reverses containment, verifies the release, and closes the resolved case. Older pending approvals without endpoint and target fields require a new request. [Playbooks](../config/soar/playbooks.json) · [Permissions probes](../scripts/rbac.py)

The retained Linux exercise demonstrated SSH containment, verified rollback, and closure. A second exercise on the running lab used an existing simulated case. It rejected execution before approval and approval by L2, checked a separate request-scoped approval from the responder, and collected read-only endpoint evidence. The local audit chain verified across 122 entries. The Windows response executor is absent. [Acceptance record](../PROGRESS.md)

The CLI implements the approval workflow and records denials. A user with direct responder or administrator rights also has backend privileges, so the CLI workflow assumes trusted operators and controlled access to the APIs. Keep the private audit ledger and sensitive evidence outside repository history.
