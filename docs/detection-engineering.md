# Detection engineering

Detections are code. Each one is a YAML file in [`detections/catalog/<platform>/`](../detections/catalog) with its objective, telemetry, Wazuh rule XML, severity, ATT&CK mapping (or a written reason for none), positive and negative validation, evidence patterns, false positives and analyst response. Shared rules (threat intelligence, network visibility, platform events, legacy regression fixtures) live in [`detections/support/`](../detections/support).

## Workflow

```bash
python -B scripts/detections.py validate          # schema, IDs, semver, severity vs level, ATT&CK, parents, duplicates
python -B scripts/detections.py build --deploy    # compile detections/rules.xml, analysisd -t, hot reload, rollback on error
python -B scripts/detections.py capture ARCHIVE --run RUN            # Linux, app and sensor corpora from a run
python -B scripts/windows_corpus.py build RUN ...                    # private Windows candidates as original event XML
python -B scripts/detections.py replay --isolated  # every corpus through analysisd in a disposable manager
```

Add the rule and its metadata to the catalog. Include one reviewed telemetry sample that fires the target rule and a comparable control that leaves it absent. CI repeats the static checks, the sensor signature harness and the isolated native replay.

## Static checks

`validate` fails on: missing fields, an ID that does not match its file name, non-semantic versions, a level outside its severity band (low 3-6, medium 7-9, high 10-12, critical 13-15), ATT&CK IDs absent from [`attack-techniques.json`](../detections/attack-techniques.json) or different between metadata and XML, an unmapped detection without a note, `if_sid` or `if_matched_sid` parents that are neither custom nor stock (checked against the indexed 4.14.10 ruleset), two rules with the same logic, a rule ID outside the custom range or reused, `&` in rule XML (Wazuh does not decode entities), OS_Regex fields that use PCRE syntax, and a production detection without a positive and a control corpus. `build` orders rules so every custom parent precedes its children, and `build --check` fails CI when `detections/rules.xml` is stale.

## Evidence standard

A detection passes a campaign only with an indexed target alert attributed to the positive action through run-specific evidence patterns, a negative control that the manager received (telemetry or exercise ledger), no target alert attributed to the control, and no unattributed target alert in the run window. Declared overlaps (N03 also fires on N07's sweep) are the only exception and are listed in the catalog.

| Validation method | Meaning |
| --- | --- |
| native | Real activity on a lab endpoint, collected by its agent |
| native-sensor | Real traffic between lab VMs, observed by the bridge sensor |
| fixture (legacy) | D02 and D06 event-shaped fixtures, kept as regression replays only |

## Replay

Logtest cannot replay Windows events: agents send the original event XML on the eventchannel queue and the manager converts it, while Logtest takes the local-file path. `replay --isolated` starts a network-less manager from the pinned image with the compiled rules, injects each corpus event into analysisd's queue with its original queue type (Windows events as `{"Message", "Event"}` on the eventchannel queue) under a separate synthetic agent per case, and reads the alerts and manager archive. A case passes only when the archive contains exactly the events submitted for that case and its target rule behaves as expected. Frequency rules correlate per agent, so cases stay isolated. The 39 corpora produce 78 cases. FIM detections L03 and A06 use the integrity protocol and have native campaign evidence.

Windows and sensor samples use example identifiers and addresses for publication. Keep captures under private storage until they have been reviewed for sensitive fields. The quick Logtest mode provides interactive rule feedback. CI uses isolated replay for receipt-backed verdicts.

## Lessons recorded by native validation

- A second `<ruleset>` block in `ossec.conf` replaced the stock list declarations and silently disabled 690 rules (8,503 to 7,813). Lists are now declared in the main block, and configuration changes are rolled back if the enabled-rule count drops.
- Stock children claim events before custom siblings (92300 for Run keys, 92057 for encoded PowerShell, 86602-86604 for Suricata DNS, HTTP and TLS), so custom rules attach to those parents too.
- Fixture-validated Windows rules missed native data because eventchannel fields keep doubled backslashes.
