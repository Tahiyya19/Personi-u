# Tamper test results (G6)

- altered bundles tried: 35; rejected: 35 (**detection rate 100%**)
- untouched bundles tried: 3; wrongly rejected: 0
- time-stamp downgrade to 'pending': 1 case(s); flagged with a warning: 1 (a warning, not a failure, because 'pending' is a legitimate state)

| Test | Outcome |
|---|---|
| untouched bundle verifies | accepted |
| untouched bundle verifies | accepted |
| untouched bundle verifies | accepted |
| flip one byte (first) in files/analysis.json | rejected |
| flip one byte (middle) in files/analysis.json | rejected |
| flip one byte (last) in files/analysis.json | rejected |
| delete files/analysis.json | rejected |
| flip one byte (first) in files/enrolment_manifest.json | rejected |
| flip one byte (middle) in files/enrolment_manifest.json | rejected |
| flip one byte (last) in files/enrolment_manifest.json | rejected |
| delete files/enrolment_manifest.json | rejected |
| flip one byte (first) in files/signed_score.json | rejected |
| flip one byte (middle) in files/signed_score.json | rejected |
| flip one byte (last) in files/signed_score.json | rejected |
| delete files/signed_score.json | rejected |
| flip one byte (first) in files/suspect_original.jpg | rejected |
| flip one byte (middle) in files/suspect_original.jpg | rejected |
| flip one byte (last) in files/suspect_original.jpg | rejected |
| delete files/suspect_original.jpg | rejected |
| flip one byte (first) in log.jsonl | rejected |
| flip one byte (middle) in log.jsonl | rejected |
| flip one byte (last) in log.jsonl | rejected |
| delete log.jsonl | rejected |
| swap content of files/analysis.json and files/enrolment_manifest.json | rejected |
| add an unlisted file | rejected |
| remove log entry 0 | rejected |
| remove log entry 1 | rejected |
| remove log entry 2 | rejected |
| remove log entry 3 | rejected |
| remove log entry 4 | rejected |
| edit log entry 0 | rejected |
| edit manifest field (case_id) | rejected |
| corrupt signature | rejected |
| re-sign manifest with attacker key | rejected |
| forge: edit manifest and re-sign with attacker key | rejected |
| change the time in the time-stamp | rejected |
| swap in another bundle's time-stamp | rejected |
| remove the time-stamp | rejected |
| downgrade time-stamp to 'pending' | warned |

Run with the simulated time-stamp authority. Real RFC 3161 tokens are checked for status and binding to the manifest hash; the certificate chain is checked only when openssl and the authority's certificates are supplied.