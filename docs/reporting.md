# Reporting and handoff — DEV-10

`cerbi report --workspace DIR --run ID --output NEWDIR` creates a complete report-only
handoff. Omit `--run` for a configured/acquired but not analyzed investigation.
Select `--validation-revision R0001` to report historical validation and its latest
associated decision submission. A corrupt selected artifact prevents replay; a
workspace-level report without `--run` can still show inventory integrity failures.

| File | Audience and contents |
| --- | --- |
| `README.md` | Member 2 → Member 3 reading order and limitations |
| `investigation-summary.md` | Identity, question, scope, evidence/integrity, processing, observations, validation, SWOT, actions, readiness and limitations |
| `investigation-results.json` | Versioned controlled reporting view, exact run/selection/revision references, existing domain outputs; **not** a reconstruction snapshot |
| `evidence-register.json`, `.csv` | Source versus artifact IDs, provenance, origin, publisher/dates, collection/preservation times, size/hash/integrity, limitations and retained failure rows |
| `observations.csv` | Evidence, asset, observation, source, time, namespaced observation ID, category, service, rule/criterion versions, normalized-record references, status/confidence/limits |
| `validation-report.md`, `validation-results.json` | Comparison methods/outcomes/time deltas, decisions/history/effective IDs, discrepancies, actual findings and pending/rejected/inconclusive work |
| `swot-report.md` | Accepted entries, separate proposals/review history, publication review, missing evidence and quadrant shortfalls |
| `recommendations.md` | Human conclusions, reviewed ordered actions, separate drafts, owner/date/metric/target/method/prerequisites, expected benefit and requested owner decision |
| `academic-readiness.json` | Unmodified conservative DEV-08/09 counts/Boolean plus operator gap-documentation presentation |
| `complete.json` | Package file list, written only after other staged files succeed |

The source location/actual retrieval location follows privacy controls; unknown
metadata is null/blank, never invented. A registered but unacquired source has no
artifact identity. Failure rows preserve error category/stage/date/detail; discovery
issues also remain in consolidated JSON. Observation timestamps that are unknown
remain unknown. Authentication and configuration IDs retain their run and category
namespaces. Pending observations are not called validated findings.

The consolidated report renders existing facts and human-authored statements as
tables and labeled detail lists. It does not generate substantive new conclusions.
Evidence references connect summaries to their origin. Large contexts produce long
reports; the separate reports and CSV tables support focused review without copying
full normalized ledgers into every section. No PDF/DOCX/PPTX is generated.

## Readiness and incomplete investigations

Processing success and academic completion are separate. Synthetic/simulated entries
are labeled and excluded from actual completion counts. The report preserves the
DEV-09 Boolean requiring its conservative actual validation, quadrant, conclusion,
prioritized-action and owner-request conditions.

For each quadrant it additionally reports `target_achieved`,
`target_unmet_explanation_supplied`, or `target_unmet_explanation_missing`. The
explanation is explicit configuration text, not invented missing factors. Nonblank
text is only evidence that an explanation was supplied; its adequacy remains for
human assessment. The professor may accept honestly documented gaps, but Cerbi
cannot determine that academic acceptance. No Boolean is silently relaxed.

## Privacy policy

Default academic reports omit raw authentication messages, configuration context,
preserved filesystem paths, structured usernames and source addresses. Source
locations become `[private location]` unless they are sanitized HTTP(S) URLs.
Absolute path patterns and obvious credential assignments are redacted in strings;
URL user information, query strings and fragments are removed. `--detailed` includes
structured usernames and source addresses for an explicitly requested local review;
it does not include raw messages, private paths or URL query secrets.

Evidence IDs, asset IDs, timestamps, relevant control values, reviewer identities,
reviewer prose, external claims and publication references remain visible. Sensitive
information can appear in arbitrary prose, filenames or URL paths beyond automatic
pattern recognition. Review the package before sharing. These controls are not
comprehensive anonymization or a credential scanner. Original evidence and canonical
review inputs are not altered by presentation filtering.

CLI analytical/preparation inventories are intended for local review and retain
structured comparison identities; they are not automatically safe academic handoffs.
Workspace configuration, saved submissions and `demo-execution.json` are private
operational records, not report privacy outputs. Protect the workspace accordingly.

CSV values beginning with formula introducers (`=`, `+`, `-`, `@`, including after
leading whitespace) or leading tab/newline receive an apostrophe prefix. JSON retains
canonical scalar values subject to the stated privacy policy. Lists serialize as
JSON within CSV cells; csv quoting handles commas/newlines. Inspect large evidence
reference lists using the JSON exports.

## Output safety and recovery

Outputs require an explicit **new** directory. Within a workspace, only destinations
under `reports/` are permitted. Evidence/state directories and workspace ancestors
cannot be report destinations. Traversal, device names, alternate streams and
filesystem redirections are rejected; generated names are fixed safe basenames.
There is no force/overwrite flag. Human submissions, prior reports and raw evidence
are never overwritten by ordinary reporting/preparation commands.

Staged writes flush generated files and publish a complete directory. This is a
single-writer design, not a transactional database, an authenticated audit system,
or a guarantee against malicious filesystem races/power loss. Failed staging remains
explicitly marked incomplete for inspection; use a new destination after resolving
the problem. Published packages contain only listed report files, never automatic
raw evidence copies. An intact workspace is the resumable artifact; a handoff report
alone is not sufficient for replay. Raw evidence transfer requires separate human
control and authorization.
