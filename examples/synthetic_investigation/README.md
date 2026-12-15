# Explicit synthetic investigation example

All evidence, publication claims and review judgments here are fabricated. They
exercise engineering behavior, not actual laboratory findings, verified publications,
human approvals or successful remediation.

After installing Cerbi from the repository checkout, run:

```text
python -m cerbi demo --example examples/synthetic_investigation --workspace outputs/demo-workspace --output outputs/demo-handoff
```

Both destinations must be new. The command uses five local source files copied from
the previously reviewed synthetic fixtures. `configuration.json` explicitly selects
their schemas, approves their locations and supplies demonstration criteria/policies.
The example directory is supplied explicitly and is not automatically installed in
the wheel. You may copy the whole directory with the installed application.

`validation-draft.json` and `decision-draft.json` contain explicit **simulated**
judgments and all nested schema fields. Zero-valued content bindings are intentional
draft placeholders; these files are not directly acceptable final reviews. Only the
explicit `demo` runner fills bindings from actual CLI-generated inventories, without
changing those simulated judgments. Normal review commands never rewrite bindings.

The runner records 3 synthetic findings, one accepted synthetic entry per SWOT
quadrant, 3 synthetic conclusions, 2 explicitly ordered actions, and a requested
owner decision. Actual academic readiness remains false. It also executes a
changed-independent-evidence run and rejects an unchanged stale review. The workspace
`reports/demo-execution.json` records commands/exit codes and checks preserved raw
bytes/manifests did not change during replay or reporting. Read the handoff README
and investigation summary for pending work and limitations.

For non-demo investigations, use the file-based human workflow in
`docs/investigation_workflow.md`; do not adapt the demo runner into automated approval.
