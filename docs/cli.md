# CLI reference — DEV-10

Python 3.12+ and the existing Requests dependency are required. From the checkout:

```text
python -m pip install -e ".[dev]"
python -m cerbi --version
cerbi --help
```

Both entry points call the same argparse interface. Version remains 0.1.0. With
no command Cerbi prints help and returns zero. Commands emit structured JSON to
stdout; anticipated errors emit JSON to stderr. IDs and field order are stable;
acquisition and integrity-check timestamps describe actual operations and vary.
No command implicitly acquires evidence except the explicit synthetic `demo`.

## Command sequence

Use a new workspace directory; paths below are illustrative. For a ready-to-run
example use the `demo` command at the end of this document.

```text
cerbi init --config investigation.json --workspace outputs/investigation
cerbi acquire --workspace outputs/investigation --source E01 E02 E03
cerbi evidence --workspace outputs/investigation
cerbi verify --workspace outputs/investigation --artifact E01-A001 E02-A001 E03-A001
cerbi analyze --workspace outputs/investigation --run run1 --primary E01-A001 --independent E02-A001 --external E03-A001
cerbi replay --workspace outputs/investigation --run run1
cerbi validation prepare --workspace outputs/investigation --run run1 --output outputs/validation-preparation
cerbi validation submit --workspace outputs/investigation --run run1 --submission completed-validation.json
cerbi swot prepare --workspace outputs/investigation --run run1 --output outputs/swot-preparation
cerbi swot evaluate --workspace outputs/investigation --run run1 --submission completed-decision.json
cerbi report --workspace outputs/investigation --run run1 --output outputs/handoff
cerbi status --workspace outputs/investigation
```

Edit JSON copies between preparation and submission. SWOT evaluation is normally
repeated in stages: proposals, classification reviews, conclusions/actions,
priorities, requested owner decision. Use the actual emitted artifact IDs rather
than assuming every acquisition produces A001. Repeated acquisition allocates new
artifact IDs. `replay`, preparation, status and reporting never reacquire sources.

| Command | Required options and behavior |
| --- | --- |
| `init` | `--config FILE --workspace NEWDIR`; validate strict schema 1, pin local source locations relative to the config file, create preservation layout |
| `acquire` | `--workspace DIR --source ID [ID ...]`; selected IDs must be explicitly approved; preserve successes and retain distinct failures |
| `evidence` | `--workspace DIR [--artifact ID ...]`; inspect metadata, discovery issues and integrity |
| `verify` | `--workspace DIR --artifact ID [ID ...]`; reject missing, altered or incomplete artifacts |
| `analyze` | `--workspace DIR --run NEWID --primary ARTIFACT ...`; optional `--independent ... --external ... --publications ...`; all roles must be disjoint |
| `replay` | `--workspace DIR --run ID`; rebuild the original snapshot and compare its fingerprint |
| `validation prepare` | `--workspace DIR --run ID --output NEWDIR [--validation-revision R0001]`; valid empty/cumulative template plus inventory |
| `validation submit` | `--workspace DIR --run ID --submission FILE`; append a revision, retaining prior comparisons and decisions unchanged |
| `swot prepare` | `--workspace DIR --run ID --output NEWDIR [--validation-revision R0001]`; decision template, proposal/entry/recommendation/priority bindings |
| `swot evaluate` | `--workspace DIR --run ID --submission FILE [--validation-revision R0001]`; append evaluated decision revision |
| `report` | `--workspace DIR --output NEWDIR [--run ID] [--validation-revision R0001] [--detailed]`; partial investigations are valid reports |
| `status` | `--workspace DIR`; lifecycle, revision IDs, next step; does not certify integrity or academic completion |
| `demo` | `--example DIR --workspace NEWDIR --output NEWDIR`; local synthetic example only, multiple fresh CLI processes |

Run and investigation IDs start with a letter, contain only letters, digits,
underscore, dot or hyphen, and are limited to 50 characters. Portable device
names are forbidden. Each run creates `<run>-auth` and/or `<run>-control` namespaces.

Global options must precede the command: `--debug` exposes anticipated error
tracebacks for local troubleshooting; `--max-review-bytes N` lowers the review
input limit from 8 MiB (range 1..8388608). Internal revision reload retains the
fixed 8 MiB bound. Configuration input is bounded to 2 MiB. Help is available on
every command and nested action.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Operation completed, including pending reviews, partial row diagnostics or academically incomplete reports |
| 2 | Invalid CLI arguments or portable identifier syntax |
| 3 | Invalid configuration/document/selection or source approval missing |
| 4 | Invalid/incomplete workspace, unsafe workspace path, missing run/revision or filesystem access problem |
| 5 | One or more acquisition failures; successful artifacts remain available |
| 6 | Preservation failure or unattempted preservation; takes precedence over acquisition failure |
| 7 | Integrity or preserved-evidence discovery failure |
| 8 | Artifact-level normalization failure, insufficient/failed analytics across all configured families, or demonstration failure |
| 9 | Invalid/unsupported human submission, stale binding/snapshot, source mismatch or altered review history |
| 10 | Report/preparation output collision or publication failure |
| 11 | Resource limit exceeded |

`analyze` can save a reproducible partial run while returning 8. Inspect its JSON
normalization results. An absence of matched authentication rules is not itself
an error when rule-eligible input exists. Unknown configuration states remain
observations requiring investigation; they do not become confirmed absence of
controls. Unexpected programming exceptions propagate rather than appearing as
successful investigation outcomes. Stale reviews never rewrite themselves.

## Complete synthetic demonstration

From a checkout after installing Cerbi, this is the shortest supported sequence:

```text
python -m cerbi demo --example examples/synthetic_investigation --workspace outputs/demo-workspace --output outputs/demo-handoff
```

Choose fresh destination names on each repeat. The runner reads the explicit
synthetic JSON decisions in the example directory and fills only context bindings
from actual inventories. It never supplies real human judgments. It executes
init, acquire, evidence, verify, analyze, replay, validation prepare/submit, SWOT
prepare and five evaluations, a changed-context stale-review rejection, status,
and report through separate subprocesses. Inspect `reports/demo-execution.json`
inside the workspace for exact commands/exit codes. No pytest import or test
fixture installation is required at runtime.
