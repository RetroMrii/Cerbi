
# Cerbi

Evidence-Driven Security Analytics and Decision Support Framework.

Cerbi is a defensive cybersecurity analytics framework
designed to transform heterogeneous security evidence into
traceable, reproducible, and reviewable security findings.

## Development Status

v0.1.0 — DEV-10 implementation: approved evidence acquisition, preservation and
integrity checks, normalization, authentication/configuration analytics, explicit
human validation, SWOT decision support, and Markdown/JSON/CSV reporting through
the CLI. Laboratory integration and release/platform certification remain future
work. Synthetic demonstrations are not actual academic findings.

## Initial Investigation Domain

Linux authentication security.

## Architecture

Modular Python monolith with deterministic analytics,
evidence provenance, human validation, and independent
decision-support capabilities.

## Requirements

- Python 3.12+
- Git

## Development Setup

    python -m pip install -e ".[dev]"

## Usage

    cerbi --help

From a repository checkout with the package installed, run the complete synthetic
example (both destination directories must be new):

    python -m cerbi demo --example examples/synthetic_investigation --workspace outputs/demo-workspace --output outputs/demo-handoff

This uses local synthetic files and explicitly simulated reviews. It makes no
external downloads or laboratory changes. Read `outputs/demo-handoff/README.md`
and `investigation-summary.md`. The workspace's `reports/demo-execution.json`
records the actual subprocess commands, evidence IDs, reviews and stale-review
rejection. Example inputs are distributed in the repository, not the wheel;
installed users must supply the complete example directory explicitly.

For a real authorized investigation, use an explicitly reviewed configuration and
human-authored JSON review documents. No production policy or human approval is
inferred. Start with [the operator workflow](docs/investigation_workflow.md),
[CLI reference](docs/cli.md), and [reporting/privacy guide](docs/reporting.md).

## Testing

    python -m pytest
