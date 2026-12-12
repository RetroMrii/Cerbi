
# Cerbi

Evidence-Driven Security Analytics and Decision Support Framework.

Cerbi is a defensive cybersecurity analytics framework
designed to transform heterogeneous security evidence into
traceable, reproducible, and reviewable security findings.

## Development Status

Early development — v0.1.0.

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

## Testing

    python -m pytest
