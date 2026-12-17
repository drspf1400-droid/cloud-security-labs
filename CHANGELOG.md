# Changelog

All notable changes to this project are documented here.

## [1.2.2] - 2026-12-17

### Added
- MIT `LICENSE` (Copyright (c) 2026 Sanaz Pashmforoush)
- `CITATION.cff` (CFF 1.2.0) with author ORCID iD
- Zenodo archiving and DOI: `10.5281/zenodo.25272054` (concept DOI: `10.5281/zenodo.25272053`)
- DOI badge and citation section in `README.md`
- Reproducible paper experiment package (`experiments/`) covering guard-kill,
  outcome, tamper, fault-injection, quorum, CTMC, trace-replay, and
  traceability analyses
- `formal/FailClosedRemediation.tla` and `.cfg` with an exhaustive Python BFS
  checker: 13 phases, 19 action labels, 48 initial states, 4,648 distinct
  states, 8,868 transitions, and 7/7 invariants
- Pure-Python CTMC quorum and rollback solvers with closed-form and seeded
  Monte Carlo validation (default seed `20261216`)
- LaTeX table and macro generator with 15 tables and 150 macros
- Split deterministic macros into hash-pinned `numbers_frozen.tex` and
  environment-dependent macros into `numbers_env.tex`; CI verifies the frozen
  SHA-256 on Python 3.12 and 3.13
- Linux `Manuscript Artifacts` workflow matrix for Python 3.12 and 3.13,
  pinned dependencies, artifact upload, and hard experiment-failure gates
- Tracked manuscript LaTeX text outputs under `artifacts/paper/latex/`
- Draft v1.2.2 release notes for the Zenodo record

### Changed
- SSH remediation now writes atomically: a pre-commit failure leaves the
  target byte-identical, and successful replacement preserves the original
  file mode
- Post-write verification failures restore the exact pre-remediation bytes;
  an unverifiable restoration records a critical `rollback_failed` state
- Failure containment (formal invariant S4) is enforced unconditionally for
  pre-commit, verification, and rollback paths
- Approval role assignment uses augmenting-path matching so distinct role
  holders are resolved deterministically
- Test baseline is 373 tests on Linux CI (371 passed + 2 platform skips on
  Windows)
- Documentation, portfolio claims, citation metadata, and test counts are
  aligned with v1.2.2
- Concept DOI `10.5281/zenodo.25272053` is the canonical in-repo identifier;
  v1.2.1 is recorded as metadata-only and not citable as the research artifact

### Fixed
- Windows/POSIX test portability: the Bash demo and POSIX file-mode test are
  now explicit platform skips instead of failures
- Stale pre-v1.2.1 test counts and release claims in current documentation

## [1.2.1] - 2026-12-16

Metadata-only release superseded by v1.2.2; do not cite as the research
artifact.

### Added
- MIT `LICENSE` (Copyright (c) 2026 Sanaz Pashmforoush)
- `CITATION.cff` (CFF 1.2.0) with author ORCID iD
- DOI badge and citation section in `README.md`

## [1.2.0-rc1] - 2026-10-05

### Added
- End-to-end Security Assurance MVP orchestrator
- Context-aware prioritization and Policy-as-Code guardrails
- Human review and controlled remediation workflow
- Remediation verification and execution evidence
- JSON and HTML Security Assurance reports
- Environment-specific security gates
- Signed policy manifests and trusted signer registry
- Role-aware multi-approver authorization
- Approval freshness, action scope, and replay protection
- Approval usage ledger with integrity pinning
- One-command safe MVP demo
- Automated MVP integration tests
- Makefile commands for test, demo, and validation

### Security
- Remediation remains disabled by default
- Production remediation is currently dry-run only
- Production security gates fail closed on unsafe assessments
- Human approval is required before supported remediation actions
- Approval trust and replay protections are enforced for sensitive policy rotation workflows

### Documentation
- Repositioned the repository around Human-Controlled Security Assurance
- Added MVP architecture, safety model, quick start, output artifacts, and CI documentation

### Removed
- Removed unused modules/ssh_checke.sh
- Removed tracked project.tar.gz repository snapshot containing Git metadata

### Validation
- 333 tests passing
- Docker Build Check passing
- Security Checker Test passing
- Security Assurance Gate passing

## Earlier Milestones

- v15 - Structured findings and security-assessment evolution
- v14.3 - Earlier Linux Security Checker milestone
- v0.4-risk-assessment - Early risk-assessment milestone
