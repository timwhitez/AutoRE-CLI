# Changelog

All notable changes to the public AutoRE-CLI distribution are recorded here.

## [Unreleased]

## [0.1.16] - 2026-12-11

- Ship five rebuilt platform binaries and the matching 0.1.16 Skill.
- Add hash-pinned, read-only batch queries for multiple selectors on one input.
- Improve function and call recovery on stripped images, Go return analysis, and parameter counts for selected x86-64 glibc indirect function resolvers.
- Include the Skill fix for cancellation during controlled subprocess startup or polling.
- See the [release notes](release-notes/v0.1.16.md) for provenance and platform coverage.

## [0.1.15] - 2026-11-29

- Fix bare batch-manifest paths, exact JSON integer handling, hyphen-prefixed inputs in function continuations and zero-length function pages.
- Align command help and machine-readable descriptions with the four commands’ supported output options.
- Rebuild all five CLI binaries with the paired 0.1.15 Skill. See the [release notes](release-notes/v0.1.15.md) for build provenance and platform coverage.

## [0.1.14] - 2026-11-12

- Rebuild the five supported platform binaries from the current source release and ship the matching 0.1.14 Agent Skill.
- Add bounded embedded-header inspection and explicit, single-layer gzip extraction; recovered bytes are never executed.
- Preserve control-flow edges and block coverage in HLIL, and correct signature-derived ABI parameter hints.
- Keep function pagination stable across discovery-budget increases and reject non-regular batch inputs promptly.
- Include the optional ELF x86-64 register-provenance surface with its explicit static-evidence limits.
- Upgrade iced-x86 to 1.22.0 and include native Windows artifact/stack handling fixes.
- Synchronize the Skill request-identity contract with the released CLI, retain strict continuation admission, and preserve installer/checksum safety fixes.
- See [release notes](release-notes/v0.1.14.md) for provenance and validation limits.

## [0.1.11] - 2026-10-11

- Add parser-derived `describe --format json` command metadata and opt-in
  bounded `--diagnostic-format json` errors in the CLI.
- Add opt-in `kinds-v1` result roots for eight command families. Keep the
  default legacy roots and require exact supported Skill consumer pairs.
- Refresh English and Chinese installation guidance and the workflow graphic.
- Rebuild five platform binaries and the Skill from the 0.1.11 source revision.
- Add opt-in `AUTO_RE_TEST_TIMEOUT_SCALE` for offline test hang guards; preserve
  default bounds and production timeouts, and reject invalid scales explicitly.
- Add maintainer-only Agent task cases, hash-bound atomic-claim scoring and
  static reference baselines for identity, retrieval and consumer compatibility.
  Separate cold/retained costs; real-Agent runs remain separately authorized.
- Reject verifier operational outputs at result admission and permit passive
  shared evidence such as function warnings without changing prepared actions.
- Admit exact legacy and reserved result-kind contracts in the Skill, bind first
  evidence to its command, and reject hybrid/control JSON before action selection.
  Preserve labels and process receipts.
- Add optional bounded object-key and exact Unicode string recovery views to the
  Agent Skill reader; preserve default v1 output and hash-bound boundaries.
- Fix Skill request-identity coverage with an explicit CLI 0.1.11 command/argv
  contract, option-aware input discovery and release drift tests. Preserve
  execution admission and exact argument order; unaudited versions and excluded
  multi-input/batch/archive requests remain explicitly unavailable.

## [0.1.10] - 2026-10-08

- Share bounded producer, admission and reader rules for continuation receipts.
- Clarify selected discovery-budget help and defer Symbol-only preparation for
  Address focus without changing analysis output contracts.
- Rebuild five platform binaries from source
  `c96114e38ee63aad391136846fdcc7138668d772`.
- See [release notes](release-notes/v0.1.10.md) for validation and upgrade limits.

## [0.1.9] - 2026-10-01

- Explain selection, VA units, paging and effective budgets in existing help.
- Add optional bounded, hash-bound, stateless JSON views to the Agent Skill.
- Reuse selected-analysis input snapshots through fallback and Go/forwarder
  enhancement without changing commands, budgets or evidence boundaries.
- Fix Go funcval recognition of MLIL dereferences and stale register sources.
- Rebuild all five platforms locally from
  `d7be29ba6ecf47c0199020b0140dc3ae1edfedbd`.
- See [release notes](https://github.com/timwhitez/AutoRE-CLI/blob/main/release-notes/v0.1.9.md) for validation limits and upgrade instructions.

## [0.1.7] - 2026-09-12

- Add bounded `compare-functions` with independent selectors and explicit
  decoded-text-only comparison claims.
- Add `function-bounds` for validated AMD64 PE runtime metadata and constrain
  analyzed spans without claiming complete source-function extents.
- Add opt-in `--max-input-bytes` and retained-reference interval queries for
  known string pools; preserve limits and provenance in follow-up commands.
- Resolve bounded PE x64 import thunks and validate x86 string references from
  encoded operand semantics, rejecting partial pointer-load false positives.
- Clarify VA/RVA diagnostics, raw-string coverage warnings, launcher architecture
  aliases, result-directory isolation and evidence ownership.
- Rebuild all five platforms locally from
  `ebf9e1bea0338fc51e9b66777a864f2ac17bd71d`.

## [0.1.6] - 2026-09-07

- Add immutable snapshot-backed byte recovery with file/slice provenance,
  ordered copies and automatic bounded pair-loop proofs.
- Recover guarded AArch64 pointer tables, constant state-chain byte stores,
  and version-independent object-slot value-flow links.
- Correct multiply-accumulate and narrow-store IL semantics; preserve byte
  facts across forward single-entry CFG connections.
- Rebuild all five platforms locally from
  `952aef624adb0246d983834edf1b4e29ba16a638`.
- See [release notes](https://github.com/timwhitez/AutoRE-CLI/blob/main/release-notes/v0.1.6.md) for proof limits and validation.

## [0.1.5] - 2026-09-07

- Rebuilt all five platform binaries locally from `158ca044a1908e9ae2b39105d68ccbd4b333bc51`.
- Added bounded Go inventory fallback, formed-address indirect call discovery,
  explicit AArch64 memory effects and static byte candidates.
- Updated checkout diagnosis, no-progress receipts and investigation guidance.
- See [release notes](https://github.com/timwhitez/AutoRE-CLI/blob/main/release-notes/v0.1.5.md) for validation and capability limits.

## [0.1.4] - 2026-09-05

- See the [0.1.4 release notes](https://github.com/timwhitez/AutoRE-CLI/blob/main/release-notes/v0.1.4.md) for the locally rebuilt
  matrix and parser, LLVM, lifecycle and packaging changes.

## [0.1.3] - 2026-09-01

### Added

- Versioned Auto-RE Skill metadata, trigger-boundary evaluations, and a
  read-only doctor for CLI/Skill version agreement, managed-content drift, and
  duplicate registration.
- Versioned bundle verification and action execution receipts with bounded
  stdout/stderr tails, full-stream hashes, and explicit cleanup ownership.

### Changed

- Rebuilt all five platform binaries from source revision
  `253dcdf0c6834bd04af63e4ecaa45e6f5cf96d76` with Rust 1.97.1.
- Routes explicit function, CFG/IL, reference, PE, language, protection, replay,
  and diff questions through the smallest matching static command before
  open-ended report generation.
- Updated the Skill prompt, platform invocation guidance, installers, verifier,
  provenance manifest, and third-party dependency inventory.

### Security

- Rejects oversized bundle cardinality and aggregate payload declarations
  before materialization, and rejects an opened payload size mismatch before
  reading or creating its verified destination.
- Binds verified-tree cleanup to a private marker, random token, stable root
  identity, and the system temporary directory.

## [0.1.2] - 2026-08-31

### Added

- Exact repository and one-platform distribution scopes for independently
  verifiable release archives.
- Static recovery for additional ELF PLT, PE import, DWARF, AArch64, x86, Go,
  and Rust evidence families.

### Changed

- Rebuilt all five platform binaries from source revision
  `35380fa076394ff4f63bb6ab0665bc58d18bcd04` with Rust 1.97.1.
- Updated the Agent Skill, bounded continuation helpers, installer, verifier,
  provenance manifest, and third-party dependency inventory.

### Security

- Hardened archive path identity, artifact transactions, split-output
  ownership, bounded control-file reads, streaming hashes, XAR/CPIO integrity,
  and trusted UPX helper launch handling.

## [0.1.1] - 2026-08-17

### Added

- Reproducible controlled object-file demo and terminal-style visual.
- Explicit project comparison and public-repository boundary documentation.
- FAQ in English and Simplified Chinese.
- Deterministic, independently verifiable per-platform release archives.
- Release automation, notes, and multi-channel launch copy.
- Windows x86-64 binary and validation workflow.
- Current `$HOME/.agents/skills` installation path with legacy Codex
  compatibility.

### Changed

- Reworked the English and Chinese README front pages around value, evidence,
  demonstration, installation, and trust.
- Extended the verifier to recognize complete repository distributions and
  one-target platform distributions without weakening binary or Skill checks.
- Rebuilt all five platform binaries from source revision
  `abca804d5773b055c29fccbc52f8d2a2e83517cb`.
- Preserved checksum bytes on Windows checkouts.

## [0.1.0] - 2026-08-13

### Added

- Initial public binary distribution for macOS arm64/x86-64 and Linux
  arm64/x86-64.
- Offline installer, uninstaller, fail-closed verifier, release provenance,
  third-party notices, and `auto-re` Agent Skill.

[Unreleased]: https://github.com/timwhitez/AutoRE-CLI/compare/v0.1.3...HEAD
[0.1.3]: https://github.com/timwhitez/AutoRE-CLI/releases/tag/v0.1.3
[0.1.2]: https://github.com/timwhitez/AutoRE-CLI/releases/tag/v0.1.2
[0.1.1]: https://github.com/timwhitez/AutoRE-CLI/releases/tag/v0.1.1
[0.1.0]: https://github.com/timwhitez/AutoRE-CLI/releases/tag/v0.1.0
