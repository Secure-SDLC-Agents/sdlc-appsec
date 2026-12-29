# Changelog

All notable changes to this plugin are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-12-29

### Added
- `/appsec:review`, `/appsec:import`, `/appsec:triage` and `/appsec:fix`.
- `appsec-reviewer`: an agent that only reads, and looks for missing authorization, broken business rules and input that reaches dangerous places.
- `appsec-check`: decides APPSEC-050 and APPSEC-060 from the content of the files, so a review stays valid after a squash merge and ends when a file changes.
- `appsec-record`: stores reviews and the owner's decisions. The committed record names no open finding.
- `appsec-import`: turns SARIF reports into findings.
- Guides for reviewing code and for secure TypeScript and Node code.
- Six eval cases.

[Unreleased]: https://github.com/Secure-SDLC-Agents/sdlc-appsec/compare/appsec--v0.1.0...HEAD
[0.1.0]: https://github.com/Secure-SDLC-Agents/sdlc-appsec/releases/tag/appsec--v0.1.0
