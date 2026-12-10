# Unreleased

# Version 0.5.0 (2026-12-10)

* feat!: oracles require enrollment format v1 (`enrollment_schema: 1`, with no `cas_url`), hashed as JCS (RFC 8785) instead of OLPC canonical JSON, #167
  * Breaking for site operators: unversioned enrollments are no longer observed. Those already on chain stay enrolled, but must migrate to v1 before they can change.
  * Not consensus-breaking: validators treat the observed hash as opaque.
* fix(oracle): `/observe` reports why an enrollment file was rejected, #167
* test: known-answer vectors for enrollment canonicalization and hashing, `just test-vectors`, #167
* chore: prune unused rust dependencies

# Version 0.4.1 (2026-12-01)

* feat: `--version` flag on all rust binaries, #175
* ux: frontend explains what enrollment does, links to WEBCAT docs, #174
* build: 7-day release cooldown for new cargo and npm dependencies (npm needs nodejs v24), #173
* dev: update nix dependencies to nixos-26.05, #180
* build: expose felidae-deployer, felidae-publish as nix packages, #180
* ci: run the test suite and oracle WASM build in the nix devshell, #180
* ci: cache rust build artifacts in devshell jobs, #180
* fix: temporarily include cstdint header via `CXXFLAGS`, #171
* test: integration harness supervises spawned processes and keeps their logs, #168
* test: sharper assertions, with four validators by default, #168
* test: integration runs kept under `target/integration`, `latest` points at newest, #168
* ci: set up nix via freedomofpress/actionslib, #168
* lint: `just lint` runs clippy with `-D warnings`, gating CI, #168
* dev: track .envrc in-repo, #168
* fix(publish): drop validator_set from the printed light block, #169

# Version 0.4.0 (2026-09-30)

Validator onboarding via admin reconfiguration: admins vote validators
into or out of the network, and uptime tracking reduces the power of
validators experiencing downtime.

* feat: declare validators in `Config`, add validator state machine, #81
* feat(validator): status tracking, jailing, tombstoning, automatic unjailing, #135
* feat: felidae query validator, #141
* fix(validator): status handling fixes and integration tests, #145
* fix(state): tombstoning inactive validators, #152
* fix(test): update power handling for validators, #140
* ux: reduce first-time enrollment confusion, #150
* refactor: use strong types throughout codebase, #148
* test: integration test for validator onboarding, #136

# Version 0.3.6 (2026-04-13)

* fix(oracle): handle repeated enrollment requests, #134
* feat: validate oracle endpoints as URLs, #133
* feat(deployer): join network logic, #130
* feat: felidae query chain-info, #130
* dev: just lint target, #128
* dev: new debug convert-key subcommand, #128
* test: generate admin keys during create-network, #128

# Version 0.3.5 (2026-03-02)

* feat: debug utility for comparing apphashes, #113
* fix: rename oracle/* endpoints to enrollment/*, #120
* fix: off-by-one error in max subdomain, #123

# Version 0.3.4 (2026-02-20)

* fix: stage previous AppHash in FinalizeBlock, #113
* feat: update enrollment struct, #109
* docs: link to new docs website, #107

# Version 0.3.3 (2026-02-09)

* feat: stronger config validation for frontend, #103
* fix: frontend should parse url as domain, #105

# Version 0.3.2 (2026-02-08)

* feat: add root route to felidae query, #100
* fix: make admin timeouts flexible, #94
* fix: update enrollment structure, #98
* build: declare AGPL license throughout, #95

# Version 0.3.1 (2026-02-03)

* fix: felidae logs info level by default, #89
* build: retool container images via nix build, #86, #91
* build: adds container image for "whiskers" frontend, #86
* docs: bump cometbft to 0.38.x in onboarding guide, #87
* refactor: felidae query should take url once, 88
* test: add felidae-deployer integration test harness, #78

# Version 0.3.0 (2026-01-27)

* feat: migrate to CometBFT v0.38.21, #64

# Version 0.2.1 (2026-01-27)

* feat: add enrollment frontend, #61
* feat: add felidae query subcommand, #80
* fix: config updates should error out, #75
* docs: add network creation steps, #67
* refactor: use bind addresses for cli #77
* build: add nix flake, #71

# Version 0.2.0 (2026-01-07)

* fix: restrict subdomain check to committed domains, #58
* docs: update developer dependencies in README
* feat: add oracle HTTP API, #59
* feat: make timeout configurable

# Version 0.1.1 (2025-11-26)

* fix: json canonicalization should match webext, #49

# Version 0.1.0 (2025-11-26)
* fix: add validation of fields in Enrollment file, #47
* feat: enable initial config to be passed in config file
