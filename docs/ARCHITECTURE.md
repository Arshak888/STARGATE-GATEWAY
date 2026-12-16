# Stargate Gateway — Architecture

## 1. Responsibility split

### Stargate Gateway owns
- Network diagnostics and evidence collection.
- Protocol/transport candidate generation.
- Candidate scoring and confidence reporting.
- Inbound draft serialization and validation.
- Integration API/export to Stargate UI.

### Stargate UI owns
- Persisting and starting/stopping inbounds.
- Allocating/validating ports and engine-specific runtime configuration.
- Creating client identities and credentials.
- User/account lifecycle, limits, traffic, expiry, and subscriptions.
- Assigning multiple inbounds to a single account through its existing account–inbound membership model.

Gateway must never become a second account database.

## 2. FilterNet capability map

Upstream FilterNet currently has two distinct implementation areas:

- Go diagnostics package: `github.com/v7lthronyx1/filternet/pkg/filternet`. Its documented entry point is `RunToHTML(ctx, opts)`; it runs network probes and emits an offline HTML report.
- Python generator: `filternet/config_gen.py`. It creates deployment state, Xray server inbounds, client URIs, Xray/sing-box client profiles, and separate server artifacts for Hysteria2, TUIC, and WireGuard.

The Go package is not the protocol config generator. The Python generator is the source of the current multi-protocol templates.

## 3. Proposed internal modules

- `internal/diagnostics`: wraps FilterNet Go probes; controls timeout, region, interface/dialer, redaction, and report storage.
- `internal/candidates`: defines candidate profiles and prerequisites.
- `internal/generator`: adapts audited FilterNet templates into Stargate-compatible inbound drafts.
- `internal/scoring`: ranks only candidates that pass validation and have comparable measurements.
- `internal/validate`: checks protocol schema, port availability, engine/version support, certificate paths, and required fields.
- `internal/stargate`: import/export/API adapter for Stargate UI.
- `internal/report`: Persian/English diagnostic and comparison report.
- `cmd/stargate-gateway`: CLI/service entry point.

The exact package layout may change after the source audit; these are responsibility boundaries, not a commitment to a specific framework.

## 4. Candidate evaluation pipeline

1. Establish test vantage point: gateway host, explicitly selected interface, or client-side agent.
2. Run a bounded baseline: DNS resolution, TCP/UDP reachability, TLS handshake, RTT, jitter, packet loss, and throughput where appropriate.
3. Generate candidate profiles only for protocols supported by the target Stargate UI build and installed runtime engines.
4. Validate structural compatibility and prerequisites.
5. Test candidates using isolated, non-production ports/configurations. Do not overwrite active services.
6. Score candidates from measured reliability, latency, throughput, loss, and successful handshake; keep confidence and test-vantage metadata.
7. Export the best candidate(s) as inbound drafts. Do not claim universal or permanent censorship resistance.

## 5. Inbound and client separation

FilterNet's Xray templates currently include example client entries. The adapter must not import those credentials.

For Xray inbound drafts:
- Preserve the generated protocol, port candidate, stream settings, TLS/Reality settings, and sniffing settings after schema validation.
- Replace `settings.clients` with an empty array.
- Preserve protocol-required server-side settings such as decryption, method, or Reality private key.
- Let Stargate UI create actual clients and attach them to the inbound.

For Hysteria2, TUIC, and WireGuard, use Stargate UI's native inbound model and runtime integration only after confirming support in the exact Stargate UI version. Do not create parallel systemd services or duplicate listeners.

## 6. Stargate UI integration contract

Initial integration should be a draft/export contract, not an automatic privileged mutation:

- `GET /api/v1/health`
- `POST /api/v1/diagnostics`
- `GET /api/v1/diagnostics/{id}`
- `POST /api/v1/candidates/evaluate`
- `GET /api/v1/inbound-drafts/{id}`
- `POST /api/v1/inbound-drafts/{id}/export`

A later authenticated Stargate UI adapter may submit an approved draft through a narrowly scoped API. It must not create users, credentials, account memberships, or traffic policies.

The API names are provisional and must be aligned with the actual host integration.

## 7. Non-negotiable safety constraints

- Read-only diagnostics by default.
- No running upstream FilterNet deployment/install scripts.
- No automatic changes to firewall, sysctl, BBR, routes, interfaces, package state, or systemd.
- No automatic restart or replacement of active VPN engines.
- Isolated test ports and temporary configuration directories.
- Explicit approval before importing/applying any inbound.
- Redact credentials, private keys, tokens, and sensitive IP data from reports.
- Pin and record the exact upstream FilterNet revision and retain its MIT notices.

## 8. Known limitations to account for

- A VPS-side measurement describes the VPS-to-test-target path, not every client ISP.
- A generated profile is a candidate, not proof of connectivity under all networks.
- FilterNet's current Xray server generator emits client lists and full server config; Stargate needs an adapter that separates inbound transport/security settings from account-owned client records.
- FilterNet's Hysteria2/TUIC/WireGuard outputs are separate service configs, not Xray inbounds.
- Protocol names and support must be checked against the exact Stargate UI/core build before enabling a candidate.
