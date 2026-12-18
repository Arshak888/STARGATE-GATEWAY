# Stargate Gateway — Unified Platform Architecture

## 1. Product decision

Stargate Gateway is one integrated product, not a companion service for Stargate UI.

- One server deployment.
- One application/backend.
- One web panel.
- One database and one user/account authority.
- Internal modules for diagnostics, generation, validation, protocol runtime, monitoring, and reporting.
- No runtime API connection from a separately deployed Gateway to a separately deployed Stargate UI.

This repository becomes the integration/release repository. The stable Stargate UI repository remains untouched; the required Stargate UI source and functionality are brought into this repository as the starting point for the unified product.

## 2. Functional ownership inside the unified application

### Existing Stargate management domain
- Inbound lifecycle and protocol runtime configuration.
- User/account lifecycle and client credentials.
- Traffic accounting, limits, expiry, and subscriptions.
- Assigning one or more inbounds to an account using the existing account–inbound relationship.
- Server settings, monitoring, and administration.

### New Gateway intelligence domain
- Network diagnostics and evidence collection.
- FilterNet audit/profile selection.
- Protocol/transport candidate generation.
- Candidate scoring and confidence reporting.
- Inbound schema conversion, validation, and creation.
- Diagnostic and comparison reports.

These are internal application modules. They share the same configuration, database, logging, authorization, and lifecycle. They are not separate products or separately deployed services.

## 3. FilterNet capability map

Upstream FilterNet contains distinct implementation areas:

- Go diagnostics package: `github.com/v7lthronyx1/filternet/pkg/filternet`; documented entry point `RunToHTML(ctx, opts)`.
- Python generator: `filternet/config_gen.py`; produces Xray server configurations and client artifacts, plus separate server artifacts for Hysteria2, TUIC, and WireGuard.
- VPS audit/profile logic: `filternet/vps_audit.py`; inspects VPS/provider/network signals, SNI reachability, and local ports and recommends predefined profiles.

The Go diagnostics package is not the multi-protocol config generator. The Python generator and audit/profile logic are separate FilterNet capabilities and must be audited independently.

Integration strategy:
1. Pin and record the exact FilterNet upstream revision.
2. Audit dependencies, side effects, generated schemas, and licensing.
3. Reuse the Go diagnostics package as an internal library where practical.
4. Adapt the generator templates and profile logic to Stargate's internal inbound model.
5. Prefer a native integrated implementation over requiring a separate Python service at runtime. If Python is temporarily needed during extraction, it must be an internal child process managed by the same application, not a separately exposed service or panel; document the dependency and provide a migration path to native code.
6. Never execute FilterNet VPS deployment/install routines as part of diagnostics or generation.

## 4. Proposed internal module boundaries

Names are illustrative and may be aligned with the existing Stargate source tree after it is imported.

- `internal/diagnostics`: FilterNet Go probes, timeout policy, selected interface/dialer, vantage-point metadata, and report redaction.
- `internal/audit`: VPS/provider inspection, SNI and port observations, and FilterNet profile recommendation.
- `internal/candidates`: candidate definitions and prerequisites.
- `internal/generator`: audited FilterNet templates adapted to Stargate inbound definitions.
- `internal/scoring`: ranking candidates only after validation and comparable tests.
- `internal/validate`: inbound schema, engine/version support, port, certificate, domain, and required-field checks.
- `internal/inbound`: application service that creates/updates an inbound through Stargate's existing persistence and runtime lifecycle.
- `internal/accounts`: existing Stargate account/user logic; remains the sole owner of credentials and account-to-inbound assignments.
- `internal/report`: Persian/English diagnostic and comparison reports.
- Existing Stargate UI frontend/backend modules: incorporated into this repository and extended with Gateway screens.

No `internal/stargate-api` bridge or separate Gateway daemon is required.

## 5. Automatic network-to-inbound pipeline

1. Establish the test vantage point: server host, explicitly selected interface, or a supported client-side probe.
2. Run bounded baseline tests: DNS resolution, TCP/UDP reachability, TLS handshake, RTT, jitter, packet loss, and throughput where appropriate.
3. Use FilterNet's audit/profile logic to produce an initial shortlist. Treat static provider/profile heuristics as hypotheses, not definitive rankings.
4. Generate candidates only for protocols supported by the exact Stargate build and installed runtime engines.
5. Validate candidate structure and prerequisites.
6. Test candidates on isolated temporary ports/configurations; never overwrite active listeners during evaluation.
7. Rank by measured handshake/reachability success, reliability, latency, jitter, loss, and throughput. Store the test vantage point, timestamp, sample count, and confidence.
8. Display the recommended candidate and alternatives in the existing unified Stargate panel.
9. Require an administrator confirmation before applying a candidate.
10. Create the selected inbound directly through Stargate's existing inbound persistence/runtime lifecycle.
11. Use the existing user/account UI to assign that inbound to one or more accounts.

A server-side test measures only the path from that server. It cannot prove the experience of every subscriber ISP. Client-side measurements are required for client-specific diagnosis.

## 6. Inbound and client credential boundary

FilterNet's Xray templates may contain example client entries.

For generated Xray inbound definitions:
- Keep valid server-side protocol, port, stream, TLS/Reality, and sniffing settings after schema validation.
- Remove all sample client/user credentials.
- Preserve required server-side fields such as decryption/method and Reality server key material where applicable.
- Let Stargate's existing user manager create UUIDs/passwords and attach clients to the inbound.

For Hysteria2, TUIC, and WireGuard, FilterNet produces separate server configuration artifacts, not Xray inbounds. Enable them only through Stargate's existing native runtime implementation after confirming support. Do not spawn unmanaged duplicate daemons or listeners.

An inbound is a shared server-side endpoint; user credentials and account assignments remain separate records managed by Stargate. A user may be assigned multiple inbounds.

## 7. Unified UI experience

Add Gateway functionality as screens/tabs inside the existing Stargate panel, not as another frontend:

- Network Overview: current server/network health and diagnostic history.
- Run Diagnostics: start bounded tests and show progress/results.
- Inbound Recommendations: candidate comparison, confidence, prerequisites, and test vantage point.
- Generate Inbound: review and approve a generated inbound.
- Existing Inbounds: view/manage generated and manually created inbounds together.
- Existing Users/Accounts: assign multiple inbounds using the existing account management workflow.
- Reports: view/export diagnostic and candidate evaluation reports.

The UI must clearly distinguish measured facts, heuristic recommendations, and untested assumptions.

## 8. Operational safety

- Diagnostics and generation are read-only until an administrator approves an inbound change.
- No automatic firewall, sysctl/BBR, routing, interface, package, or systemd modifications.
- No automatic restart/replacement of active protocol engines without an explicit managed operation.
- No execution of upstream `vps-setup.sh` or `deploy_vps()`.
- Use isolated temporary ports/configuration directories for candidate tests.
- Redact credentials, private keys, tokens, and sensitive values from logs/reports.
- Record the exact FilterNet revision and preserve its MIT notices.
- Keep the stable Stargate UI repository unchanged.

## 9. Known limitations

- VPS-side measurements do not describe every client ISP/network.
- A generated profile is a candidate, not proof of universal or permanent censorship resistance.
- FilterNet's Xray generator includes sample clients that must be removed before integration.
- FilterNet's Hysteria2/TUIC/WireGuard outputs are separate service configurations; they require explicit mapping to Stargate's supported runtime model.
- Protocol support and schema compatibility must be checked against the exact core/runtime version shipped with the unified product.
