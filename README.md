# Stargate Gateway

**A unified Stargate platform: one server, one backend, one web panel.**

Stargate Gateway is the next integrated Stargate platform. It combines the existing Stargate UI capabilities (inbounds, users, accounts, traffic, limits, and protocol management) with FilterNet-powered network intelligence and automatic inbound generation.

There is no separate Gateway service that connects to Stargate UI over an integration API. All capabilities live inside this repository and are delivered through one application, one backend, one database, and one web panel.

The existing stable Stargate UI repository is preserved and remains untouched. Its required source code and functionality will be brought into this new repository as the foundation for the unified product.

## Product architecture

- **One application / backend:** existing Stargate management functionality plus integrated network intelligence.
- **One panel:** diagnostics, network assessment, inbound generation, inbound management, users, accounts, traffic, and settings are all available in the same UI.
- **One data model:** generated inbounds are normal Stargate inbounds, not temporary objects in a second service.
- **One user/account authority:** the existing Stargate account and account-to-inbound assignment model remains authoritative. A user may be assigned multiple inbounds.
- **Internal modules, not microservices:** diagnostics, candidate generation, scoring, validation, protocol engines, and reporting are internal packages/modules called by the same backend.

## FilterNet integration

The upstream [FilterNet](https://github.com/v7lthronyx1/filternet) project provides distinct capabilities:

1. A Go diagnostics package at `pkg/filternet`, including the documented `filternet.RunToHTML(ctx, opts)` entry point.
2. A Python configuration suite. Its `config_gen.py` generates Xray server configurations and client artifacts, with separate server configuration outputs for Hysteria2, TUIC, and WireGuard.
3. A VPS audit/profile-selection component that examines provider/network signals, SNI reachability, and local port availability and recommends predefined profiles.

The Go diagnostics package is not itself the multi-protocol configuration generator. Stargate Gateway will audit and reuse the relevant FilterNet logic/templates, pin the upstream revision, and adapt the generator into Stargate's internal inbound model. The long-term target is a native integrated implementation so routine operation does not require a separate Python service or a second daemon.

FilterNet's VPS deployment/install routines will not be executed as part of normal operation.

### Inbound and user separation

FilterNet's generated Xray examples may include sample client credentials. Those must never become real Stargate users.

- The integrated generator creates a server-side inbound definition with no sample user/client records.
- Stargate's existing user manager creates actual client identities and credentials.
- Stargate's existing account-to-inbound relationship assigns one or more generated inbounds to each user/account.
- The unified application persists, validates, starts, monitors, edits, and removes the inbound through the existing Stargate lifecycle.

Hysteria2, TUIC, and WireGuard outputs are separate server configurations in FilterNet, not automatically Xray inbounds. They can be offered only where the integrated Stargate runtime has a native supported implementation. They must not create unmanaged duplicate services or listeners.

## Automatic network-to-inbound workflow

1. Select the diagnostic vantage point: this server, a selected interface, or an explicitly installed client-side probe where available.
2. Run bounded network diagnostics and collect DNS, reachability, TLS, latency, jitter, packet-loss, and throughput measurements as appropriate.
3. Use FilterNet's audit/profile logic as an initial candidate selector, not as proof that a profile is universally optimal.
4. Generate candidates only for protocols and transports supported by this Stargate build and its installed engines.
5. Validate each candidate against the exact engine/core version, port availability, certificate/domain prerequisites, and inbound schema.
6. Test candidates in isolated temporary configurations/ports without replacing active production listeners.
7. Rank candidates using measured reliability, handshake success, latency, jitter, loss, and throughput; show the test vantage point and confidence/limitations.
8. Present the recommended inbound and alternatives in the same Stargate panel.
9. After administrator approval, create the selected inbound directly in Stargate's existing database and runtime lifecycle.
10. Manage users and assign the new inbound through the existing user/account screens.

A VPS-side test measures the path from that VPS. It cannot, by itself, prove how every subscriber ISP/network behaves. Client-side or ISP-side tests are needed for client-specific conclusions.

## Safety and operational constraints

- Diagnostics and candidate generation are read-only until an administrator approves applying an inbound.
- No automatic firewall, sysctl/BBR, routing, interface, package, or systemd changes.
- No automatic restart/replacement of active protocol engines without an explicit managed operation.
- No execution of upstream `vps-setup.sh` / `deploy_vps()` routines.
- Secrets and private keys must be redacted from logs and reports.
- Generated candidates are validated against the actual installed runtime before being applied.
- Preserve upstream FilterNet copyright and MIT license notices for reused code.

## Development principles

- This repository is the integration and release repository for the unified product.
- Keep the stable Stargate UI repository unchanged.
- Bring the required Stargate UI source and functionality into this repository; do not make runtime API calls between two separately deployed panels.
- Keep module boundaries clean inside the same application so diagnostics and generators can be tested independently.
- No second user database, no second panel, no required Gateway microservice.

## Current status

The `integration/stargate-ui-base` branch contains the imported Stargate UI application and the first integrated Gateway capabilities:

- FilterNet v2.4.0 Go diagnostics vendored as an internal library, with its MIT notice preserved.
- Super-admin network diagnostics and read-only VPS, deep inbound/TLS, runtime, dependency, service-health, and protocol-readiness audits.
- Inbound generation for the currently supported Xray profiles, using Stargate's existing inbound lifecycle and account/client management.
- Network path inspection, inbound-to-egress mapping, VPN/SSH tunnel topology, live interface/carrier health, and conservative firewall/routing correlation.
- CI build and focused regression coverage; the latest network firewall-hook change at `bed78fcd` completed the baseline workflow successfully.

The installer and management-menu update path now target this Gateway repository rather than the stable Stargate UI repository. The release artifact name remains `stargate-ui-amd64` for compatibility with the inherited build/install contract.

**Installation isolation:** the inherited install directory and service/menu names are retained for compatibility, so Gateway is not yet a side-by-side installation with stable Stargate UI on the same host. The installer now refuses to overwrite an unmarked existing panel or collide with an existing default `stargate-ui.service`. An intentional migration must explicitly set `ALLOW_STARGATE_UI_MIGRATION=1`; the existing database is backed up before binary replacement. A successful Gateway deployment writes an ownership marker so subsequent Gateway updates are allowed. For the first Alpha install, use a clean VPS.

The tagged release workflow can be started manually to validate the full amd64 build once the workflow file is present on the repository's default branch; manual runs do not publish a release. Publishing is restricted to pushing a version tag matching `v*`.

**Release status: pre-Alpha.** A tagged Gateway release, clean-VPS installation, first-login verification, protocol smoke tests, backup/restore, and in-place upgrade have not yet been completed. The broad inherited `go test ./...` job remains diagnostic/continue-on-error; a green workflow must not be interpreted as every inherited test passing. Do not use this branch as a production replacement until the release gate is complete.

## License

Stargate Gateway is a derivative of the stable Stargate UI application and is distributed under GNU GPL-3.0. Preserve all upstream copyright notices. FilterNet components retain their MIT notices where reused. See [LICENSE](LICENSE) and [UPSTREAM_BASE.md](UPSTREAM_BASE.md) after source import.


## Donate

🔹USDT-BEP20: `0x068e3F9B46ffB7449E5b761764ebe2C3fA8A3292`

🔹USDT-TRC20: `TUXtcWyh5WjZBWZ1TEPLDEcZuKSZixsNX5`

🔹USDT-ERC20: `0x068e3F9B46ffB7449E5b761764ebe2C3fA8A3292`

🔹TRX: `TUXtcWyh5WjZBWZ1TEPLDEcZuKSZixsNX5`

🔹LTC: `ltc1qh34v0fky7dh940df4nrjwjh0nzdw3h0xdetulv`

🔹BTC: `bc1qyde5v9v8csenvwvardpr66u6pzlal4652kqvmv`

🔹ETH: `0x068e3F9B46ffB7449E5b761764ebe2C3fA8A3292`
