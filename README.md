# Stargate Gateway

**Adaptive network diagnostics and inbound profile generation for Stargate UI.**

Stargate Gateway is a separate project that evaluates network conditions, runs protocol compatibility checks, ranks supported transport profiles using measured results, and produces validated inbound definitions that can be imported or submitted to Stargate UI.

It does **not** replace Stargate UI's user/account management.

## Project boundaries

- **Stargate Gateway:** network diagnostics, candidate evaluation, profile generation, validation, and reporting.
- **Stargate UI:** inbound lifecycle, client credentials, user/account management, traffic limits, and assigning one or more inbounds to each account.

The stable Stargate UI repository remains unchanged. Development happens in this repository.

## FilterNet integration

The upstream [FilterNet](https://github.com/v7lthronyx1/filternet) project provides two distinct capabilities:

1. A zero-dependency Go diagnostics package at `pkg/filternet`, including `filternet.RunToHTML(ctx, opts)`.
2. A Python configuration/deployment suite. Its `config_gen.py` builds Xray server configurations and separate Hysteria2, TUIC, and WireGuard artifacts.

Stargate Gateway will reuse/adapt the diagnostics and configuration-generation logic after auditing and pinning an upstream revision. It will **not** run FilterNet's VPS deployment workflow as part of normal operation.

### Important integration rule

FilterNet's generated Xray examples include sample client credentials in inbound settings. Stargate Gateway must remove/replace those client lists with an empty client list before handing an inbound to Stargate UI. Stargate UI remains the sole authority for creating and attaching real user credentials.

Non-Xray engines (Hysteria2, TUIC, and WireGuard) must be mapped to Stargate UI's existing native inbound implementations where supported; they must not be silently started as duplicate standalone services.

## Planned workflow

1. Inspect the target server and network from the correct vantage point.
2. Run bounded diagnostics and collect DNS, reachability, latency, jitter, packet-loss, and throughput observations.
3. Build only candidates supported by the target server's installed engines and Stargate UI.
4. Validate each candidate against the exact core/version and required certificate, domain, port, and transport prerequisites.
5. Rank candidates using measured results and explicit confidence/limitations.
6. Export a Stargate-compatible inbound draft (JSON) and report.
7. Require an explicit administrator action before applying/importing the inbound.
8. Let Stargate UI create/manage users and assign the inbound to accounts.

A VPS-side test measures the path from that VPS. It cannot, by itself, prove how every subscriber ISP/network behaves. Client-side or ISP-side tests are needed for client-specific conclusions.

## Safety and operational constraints

- Diagnostics and generation are read-only by default.
- No automatic firewall, sysctl/BBR, routing, interface, service, or package changes.
- No automatic restart/replacement of Xray, WireGuard, AmneziaWG, Hysteria2, or TUIC services.
- No deployment or execution of upstream `vps-setup.sh` / `deploy_vps()` routines.
- Secrets and private keys must be redacted from logs and reports.
- Generated inbound drafts are validated and reviewed before import.
- Upstream FilterNet copyright and MIT license notices must be preserved for reused code.

## Current status

Architecture/bootstrap stage. No production deployment or live server changes have been made.

## License

Stargate Gateway's own code is licensed under MIT. Any reused upstream code retains its original copyright and license notices. See [LICENSE](LICENSE).
