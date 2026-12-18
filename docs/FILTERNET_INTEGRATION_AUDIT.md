# FilterNet integration audit

Audit date: 2026-12-18  
Upstream: https://github.com/v7lthronyx1/filternet  
Audited branch: `main`  
License: MIT

## Executive decision

Reuse FilterNet as an internal library and a source of tested diagnostic logic and protocol templates. Do not run its VPS installer/deployment routines, and do not embed its Python CLI as a required runtime dependency. The target remains one Stargate Gateway process, one database, one panel, and the existing Stargate lifecycle.

The stable Stargate UI source import is complete on this branch. FilterNet code has not yet been copied into the application; this document records the integration boundary before implementation.

## Audited components

### Go diagnostics package

Upstream path: `pkg/filternet`

- Public entry points: `Run(ctx, Options)`, `RunToHTML(ctx, Options)`, `RenderHTMLBytes(*Report)`.
- `Options` supports interface/source-IP selection, redaction, quick mode, speed-test controls, custom dialing/socket protection, and progress callbacks.
- Package source is standard-library Go and advertises Go 1.22+ compatibility.
- `Run` performs DNS, protocol/QUIC/DoQ, DPI/TLS, Fastly/cloud checks and optional domestic/international speed tests. It also loads region/probe configuration.
- The diagnostic run makes outbound network requests and can generate measurable traffic. It must be an explicit administrator action, bounded by a server-side context timeout and concurrency/rate limits.
- Use the in-memory HTML renderer or structured report; do not accept arbitrary filesystem output paths from an HTTP request.
- Redact IPs and secrets before persistence, logs, websocket progress, or report download. Keep the original raw report only if a deliberate retention policy is later approved.
- A VPS-side report describes the VPS network vantage point, not the experience of every subscriber ISP.

### Python configuration generator

Upstream paths: `filternet/config_gen.py`, `filternet/crypto_pure.py`, `filternet/vps_audit.py`.

The package declares no third-party Python dependencies, but keeping Python as a production runtime dependency would violate the single-native-application target. Port the small required parts to Go or translate the server-side templates into Go structs/templates with fixture-based tests.

The generator advertises 11 profile names:
- Xray-family: VLESS Reality Vision, VLESS Reality XHTTP, VLESS Reality gRPC, VLESS WS CDN, VLESS XHTTP CDN, VMess WS, Trojan TLS, Shadowsocks 2022.
- Separate engines: Hysteria2, TUIC, WireGuard.

Important security boundary:
- `create_deployment_state` creates sample users and credentials by default, including UUIDs, passwords, WireGuard private keys and preshared keys.
- The export routine writes `state.json` and per-client configuration bundles containing credentials.
- Never use the upstream sample-user generation/export path to create Stargate customers.
- Adapt only server-side protocol parameters/templates. The generated server inbound must contain no synthetic customer identities.
- Stargate's existing account/client service remains the sole credential authority; memberships continue through the existing `AccountInbound` model.
- Any private key required for a server runtime must be generated/stored through Stargate's existing secret handling and must never be returned in diagnostic reports.

### VPS audit/profile selector

`inspect_vps` reads system capability information, may query public IP/provider metadata, scans a candidate SNI set, and checks local TCP/UDP port availability. It recommends one of a small set of hard-coded profiles based partly on provider/ASN keyword heuristics.

Treat its output as a candidate ranking signal only:
- Provider-name/ASN heuristics are not a live ISP measurement.
- A successful TLS/SNI probe does not prove that a subscriber can connect through the same path.
- Port availability checks are point-in-time observations and do not reserve ports.
- Do not apply its BBR, firewall, routing, sysctl, package, or service recommendations automatically.
- Show which values were measured, inferred, or heuristically classified, and include timestamps and test vantage point.

## Stargate integration contract

1. Diagnostics run as an internal Go package invoked by an authenticated, permission-checked administrator route.
2. Use a bounded context, a single active diagnostic run per server (or a small explicit limit), progress events scoped to the initiating admin, and cancellation on timeout.
3. Persist only redacted structured results and a safe HTML report using Stargate's existing storage conventions.
4. Profile selection returns candidate metadata, never a live listener or a configuration mutation.
5. Generation returns a typed candidate that is validated against the installed runtime and existing inbound schema.
6. The administrator reviews the diff, protocol/runtime support, port conflicts, certificate/domain prerequisites and test limitations.
7. Only after explicit confirmation does the application create a normal Stargate inbound using the existing inbound service and database.
8. Users and credentials are then added/assigned using the existing account/client flows. A user may have multiple inbound memberships.
9. Hysteria2/TUIC/WireGuard candidates are unavailable unless this exact Gateway build has a managed native runtime adapter for that engine. Never launch unmanaged daemons.

## Implementation order

- [ ] Verify imported Stargate Gateway baseline with Go tests and application build.
- [ ] Vendor/adapt FilterNet's Go diagnostics package with its MIT notice and upstream revision recorded.
- [ ] Add a thin internal diagnostics service with bounded execution, cancellation, progress and redaction tests.
- [ ] Port profile data and SNI/provider scoring as explicit heuristic metadata; avoid running deployment code.
- [ ] Port server-only Xray templates to typed Go structures and test against the exact bundled Xray core version.
- [ ] Add adapters for other protocols only after confirming managed runtime support and lifecycle ownership.
- [ ] Add same-panel UI only after backend contracts and authorization are tested.

## Licensing and provenance

FilterNet is MIT-licensed. If its source files are copied or adapted, preserve the upstream copyright and permission notice in the relevant distribution. Stargate Gateway remains GPL-3.0 as a derivative of Stargate UI; the MIT notice for FilterNet-originated material must remain intact.
