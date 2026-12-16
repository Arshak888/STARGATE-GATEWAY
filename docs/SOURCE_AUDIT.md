# Stable Stargate UI Source Audit

Audit target: `Arshak888/Stargate-ui`, branch `main`  
Pinned source commit: `280488c15314700f2607c00999c5710d2a78e95e`  
Commit date: 2026-10-02  
Tree entries: 1,029 (recursive Git tree; includes the two submodule entries)

## Findings

### Application structure
- Primary language: Go.
- Go module: `github.com/mhsanaei/3x-ui/v2`.
- Declared Go version: 1.26.2.
- Web stack includes Gin; persistence uses GORM with SQLite.
- Existing application includes the backend, controllers, services, web templates/assets, protocol daemons, Xray integration, build tooling, and deployment scripts.
- The frontend is embedded/served by the existing Go application; preserve this model for the single-panel product.

### Existing protocol and engine coverage
The Persian README documents Xray-based protocols and additional native/backend integrations including PPTP, L2TP, L2TP/IPsec, OpenVPN, OpenConnect, SSTP, IKEv2, WireGuard, AmneziaWG, GRE, MTProto, SSH, AnyTLS, TUIC v5, and NaiveProxy. The exact runtime support must be derived from the source and build matrix, not only the README.

The repository has two Git submodules:
- `third_party/Xray-core` → `https://github.com/Sir-MmD/Xray-core`
- `third_party/telemt` → `https://github.com/Sir-MmD/telemt`

Their gitlink commit pins must be preserved during import.

### Account and inbound model
The current schema already separates:
- `Account`: account-level identity, credentials, quota/expiry and shared account state.
- `AccountInbound`: one account-to-inbound membership, with per-membership state and usage.
- `Inbound`: server-side inbound configuration.

The source explicitly documents that one account can be served on N inbounds. The existing account service projects account credentials onto protocol-specific inbound client entries. This model is the foundation for Gateway-generated inbounds.

**Integration invariant:** Gateway may generate and validate server-side inbound settings, but it must not create a parallel user database or take ownership of account credentials. It must call the existing internal inbound service/persistence path and leave user creation and account-to-inbound assignment in the existing account domain.

### Relevant source areas
- `database/model/model.go`: `Account`, `AccountInbound`, `Inbound`, admin access, and reseller data models.
- `web/controller/inbound.go`: existing inbound/client routes and permission checks.
- `web/controller/clients.go`: account-centric view; reuses existing inbound/client mutation routes.
- `web/service/account.go`: account identity, memberships, and account access helpers.
- `web/service/accountproject.go`: projects account state into protocol-specific client entries.
- `web/service/inbound.go`: inbound lifecycle and client management.
- `web/service/membershipusage.go`: per-inbound membership traffic accounting.
- `backend/`, `corebundle/`, `xray/`: runtime and bundled core integration.
- `web/html/`, `web/assets/`: existing panel UI.

### Deployment/build considerations
- The current app has a root-level `deploy.sh` and `build.sh`.
- `build.sh` builds a self-contained binary and has explicit core/submodule and daemon-bundle steps.
- `deploy.sh` performs privileged host operations and manages systemd. It must be reviewed before deriving a Gateway installer.
- Do not run the source installer or build scripts against a production host during the source-import stage.
- The current module path is retained initially to avoid a risky global import-path rewrite. Renaming the Go module can be a separate tested refactor after the unified source builds.

## Import strategy

1. Import the pinned stable source commit into `integration/stargate-ui-base`.
2. Preserve the source submodule gitlinks and their exact commit SHAs.
3. Preserve upstream README translations under `docs/upstream/`; keep the Gateway README as the repository front page.
4. Use GPL-3.0 for the combined derivative and retain third-party notices.
5. Build and run the unmodified imported base before adding FilterNet.
6. Add FilterNet diagnostics/generation as internal modules within the same Go application and same panel.
7. Add the diagnostics and inbound-generation screens to the existing panel; do not deploy a second service or second web UI.

## Safety boundary

The stable `Arshak888/Stargate-ui` repository is read-only for this work. All source import and feature development happen in `Arshak888/STARGATE-GATEWAY`.
