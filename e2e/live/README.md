# Live panel gate (#95)

From the repository root, with Linux Docker, BuildKit, Compose supporting
`!reset`, Node 20+ and npm:

```sh
sh e2e/live/run.sh --check  # config & isolation assertions, shell syntax, npm ci, tsc, unit checks, spec discovery
sh e2e/live/run.sh          # same preflight, serial builds, private stack, Chromium and real probes, teardown
```

`--check` does **not** build, pull or start services. It checks the merged
model, runs onboarding guards on synthetic input and exercises the shell
traps in a disposable directory with only fake commands on `PATH`.
This is a **separate** run, not part of the default `make e2e` project. Run
the live gate sequentially with the existing suite before tagging.

## Runner boundary

Use a **dedicated disposable runner and Docker daemon** for the live gate,
not a workstation, production host or shared builder. No production routes,
credentials, privileged workloads, shared caches or sensitive host listeners.
An `internal: true` Docker bridge is **not host isolation**: by default the
host can reach container IPs and containers can reach host services on the
bridge gateway, even with no published ports. Enforce host isolation outside
Compose; if this boundary is unavailable, run only `--check`.

Do not use the base `--profile live` alone: `live/compose.yml` removes the
host port and moves both monitoring services onto the private network. The
script uses a random project name, checks the merged model before starting,
and arms teardown before the first build. On exit or INT/TERM/HUP it removes
the one-off browser by ID after matching project, service and exact name,
then tears down that project's services, volumes, network and local image
tags. It never prunes shared images or build caches. A daemon failure,
SIGKILL or runner loss can bypass cleanup; discard the dedicated runner.
Build, npm and image pulls require dependency access; runtime has no published
ports, external network, Docker socket, TUN device or extra capabilities.
No external instance URL, database, CA, or token is needed. The test reuses
`e2e/node_modules`; do not run another npm install in the same checkout.

## Why this pin

[Release v1.9.1](https://github.com/SBKubric/sane-3x-ui/releases/tag/v1.9.1)
(non-draft, non-prerelease) has annotated tag object
`73b92891a3ce828b362041db876d746a66162991`, peeled to
`c5f3d7274c5de735bac5beed6860375504411151`. Compose builds the upstream
Dockerfile at that full Git commit, not a mutable tag or local panel checkout.
At this revision [MonContractVersion and State](https://github.com/SBKubric/sane-3x-ui/blob/c5f3d7274c5de735bac5beed6860375504411151/web/service/monitoring_service.go#L55-L60)
use contract **3**, matching [RequiredContract](../../internal/panel/types.go)
and [CheckContract](../../internal/panel/poller.go). The [controller](https://github.com/SBKubric/sane-3x-ui/blob/c5f3d7274c5de735bac5beed6860375504411151/web/controller/monitoring.go#L42-L77)
provides `/mon/v1/{state,probe/ensure,probe/configs,events,stats}` and the
`X-Mon-Contract` header. The test checks header and JSON, then exercises
mon-server's own contract and TLS validation via `settings/check`.
This is a **source** pin, not a reproducible image claim: upstream
`DockerInit.sh` pins Xray 26.3.27 but fetches floating geodata; the baseline
monitoring `Dockerfile.mon-client` also uses a floating Xray image.

## What counts as live evidence

The CLI enables monitoring and writes a fresh token and public CA to a
throwaway volume read only by the runner. Keys stay in their own services.
The tunnel probe is addressed to mon-server's project IP, also in its TLS
SAN. Only that IP and TCP port 8443 are excepted from the panel template's
private-address block. No public echo endpoint is used.

The real mon-server poll ensures the probe account. A rendered link or an
open port alone does not establish that the account is loaded. After ensure,
the fixture reloads panel Xray. A temporary Xray process in the browser
container uses the same binary as mon-client (read-only project volume) and
the provisioned direct VLESS UUID. Its only outbound goes to `panel:10443`.
Approval requires an HTTPS 200 from mon-server's `/healthz` through that
tunnel, verified against the throwaway server certificate. The temporary
process exits and its private config is removed before the shared UI helper
approves the real box with `direct` explicitly selected (default `edges`
is not `direct`). The spec requires an applied revision, fresh heartbeat,
matching target and matching transition timestamp in the panel feed.
Stopping the disposable panel's Xray removes the sole VLESS listener without
disabling its row (`PAUSED`) or taking down the panel. Restart must recover
that same target. No test-generated heartbeats or events. No chain, override,
proxy or AWG in this slice. Allow for the real 60-second outbox poll; the
spec timeout is eight minutes, not a measured runtime. Record the actual
Playwright elapsed time and both source SHAs on the isolated run; a passing
`--check` alone is not live or release evidence.
