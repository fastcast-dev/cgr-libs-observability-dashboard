# Chainguard Libraries Engineering Dashboard

A small, self-hosted dashboard that gives engineers visibility into [Chainguard Libraries](https://www.chainguard.dev/libraries) **without needing Chainguard Console access**. Look up any npm / Maven / PyPI package and see, per version:

| Status | Meaning |
|---|---|
| 🟢 **Available** | Served by Chainguard Libraries right now |
| 🟡 **Cooldown · until \<date\>** | Newly published upstream — held by your org's cooldown policy, with the exact date/countdown until it becomes available |
| 🔵 **Pending · sync in progress** | Cooldown has lapsed but the artifact hasn't appeared in Chainguard Libraries yet — typically ingestion lag, or re-publication after a reversed malware verdict |
| 🔴 **Blocked · malware** | Blocked by Chainguard — known malware (high-level status only) |
| ⚪ **Blocked · policy** | Blocked by your organization's own policy rules |

(A version showing only “—” is simply not available through Chainguard Libraries.)

Searching a package also surfaces your organization's **live cooldown holds** for it — the exact unblock time, confirmed by your org's own blocked pull events — and the **Blocked & Cooldown** tab shows everything currently withheld org-wide: what, why, and when each cooldown lifts. (It only lists blocks that still apply — once a hold lapses or a malware flag is removed upstream, the entry disappears.) Publish dates always come from the public registries (npmjs.org, PyPI, Maven Central).

Everything is proxied and cached server-side: browsers never need credentials or direct internet access, which makes it suitable for firewalled corporate networks. The server authenticates to Chainguard with an **assumable identity** (OIDC) — no long-lived secrets in the cluster.

> This software is provided **as is**, without warranty of any kind — see [License](#license). It is a community tool, not an official Chainguard product.

---

## Install on Kubernetes (GKE or any cluster)

Prerequisites: [`chainctl`](https://edu.chainguard.dev/chainguard/chainctl-usage/how-to-install-chainctl/) (logged in as an org **Owner**), `kubectl`, `docker`, and a Chainguard organization with Libraries enabled.

Set your values once — every command below uses them:

```bash
export CHAINGUARD_ORG="<your-chainguard-org>"      # e.g. example.com
export IMAGE="<your-registry>/cgr-dashboard:v1"    # e.g. registry.example.com/platform/cgr-dashboard:v1
```

### 1. Build and push the image

**No prebuilt or hosted images are published** — build from source and push to a registry your cluster can pull from:

```bash
docker build -t "$IMAGE" .
docker push "$IMAGE"
```

The image is the free `cgr.dev/chainguard/node:latest` plus three files — no `npm install`, no lockfile, nothing to vendor. If your build machine's architecture differs from your nodes (e.g. Apple Silicon → amd64 cluster), use buildx:

```bash
docker buildx build --platform linux/amd64 -t "$IMAGE" --push .
```

(If you host your fork on GitHub, `.github/workflows/build_push_container.yml` builds and pushes the same image to your fork's own GHCR on pushes to `main` — adapt or delete it for other registries/CI.)

### 2. Create the Chainguard identity for the dashboard

The dashboard runs as the Kubernetes service account `cgr-dashboard/cgr-dashboard` (namespace/name). Bind that subject to a Chainguard identity.

**GKE** (the issuer URL is public — nothing else needed):

```bash
export GKE_PROJECT="<gcp-project>" GKE_LOCATION="<region-or-zone>" GKE_CLUSTER="<cluster-name>"

chainctl iam identities create cgr-dashboard \
  --parent="$CHAINGUARD_ORG" \
  --identity-issuer="https://container.googleapis.com/v1/projects/$GKE_PROJECT/locations/$GKE_LOCATION/clusters/$GKE_CLUSTER" \
  --subject="system:serviceaccount:cgr-dashboard:cgr-dashboard" \
  --role=viewer,libraries.javascript.pull,libraries.python.pull,libraries.java.pull
```

**Vanilla / on-prem Kubernetes** (issuer not reachable from the internet — export the cluster's JWKS instead):

```bash
chainctl iam identities create cgr-dashboard \
  --parent="$CHAINGUARD_ORG" \
  --identity-issuer="$(kubectl get --raw /.well-known/openid-configuration | jq -r .issuer)" \
  --issuer-keys="$(kubectl get --raw /openid/v1/jwks)" \
  --subject="system:serviceaccount:cgr-dashboard:cgr-dashboard" \
  --role=viewer,libraries.javascript.pull,libraries.python.pull,libraries.java.pull
```

> ⚠️ **JWKS-based identities are static and expire (default ~30 days)**, and clusters rotate their signing keys. Re-run the same command periodically (e.g. a monthly reminder or CI job) to refresh the keys.

Either command prints the identity ID (`<org-uidp>/<hex>`). Export it:

```bash
export CHAINGUARD_IDENTITY="<identity-id-from-output>"
```

Why these roles: `libraries.*.pull` lets the server read the library indexes; `viewer` lets it read your org's cooldown policy, policy bindings, and blocked-package events.

### 3. Deploy

Substitutes `$IMAGE`, `$CHAINGUARD_IDENTITY`, and `$CHAINGUARD_ORG` from above:

```bash
kubectl apply -f deploy/k8s/namespace.yaml -f deploy/k8s/serviceaccount.yaml
for f in deploy/k8s/deployment.yaml deploy/k8s/service.yaml deploy/k8s/networkpolicy.yaml; do
  envsubst < "$f" | kubectl apply -f -
done
```

If your registry needs pull credentials, add an `imagePullSecrets` entry to `deploy/k8s/serviceaccount.yaml`.

### 4. Open it

```bash
kubectl -n cgr-dashboard port-forward svc/cgr-dashboard 3000:80
open http://localhost:3000
```

Check `http://localhost:3000/readyz` — you want `"tokens":{"consoleApi":true,"registry":true}`. The malware mirror (400k+ entries) warms in the background on first start — typically a few minutes, up to ~an hour when the upstream API is busy. The dashboard is fully usable meanwhile: the UI shows a notice and per-package checks fall back to live API queries until the mirror is warm.

For real use, put it behind your internal ingress (`deploy/k8s/ingress.yaml` is a template). **The app has no login** — it is read-only status information intended to sit behind your network controls (internal ingress class, VPN, IAP, …).

### How the auth works

```
Pod ── projected ServiceAccount token (aud: issuer.enforce.dev)
 │
 ├─► issuer.enforce.dev/sts/exchange ──► Bearer token ──► console-api.enforce.dev
 │                                                        (policy, cooldown, blocked, malware status)
 └─► HTTP Basic (identity-id : projected token) ────────► libraries.cgr.dev
                                                          (npm / Maven / PyPI indexes)
```

No secrets are stored anywhere: the kubelet rotates the projected token, and Chainguard's issuer exchanges it on the fly. `chainctl` is **not** required inside the cluster.

### Architecture

![Architecture diagram](docs/architecture.svg)

<details>
<summary>Diagram source (generated from <code>docs/architecture.d2</code> — render with <code>d2 docs/architecture.d2 docs/architecture.svg</code>)</summary>

```d2
# Chainguard Libraries Engineering Dashboard — generalized architecture
# Render: d2 docs/architecture.d2 docs/architecture.svg

direction: right

engineer: "Engineers\n(browser, anonymous)" {
  shape: person
}

admin: "Platform admin\n(one-time setup, chainctl)" {
  shape: person
  style.stroke-dash: 3
}

network: "Corporate network / Kubernetes cluster" {
  ingress: "Ingress / edge\nTLS + access control\n(VPN · IAP · internal LB)"

  pod: "Dashboard Deployment (N replicas — zero npm deps, no chainctl, no DB)" {
    spa: "index.html\nsingle-file SPA"
    routes: "API routes\nstatus · policy · proxies"
    tokens: "Token manager\nSTS exchange + refresh"
    cache: "In-memory caches\nTTL + LRU, per replica"
    mirror: "Malware blocklist mirror\n~400k entries in RAM"
    sync: "Background sync\n10 min delta · 24 h rebuild"

    routes -> cache: read-through
    sync -> mirror: upsert / swap
    routes -> mirror: instant lookups
  }

  sa: "Projected ServiceAccount token\naud: issuer.enforce.dev\n(kubelet-rotated file)" {
    shape: page
  }

  pod.tokens <- sa: reads
}

chainguard: "Chainguard platform" {
  sts: "issuer.enforce.dev\nOIDC STS exchange"
  api: "console-api.enforce.dev\npolicy · policy bindings\nblocked events · malware blocklist"
  libs: "libraries.cgr.dev\nnpm / java / python indexes\n(Basic auth realm)"
  iam: "IAM: assumable identity\nissuer + subject → roles:\nviewer, libraries.*.pull"
}

public: "Public registries" {
  npm: "registry.npmjs.org"
  pypi: "pypi.org"
  maven: "repo1.maven.org\nsearch.maven.org"
}

engineer -> network.ingress: "HTTPS\n(no login — network-controlled)"
network.ingress -> network.pod.spa: HTTP

network.pod.tokens -> chainguard.sts: "projected token\n→ Bearer token" {
  style.animated: true
}
network.pod.routes -> chainguard.api: "Bearer\n(policy, blocked events)"
network.pod.sync -> chainguard.api: "Bearer\n(blocklist pages)"
network.pod.routes -> chainguard.libs: "Basic\nidentity-id : projected token\n(registry exchanges it itself)"
network.pod.routes -> public: "cached metadata proxy\n(browser never calls out)"

admin -> chainguard.iam: "chainctl iam identities create\n(bind cluster issuer + SA subject)" {
  style.stroke-dash: 3
}
chainguard.iam -> chainguard.sts: trust {
  style.stroke-dash: 3
}

legend: "Data freshness (per replica):\nmalware mirror — 10 min delta, 24 h rebuild · blocked events — 60 s\npolicy — 5 min · CGR indexes — 2 min · public metadata — 10 min\n\nNo secrets at rest: auth is the kubelet-rotated projected token, exchanged on the fly." {
  shape: text
  near: bottom-center
  style.font-size: 14
  style.italic: true
}
```

</details>

---

## Quick start without Kubernetes (docker compose)

Uses short-lived tokens minted from your own `chainctl` login — fine for a laptop, not for a shared deployment:

```bash
export CHAINGUARD_ORG="<your-chainguard-org>"
export PLATFORM_API_TOKEN=$(chainctl auth token --audience https://console-api.enforce.dev)
eval "$(chainctl auth pull-token create --repository=javascript --parent=$CHAINGUARD_ORG --ttl=720h -o json \
  | jq -r '"export CGR_PULL_USER=\(.identity_id)\nexport CGR_PULL_TOKEN=\(.token)"')"

docker compose up --build   # builds the image locally — nothing is pulled from a hosted registry
```

Note: a pull token is scoped to one ecosystem. To browse Maven and PyPI too, grant the pull-token identity the other roles once:

```bash
chainctl iam role-bindings create --identity="$CGR_PULL_USER" --role=libraries.python.pull --parent=$CHAINGUARD_ORG
chainctl iam role-bindings create --identity="$CGR_PULL_USER" --role=libraries.java.pull   --parent=$CHAINGUARD_ORG
```

(`PLATFORM_API_TOKEN` expires within the hour — restart with a fresh one, or run the server directly with `USE_CHAINCTL=1` so it re-mints tokens itself: see Development.)

---

## Enterprise network notes

- **All outbound calls are made by the server**, never the browser. Allow egress (TCP 443) from the pod to: `issuer.enforce.dev`, `console-api.enforce.dev`, `libraries.cgr.dev`, `registry.npmjs.org`, `pypi.org`, `repo1.maven.org`, `search.maven.org`. `deploy/k8s/networkpolicy.yaml` includes a Cilium FQDN variant.
- **Corporate HTTP proxy**: set `NODE_USE_ENV_PROXY=1` plus the usual `HTTPS_PROXY` / `NO_PROXY` env vars on the Deployment.
- Responses are cached in-memory (registry metadata ~10 min, Chainguard indexes ~2 min, policy ~5 min, blocked events ~60 s), and the full malware blocklist is mirrored in-process and refreshed incrementally every 10 minutes — comfortable headroom for hundreds of engineers on a single small pod.
- **Malware verdicts are verified live on hit**: mirror syncs only ever add entries, so a package un-flagged upstream (a reversed false positive) would otherwise read as malware until the daily full rebuild. Instead, any search that hits the mirror re-checks that one package against the live blocklist API (memoized ~60 s) and reconciles the mirror — reversals show up in near-realtime, at the cost of one extra API call per blocked-package search per minute.

## Operations: the malware mirror and multiple replicas

Each replica holds its **own in-memory mirror** of the Chainguard malware blocklist and warms it independently — there is no shared state between pods.

- **Progress is observable per pod**: the warmup logs a `blocklist warmup starting` line, then `blocklist warmup progress` (percent, rows fetched/total, ETA) every ~15 s, then `blocklist sync complete`. The same numbers are exposed at `/readyz` under `blocklist.progress`, and the UI banner shows live percent/ETA with the replica name.
- **Cold pods still work**: while warming, per-package checks fall back to live API queries.
- **Multiple replicas**: `/readyz` (and the banner) reflect whichever pod answered — the `pod` field tells you which. Warmup starts are jittered up to 15 s so simultaneously created replicas don't hit the API in lockstep. Rolling updates (`maxUnavailable: 0`) keep a warm pod serving while its replacement warms.
- **Sizing**: the manifests default to 512Mi requests / 1536Mi limits with `NODE_OPTIONS=--max-old-space-size=1152`. The blocklist dataset grows over time and the daily rebuild transiently doubles the mirror in RAM — the headroom is deliberate. 1–2 replicas comfortably serve hundreds of engineers thanks to server-side caching.

## Caching & data sync

All caching is in-process (per replica); nothing needs manual invalidation — every class of data either expires on a short TTL or is refreshed by a background sync:

| Data | Source | Freshness |
|---|---|---|
| Public registry metadata (npm / PyPI / Maven Central) | proxied | TTL 10 min (LRU, byte-capped) |
| Chainguard Libraries indexes (`/api/cgr*`) | proxied | TTL 2 min — availability flips show up fast when a cooldown ends |
| Org policy + bindings (`/api/policy`) | console-api | TTL 5 min |
| Blocked pull events (`/api/blocked-packages`) | console-api | TTL 60 s — powers the live unblock countdowns |
| Malware blocklist mirror | console-api | incremental sync every 10 min (fetches only entries newer than the latest held, with a 1 h overlap); full rebuild-and-swap every 24 h; page failures retry with backoff |
| Maven POM dates | repo1.maven.org | TTL 24 h (immutable once published) |

Restarting a pod drops all caches; the mirror re-warms in the background (progress in logs and `/readyz`) while per-package checks go live to the API. Tunables: `BLOCKLIST_SYNC_INTERVAL`, `BLOCKLIST_FULL_RESYNC_INTERVAL`.

## Configuration reference

| Env var | Purpose | Default |
|---|---|---|
| `PORT` | Listen port | `3000` |
| `CHAINGUARD_ORG` | Your org (name or UIDP) — scopes policy + blocked-package views | required |
| `CHAINGUARD_IDENTITY` | Assumable identity UIDP (in-cluster auth) | — |
| `SA_TOKEN_PATH` | Projected token file | `/var/run/secrets/chainguard/token` |
| `PLATFORM_API_TOKEN` | Dev fallback: pre-minted console-api Bearer token | — |
| `CGR_PULL_USER` / `CGR_PULL_TOKEN` | Dev fallback: pull-token Basic credentials for libraries.cgr.dev | — |
| `USE_CHAINCTL` | Dev fallback: `1` = mint tokens via local `chainctl` | `0` |
| `BLOCKLIST_SYNC_INTERVAL` | Malware mirror refresh (`10m`, `1h`, or `off`) | `10m` |
| `BLOCKLIST_FULL_RESYNC_INTERVAL` | Full mirror rebuild | `24h` |

## Development

Requires Node.js ≥ 20 (no npm dependencies). With a logged-in `chainctl`:

```bash
CHAINGUARD_ORG="<your-chainguard-org>" USE_CHAINCTL=1 \
CGR_PULL_USER="<pull-token-id>" CGR_PULL_TOKEN="<pull-token-secret>" \
node server.js
```

`USE_CHAINCTL=1` covers the console-api token; the pull-token pair covers the registry (mint one with `chainctl auth pull-token create --repository=javascript --parent=<org>`). Set `BLOCKLIST_SYNC_INTERVAL=off` to skip the mirror warmup while iterating (per-package checks then hit the API live).

## License

[Apache-2.0](LICENSE). Provided **“AS IS”, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND** — see sections 7 and 8 of the license. Chainguard, cgr.dev, and related marks belong to Chainguard, Inc; this project is not affiliated with or endorsed by Chainguard.
