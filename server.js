// Chainguard Libraries status dashboard — server.
//
// Zero-dependency Node.js (>=20). Serves the SPA (index.html) and proxies all
// Chainguard + public-registry calls server-side so browsers inside firewalled
// networks never need direct egress or credentials.
//
// Auth model (no user credentials anywhere):
//   console-api  → Bearer token, minted via OIDC STS exchange from the pod's
//                  projected service-account token (or env/chainctl in dev).
//   libraries.cgr.dev → HTTP Basic where username = assumable identity UIDP and
//                  password = an OIDC identity token with aud issuer.enforce.dev
//                  (the projected SA token in-cluster, or a pull token in dev);
//                  the registry performs the STS exchange itself.
//
// Run locally: see README "Development" (chainctl login + a pull token).

import http from 'node:http';
import { readFile, stat } from 'node:fs/promises';
import { execFile } from 'node:child_process';
import { hostname } from 'node:os';

// ── Config ────────────────────────────────────────────────────────────────────

const PORT = Number(process.env.PORT) || 3000;
const CONSOLE_API = process.env.CHAINGUARD_API || 'https://console-api.enforce.dev';
const ISSUER = process.env.CHAINGUARD_ISSUER || 'https://issuer.enforce.dev';
const LIBRARIES = process.env.CHAINGUARD_LIBRARIES || 'https://libraries.cgr.dev';

const CHAINGUARD_ORG = process.env.CHAINGUARD_ORG || '';            // org name or UIDP
const CHAINGUARD_IDENTITY = process.env.CHAINGUARD_IDENTITY || '';  // assumable identity UIDP
const SA_TOKEN_PATH = process.env.SA_TOKEN_PATH || '/var/run/secrets/chainguard/token';

// Dev fallbacks (never set these in-cluster):
const ENV_PLATFORM_TOKEN = process.env.PLATFORM_API_TOKEN || '';
const ENV_PULL_USER = process.env.CGR_PULL_USER || '';
const ENV_PULL_TOKEN = process.env.CGR_PULL_TOKEN || '';
const USE_CHAINCTL = process.env.USE_CHAINCTL === '1';

function parseDuration(s, fallbackMs) {
  const m = /^(\d+)(ms|s|m|h)?$/.exec((s || '').trim());
  if (!m) return fallbackMs;
  const mult = { ms: 1, s: 1000, m: 60000, h: 3600000 }[m[2] || 's'];
  return Number(m[1]) * mult;
}
const SYNC_INTERVAL = parseDuration(process.env.BLOCKLIST_SYNC_INTERVAL, 10 * 60000);
const FULL_RESYNC_INTERVAL = parseDuration(process.env.BLOCKLIST_FULL_RESYNC_INTERVAL, 24 * 3600000);

const UPSTREAM_TIMEOUT = 10000;
const htmlPath = new URL('./index.html', import.meta.url);
const POD_NAME = process.env.HOSTNAME || hostname();

// Client eco param → blocklist ecosystem value (as stored by the API).
const ECO_DB = { npm: 'npm', maven: 'Maven', pypi: 'PyPI' };
// Blocklist ecosystem value → policy ecosystem enum.
const ECO_POLICY = { npm: 'JAVASCRIPT', PyPI: 'PYTHON', Maven: 'JAVA' };
const POLICY_TO_DB = { JAVASCRIPT: 'npm', PYTHON: 'PyPI', JAVA: 'Maven' };

// ── Logging ───────────────────────────────────────────────────────────────────

function log(level, msg, fields) {
  const line = { ts: new Date().toISOString(), level, msg, ...(fields || {}) };
  (level === 'error' ? console.error : console.log)(JSON.stringify(line));
}

// ── Token manager ─────────────────────────────────────────────────────────────

function jwtPayload(token) {
  try {
    return JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString());
  } catch { return null; }
}
function jwtExpiryMs(token) {
  const p = jwtPayload(token);
  return p?.exp ? p.exp * 1000 : null;
}

async function readProjectedToken() {
  return (await readFile(SA_TOKEN_PATH, 'utf8')).trim();
}

function chainctlToken(audience) {
  return new Promise((resolve, reject) => {
    execFile('chainctl', ['auth', 'token', '--audience', audience], { timeout: 20000 }, (err, stdout, stderr) => {
      if (err) return reject(new Error(`chainctl: ${(stderr || err.message).trim().slice(0, 200)}`));
      const tok = stdout.trim();
      tok ? resolve(tok) : reject(new Error('chainctl returned an empty token'));
    });
  });
}

async function stsExchange(audience) {
  const idToken = await readProjectedToken();
  const url = `${ISSUER}/sts/exchange?aud=${encodeURIComponent(audience)}&identity=${encodeURIComponent(CHAINGUARD_IDENTITY)}`;
  const res = await fetch(url, {
    headers: { Authorization: `Bearer ${idToken}` },
    signal: AbortSignal.timeout(UPSTREAM_TIMEOUT),
  });
  if (!res.ok) throw new Error(`STS exchange HTTP ${res.status}: ${(await res.text().catch(() => '')).slice(0, 200)}`);
  const data = await res.json();
  if (!data.token) throw new Error('STS exchange returned no token');
  return data.token;
}

const tokenState = { token: null, expiresAt: 0, inflight: null, lastError: null };

// Bearer token for console-api. Sources, in order: static env token (dev),
// STS exchange via projected SA token (production), chainctl (opt-in dev).
async function consoleApiToken({ force = false } = {}) {
  const now = Date.now();
  if (!force && tokenState.token && tokenState.expiresAt - now > 2 * 60000) return tokenState.token;
  if (tokenState.inflight) return tokenState.inflight;

  tokenState.inflight = (async () => {
    try {
      let token = null;
      const envExp = ENV_PLATFORM_TOKEN ? jwtExpiryMs(ENV_PLATFORM_TOKEN) : null;
      const envUsable = ENV_PLATFORM_TOKEN && !(envExp && envExp < Date.now() + 60000);
      if (envUsable) {
        token = ENV_PLATFORM_TOKEN;
      } else if (CHAINGUARD_IDENTITY) {
        token = await stsExchange(CONSOLE_API);
      } else if (USE_CHAINCTL) {
        token = await chainctlToken(CONSOLE_API);
      } else if (ENV_PLATFORM_TOKEN) {
        log('warn', 'PLATFORM_API_TOKEN is expired and no other token source is configured');
        token = ENV_PLATFORM_TOKEN;
      } else {
        throw new Error('no token source: set CHAINGUARD_IDENTITY (+ projected token), PLATFORM_API_TOKEN, or USE_CHAINCTL=1');
      }
      tokenState.token = token;
      tokenState.expiresAt = jwtExpiryMs(token) || (Date.now() + 10 * 60000);
      tokenState.lastError = null;
      return token;
    } catch (err) {
      tokenState.lastError = err.message;
      throw err;
    } finally {
      tokenState.inflight = null;
    }
  })();
  return tokenState.inflight;
}

function consoleApiTokenOk() {
  return !!(tokenState.token && tokenState.expiresAt > Date.now());
}

// Basic credentials for libraries.cgr.dev. Username:password where password is
// an identity token with aud issuer.enforce.dev — projected SA token in-cluster,
// pull token in dev. The registry exchanges it itself (Basic-only realm).
const registryCredState = { header: null, refreshAt: 0 };

async function registryAuthHeader() {
  if (ENV_PULL_USER && ENV_PULL_TOKEN) {
    return 'Basic ' + Buffer.from(`${ENV_PULL_USER}:${ENV_PULL_TOKEN}`).toString('base64');
  }
  if (CHAINGUARD_IDENTITY) {
    const now = Date.now();
    if (registryCredState.header && now < registryCredState.refreshAt) return registryCredState.header;
    const idToken = await readProjectedToken(); // kubelet rotates the file
    registryCredState.header = 'Basic ' + Buffer.from(`${CHAINGUARD_IDENTITY}:${idToken}`).toString('base64');
    registryCredState.refreshAt = now + 60000;
    return registryCredState.header;
  }
  return null;
}

async function registryCredsOk() {
  try { return !!(await registryAuthHeader()); } catch { return false; }
}

// ── Cache (in-memory, TTL + byte-capped LRU) ─────────────────────────────────
// CacheStore interface: get(key) / set(key, value, ttlMs, sizeHint) / clear().
// A Valkey-backed implementation can replace MemoryCache without touching
// callers — keys are already namespaced by instance.

class MemoryCache {
  constructor({ maxBytes = 32 * 1024 * 1024, maxEntries = 500 } = {}) {
    this.map = new Map();
    this.bytes = 0;
    this.maxBytes = maxBytes;
    this.maxEntries = maxEntries;
  }
  get(key) {
    const e = this.map.get(key);
    if (!e) return undefined;
    if (e.expiresAt < Date.now()) { this.map.delete(key); this.bytes -= e.size; return undefined; }
    this.map.delete(key); this.map.set(key, e); // refresh LRU position
    return e.value;
  }
  set(key, value, ttlMs, sizeHint) {
    const size = sizeHint ?? (typeof value === 'string' ? value.length * 2 : 1024);
    const old = this.map.get(key);
    if (old) { this.map.delete(key); this.bytes -= old.size; }
    this.map.set(key, { value, size, expiresAt: Date.now() + ttlMs });
    this.bytes += size;
    while ((this.bytes > this.maxBytes || this.map.size > this.maxEntries) && this.map.size > 1) {
      const oldest = this.map.keys().next().value;
      const ev = this.map.get(oldest);
      this.map.delete(oldest);
      this.bytes -= ev.size;
    }
  }
  clear() { this.map.clear(); this.bytes = 0; }
}

const caches = {
  npmMeta:  new MemoryCache({ maxBytes: 48 * 1024 * 1024, maxEntries: 150 }),
  pypiMeta: new MemoryCache({ maxBytes: 24 * 1024 * 1024, maxEntries: 150 }),
  cgr:      new MemoryCache({ maxBytes: 48 * 1024 * 1024, maxEntries: 200 }),
  maven:    new MemoryCache({ maxBytes: 16 * 1024 * 1024, maxEntries: 400 }),
  api:      new MemoryCache({ maxBytes: 16 * 1024 * 1024, maxEntries: 200 }),  // policy, blocked-packages
  liveMal:  new MemoryCache({ maxBytes: 8 * 1024 * 1024,  maxEntries: 2000 }), // cold-start per-name checks
};

const TTL = {
  publicMeta: 10 * 60000,
  cgr: 2 * 60000,
  mavenDates: 24 * 3600000,
  policy: 5 * 60000,
  blocked: 60000,
  liveMal: 60000,
  notFound: 60000,
};

// ── Upstream fetch helpers ────────────────────────────────────────────────────

async function fetchUpstream(url, opts = {}) {
  return fetch(url, { ...opts, signal: AbortSignal.timeout(opts.timeout || UPSTREAM_TIMEOUT) });
}

// console-api GET with Bearer auth; one forced token refresh + retry on 401.
async function consoleApiGet(pathAndQuery, { timeout } = {}) {
  let token = await consoleApiToken();
  let res = await fetchUpstream(`${CONSOLE_API}${pathAndQuery}`, { headers: { Authorization: `Bearer ${token}` }, timeout });
  if (res.status === 401) {
    token = await consoleApiToken({ force: true });
    res = await fetchUpstream(`${CONSOLE_API}${pathAndQuery}`, { headers: { Authorization: `Bearer ${token}` }, timeout });
  }
  return res;
}

// Paginated console-api list walk with retry on transient failures.
async function consoleApiList(path, params, { itemsKey = 'items', maxPages = 1000, pageSize = 1000, onPage } = {}) {
  let pageToken = '';
  const all = [];
  for (let page = 0; page < maxPages; page++) {
    const q = new URLSearchParams(params);
    q.set('page_size', String(pageSize));
    if (pageToken) q.set('page_token', pageToken);
    let res;
    for (let attempt = 1; ; attempt++) {
      try {
        res = await consoleApiGet(`${path}?${q}`, { timeout: 30000 });
      } catch (err) {
        // Network error / timeout — retry like a transient 5xx.
        if (attempt <= 3) {
          log('warn', 'console-api fetch error, retrying', { path, error: err.message, attempt });
          await new Promise(r => setTimeout(r, 1000 * attempt));
          continue;
        }
        throw err;
      }
      if (res.ok) break;
      const body = (await res.text().catch(() => '')).slice(0, 300);
      if ((res.status >= 500 || res.status === 429) && attempt <= 3) {
        log('warn', 'console-api transient error, retrying', { path, status: res.status, attempt });
        await new Promise(r => setTimeout(r, 1000 * attempt));
        continue;
      }
      throw new Error(`console-api ${path} HTTP ${res.status}: ${body}`);
    }
    const data = await res.json();
    const items = data[itemsKey] || [];
    all.push(...items);
    if (onPage) onPage(items, data);
    pageToken = data.nextPageToken || '';
    if (!pageToken || items.length === 0) break;
  }
  return all;
}

// ── Org resolution ────────────────────────────────────────────────────────────

const orgState = { uidp: null, name: CHAINGUARD_ORG, error: null };

async function orgUidp() {
  if (orgState.uidp) return orgState.uidp;
  if (!CHAINGUARD_ORG) throw new Error('CHAINGUARD_ORG is not set');
  if (/^[0-9a-f]{40}(\/[0-9a-f]+)*$/.test(CHAINGUARD_ORG)) {
    orgState.uidp = CHAINGUARD_ORG;
    return orgState.uidp;
  }
  const res = await consoleApiGet(`/iam/v1/groups?name=${encodeURIComponent(CHAINGUARD_ORG)}`);
  if (!res.ok) throw new Error(`org lookup HTTP ${res.status}`);
  const data = await res.json();
  const hit = (data.items || []).find(g => g.name === CHAINGUARD_ORG);
  if (!hit) throw new Error(`organization "${CHAINGUARD_ORG}" not found (or identity lacks access)`);
  orgState.uidp = hit.id;
  log('info', 'resolved organization', { name: CHAINGUARD_ORG, uidp: hit.id });
  return orgState.uidp;
}

// ── Blocklist mirror ──────────────────────────────────────────────────────────
// Full malware blocklist mirrored into Maps for instant lookups and bulk checks.
// Names → { packageWide: blockedAtISO|null, versions: Map<version, blockedAtISO> }.
// While cold, per-name checks fall back to live package_name= API queries.

const ECOSYSTEMS = ['npm', 'PyPI', 'Maven'];

const mirror = {
  data: Object.fromEntries(ECOSYSTEMS.map(e => [e, new Map()])),
  maxBlockedAt: Object.fromEntries(ECOSYSTEMS.map(e => [e, ''])),
  warm: Object.fromEntries(ECOSYSTEMS.map(e => [e, false])),
  entries: 0,
  lastSyncAt: null,
  lastFullSyncAt: 0,
  syncing: false,
  lastError: null,
  // Warmup/rebuild progress; null outside a full sync. Each replica maintains
  // its own mirror, so this (and /readyz) is always per-pod.
  progress: null,
};

// Block dates are stored as integer epoch-days (V8 small ints — zero heap
// bytes per value) instead of 24-char ISO strings: at 400k+ entries and
// ~14k/day growth the string copies were the mirror's biggest cost. They are
// converted back to YYYY-MM-DD at the API edge (day precision is all the UI
// shows anyway).
const DAY_MS = 86400000;
function epochDay(iso) {
  const t = Date.parse(iso || '');
  return Number.isFinite(t) ? Math.floor(t / DAY_MS) : 0;
}
function epochDayISO(day) {
  return new Date(day * DAY_MS).toISOString().slice(0, 10);
}

function applyBlockEntry(map, it) {
  const name = it.packageName;
  if (!name) return;
  let e = map.get(name);
  if (!e) { e = { packageWide: null, versions: new Map() }; map.set(name, e); }
  const day = epochDay(it.blockedAt);
  if (it.scope === 'MALWARE_SCOPE_PACKAGE' || !it.version) {
    if (!e.packageWide || day > e.packageWide) e.packageWide = day;
  } else {
    const prev = e.versions.get(it.version);
    if (!prev || day > prev) e.versions.set(it.version, day);
  }
}

// Incremental: single walk from just before the newest entry we hold.
async function syncEcosystemDelta(eco) {
  const target = mirror.data[eco];
  let maxBlockedAt = mirror.maxBlockedAt[eco];
  const params = { ecosystem: eco };
  if (maxBlockedAt) {
    // 1h overlap; upserts are idempotent.
    params.since = new Date(new Date(maxBlockedAt).getTime() - 3600000).toISOString();
  }
  let count = 0;
  await consoleApiList('/libraries/v1/malware/blocklist', params, {
    pageSize: 500,
    onPage: (items) => {
      for (const it of items) {
        applyBlockEntry(target, it);
        if (it.blockedAt && it.blockedAt > maxBlockedAt) maxBlockedAt = it.blockedAt;
        count++;
      }
    },
  });
  mirror.maxBlockedAt[eco] = maxBlockedAt;
  return count;
}

async function runPool(tasks, concurrency, fn) {
  const queue = [...tasks];
  const errors = [];
  await Promise.all(Array.from({ length: Math.min(concurrency, queue.length) }, async () => {
    while (queue.length) {
      const t = queue.shift();
      try { await fn(t); } catch (err) { errors.push(err); }
    }
  }));
  return errors;
}

// Full rebuild: the API caps pages at 500 rows, so a plain walk over ~400k
// entries is many minutes of sequential requests. Split into monthly windows
// (dataset starts 2026-01) and fetch them concurrently, then swap atomically.
function monthlyWindows() {
  const wins = [];
  let cursor = new Date('2026-01-01T00:00:00Z');
  const end = new Date(Date.now() + 86400000);
  while (cursor < end) {
    const next = new Date(cursor);
    next.setUTCMonth(next.getUTCMonth() + 1);
    wins.push({ since: cursor.toISOString(), before: (next > end ? end : next).toISOString() });
    cursor = next;
  }
  return wins;
}

async function syncFull() {
  const targets = Object.fromEntries(ECOSYSTEMS.map(e => [e, new Map()]));
  const maxSeen = Object.fromEntries(ECOSYSTEMS.map(e => [e, '']));
  const counts = Object.fromEntries(ECOSYSTEMS.map(e => [e, 0]));
  const tasks = [];
  for (const eco of ECOSYSTEMS) for (const w of monthlyWindows()) tasks.push({ eco, w });

  // Prefetch per-ecosystem totals (3 cheap page_size=1 calls) so progress can
  // report a real percentage and ETA instead of just window counts.
  let rowsTotal = 0;
  try {
    const totals = await Promise.all(ECOSYSTEMS.map(async eco => {
      const res = await consoleApiGet(`/libraries/v1/malware/blocklist?${new URLSearchParams({ ecosystem: eco, page_size: '1' })}`);
      return res.ok ? Number((await res.json()).totalCount || 0) : 0;
    }));
    rowsTotal = totals.reduce((a, b) => a + b, 0);
  } catch { /* percent falls back to windows-done ratio */ }

  const progress = mirror.progress = {
    startedAt: new Date().toISOString(),
    windowsTotal: tasks.length, windowsDone: 0,
    rowsFetched: 0, rowsTotal,
    percent: 0, etaSeconds: null,
  };
  log('info', 'blocklist warmup starting', { windows: tasks.length, rowsTotal, concurrency: 6, pod: POD_NAME });

  let lastLogAt = Date.now();
  const noteProgress = (force = false) => {
    const elapsed = (Date.now() - Date.parse(progress.startedAt)) / 1000;
    const frac = progress.rowsTotal > 0 ? progress.rowsFetched / progress.rowsTotal
      : progress.windowsTotal > 0 ? progress.windowsDone / progress.windowsTotal : 0;
    progress.percent = Math.min(99, Math.floor(frac * 100));
    progress.etaSeconds = frac > 0.02 ? Math.max(0, Math.round(elapsed / frac - elapsed)) : null;
    if (force || Date.now() - lastLogAt >= 15000) {
      lastLogAt = Date.now();
      log('info', 'blocklist warmup progress', {
        percent: progress.percent, fetched: progress.rowsFetched, total: progress.rowsTotal,
        windowsDone: progress.windowsDone, windowsTotal: progress.windowsTotal,
        etaSeconds: progress.etaSeconds, elapsedSeconds: Math.round(elapsed),
      });
    }
  };

  const errors = await runPool(tasks, 6, async ({ eco, w }) => {
    await consoleApiList('/libraries/v1/malware/blocklist',
      { ecosystem: eco, since: w.since, before: w.before }, {
        pageSize: 500,
        onPage: (items) => {
          for (const it of items) {
            applyBlockEntry(targets[eco], it);
            if (it.blockedAt && it.blockedAt > maxSeen[eco]) maxSeen[eco] = it.blockedAt;
            counts[eco]++;
          }
          progress.rowsFetched += items.length;
          noteProgress();
        },
      });
    progress.windowsDone++;
    noteProgress();
  });
  if (errors.length) throw new Error(`${errors.length} window(s) failed: ${errors[0].message}`);
  for (const eco of ECOSYSTEMS) {
    mirror.data[eco] = targets[eco];
    mirror.maxBlockedAt[eco] = maxSeen[eco];
    mirror.warm[eco] = true;
  }
  return Object.values(counts).reduce((a, b) => a + b, 0);
}

async function runBlocklistSync({ full }) {
  if (mirror.syncing) return;
  try {
    await consoleApiToken();
  } catch (err) {
    mirror.lastError = `no console-api credentials (${err.message})`;
    return; // no point walking pages without a token; retried next interval
  }
  mirror.syncing = true;
  const started = Date.now();
  try {
    // One failing walk must not abort the others.
    const settled = full
      ? await Promise.allSettled([syncFull()])
      : await Promise.allSettled(ECOSYSTEMS.map(e => syncEcosystemDelta(e)));
    const failures = settled
      .map((r, i) => r.status === 'rejected' ? `${full ? 'full' : ECOSYSTEMS[i]}: ${r.reason.message}` : null)
      .filter(Boolean);
    mirror.entries = ECOSYSTEMS.reduce((s, e) => {
      let n = 0;
      for (const v of mirror.data[e].values()) n += v.versions.size + (v.packageWide ? 1 : 0);
      return s + n;
    }, 0);
    mirror.lastSyncAt = new Date().toISOString();
    if (full && failures.length === 0) mirror.lastFullSyncAt = Date.now();
    mirror.lastError = failures.length ? failures.join('; ') : null;
    const fetched = settled.reduce((a, r) => a + (r.status === 'fulfilled' ? r.value : 0), 0);
    if (failures.length) log('error', 'blocklist sync partially failed', { full, failures, entries: mirror.entries });
    else log('info', 'blocklist sync complete', {
      full, seconds: Math.round((Date.now() - started) / 1000), fetched, entries: mirror.entries,
    });
  } finally {
    mirror.syncing = false;
    mirror.progress = null;
  }
}

function scheduleBlocklistSync() {
  if ((process.env.BLOCKLIST_SYNC_INTERVAL || '').toLowerCase() === 'off') {
    log('info', 'blocklist mirror sync disabled; per-package checks go live to the API');
    return;
  }
  const jitter = () => 1 + (Math.random() - 0.5) * 0.2;
  // Stagger warmup starts so simultaneously-created replicas don't hit the API
  // in lockstep (only when running with an in-cluster identity).
  const startDelay = CHAINGUARD_IDENTITY ? Math.random() * 15000 : 0;
  setTimeout(() => runBlocklistSync({ full: true }), startDelay).unref();
  setInterval(() => {
    const allWarm = ECOSYSTEMS.every(e => mirror.warm[e]);
    const full = !allWarm || (Date.now() - mirror.lastFullSyncAt > FULL_RESYNC_INTERVAL * jitter());
    runBlocklistSync({ full });
  }, SYNC_INTERVAL * jitter()).unref();
}

// Minimal public payload: membership + dates only. malid / reason / description
// / source are intentionally never exposed by this server.
function malwareEntryPublic(entry) {
  if (!entry) return null;
  const versions = {};
  let maxDay = entry.packageWide || 0;
  for (const [v, day] of entry.versions) {
    versions[v] = epochDayISO(day);
    if (day > maxDay) maxDay = day;
  }
  return {
    blocked: true,
    packageWide: !!entry.packageWide,
    blockedAt: maxDay ? epochDayISO(maxDay) : null,
    versions,
  };
}

// Live exact-name blocklist query, memoized briefly. Serves per-name checks
// while the mirror is cold, and verifies warm-mirror positives (below).
async function liveMalwareEntry(ecoDb, name) {
  const memoKey = `${ecoDb}:${name}`;
  const memo = caches.liveMal.get(memoKey);
  if (memo !== undefined) return memo;
  const items = await consoleApiList('/libraries/v1/malware/blocklist',
    { ecosystem: ecoDb, package_name: name }, { pageSize: 500, maxPages: 3 });
  let entry = null;
  if (items.length) {
    const m = new Map();
    for (const it of items) applyBlockEntry(m, it);
    entry = m.get(name) || null;
  }
  caches.liveMal.set(memoKey, entry, TTL.liveMal);
  return entry;
}

async function malwareLookup(ecoDb, name) {
  if (mirror.warm[ecoDb]) {
    const cached = mirror.data[ecoDb].get(name) || null;
    if (!cached) return { entry: null, stale: false };
    // A warm hit can be stale in one direction only: delta syncs never remove
    // entries, so un-flagged packages linger until the next full resync (up
    // to 24h). Confirm positives against the live API and reconcile the
    // mirror so blocked-packages' activeNow reflects the reversal too.
    try {
      const entry = await liveMalwareEntry(ecoDb, name);
      if (entry) mirror.data[ecoDb].set(name, entry);
      else mirror.data[ecoDb].delete(name);
      return { entry, stale: false };
    } catch (err) {
      log('warn', 'live malware verify failed, serving mirror entry', { package: name, error: err.message });
      return { entry: cached, stale: false };
    }
  }
  // Cold mirror: live query is the only source; failures propagate to the
  // handler, which degrades to { blocked:false, degraded:true }.
  return { entry: await liveMalwareEntry(ecoDb, name), stale: true };
}

// ── Policy + blocked packages ─────────────────────────────────────────────────

const DEFAULT_COOLDOWN_DAYS = 7; // Chainguard system default when no custom binding

function normalizeMode(mode) {
  if (mode === 'LIBRARY_POLICY_BINDING_MODE_ENFORCED') return 'ENFORCED';
  if (mode === 'LIBRARY_POLICY_BINDING_MODE_LOG') return 'LOG';
  return mode || 'UNKNOWN';
}

async function policyData() {
  const cached = caches.api.get('policy');
  if (cached) return cached;
  const parent = await orgUidp();
  const [bindings, policies] = await Promise.all([
    consoleApiList('/libraries/v1/policy-bindings', { parent_id: parent }),
    consoleApiList('/libraries/v1/policies', { parent_id: parent }),
  ]);
  const byId = new Map(policies.map(p => [p.id, p]));
  const ecosystems = {};
  for (const ecoEnum of ['JAVASCRIPT', 'PYTHON', 'JAVA']) {
    const binding = bindings.find(b => b.ecosystem === ecoEnum);
    const policy = binding ? byId.get(binding.policy) : null;
    ecosystems[ecoEnum] = binding ? {
      bound: true,
      mode: normalizeMode(binding.mode),
      policyName: policy?.name || null,
      // Unset cooldownDays inherits the system default (7); 0 disables the gate.
      cooldownDays: policy?.cooldownDays ?? DEFAULT_COOLDOWN_DAYS,
      blockList: (policy?.blockList || []).map(b => b.purl),
      allowList: (policy?.allowList || []).map(a => ({
        purl: a.purl,
        bypassCooldown: !!a.bypassCooldown,
        bypassMalware: !!a.bypassMalware,
      })),
    } : {
      bound: false,
      mode: 'DEFAULT',
      policyName: null,
      cooldownDays: DEFAULT_COOLDOWN_DAYS,
      blockList: [],
      allowList: [],
    };
  }
  const result = { fetchedAt: new Date().toISOString(), org: orgState.name, ecosystems };
  caches.api.set('policy', result, TTL.policy);
  return result;
}

// purl → { name, version } (name includes namespace, e.g. "@scope/pkg" or "group/artifact").
function parsePurl(purl) {
  const m = /^pkg:[^/]+\/(.+)$/.exec(purl || '');
  if (!m) return { name: purl || '', version: '' };
  let rest = m[1];
  const qIdx = rest.search(/[?#]/);
  if (qIdx >= 0) rest = rest.slice(0, qIdx);
  const atIdx = rest.lastIndexOf('@');
  let name = rest, version = '';
  if (atIdx > 0) { name = rest.slice(0, atIdx); version = rest.slice(atIdx + 1); }
  try { name = decodeURIComponent(name); version = decodeURIComponent(version); } catch {}
  return { name, version };
}

const BLOCKED_EVENTS_CAP = 5000;

async function blockedPackagesData() {
  const cached = caches.api.get('blocked');
  if (cached) return cached;
  const parent = await orgUidp();
  let truncated = false;
  let totalCount = 0;
  const items = [];
  await consoleApiList('/libraries/v1/blocked-packages', { parent_id: parent }, {
    pageSize: 1000,
    maxPages: Math.ceil(BLOCKED_EVENTS_CAP / 1000),
    onPage: (page, data) => {
      totalCount = Number(data.totalCount || 0);
      items.push(...page);
    },
  });
  if (totalCount > items.length) truncated = true;
  const rows = items.slice(0, BLOCKED_EVENTS_CAP).map(ev => {
    const { name, version } = parsePurl(ev.purl);
    return {
      purl: ev.purl,
      name, version,
      ecosystem: ev.ecosystem,                 // JAVASCRIPT | PYTHON | JAVA
      mode: normalizeMode(ev.mode),
      reason: ev.reason,                       // cooldown | malware | policy
      publishDate: ev.publishDate || null,
      cooldownDays: ev.cooldownDays ?? null,
      unblocksAt: ev.unblocksAt || null,
      firstBlockedAt: ev.firstBlockedAt || null,
      lastBlockedAt: ev.lastBlockedAt || null,
      attemptCount: ev.attemptCount || 0,
    };
  });
  // Annotate each event with whether it would still block a pull today:
  //   cooldown → unblocksAt in the future
  //   malware  → (package, version) still on the blocklist mirror (null while cold)
  //   policy   → purl still matched by the bound policy's block list
  const policy = await policyData().catch(() => null);
  for (const row of rows) row.activeNow = eventActiveNow(row, policy);

  const result = { fetchedAt: new Date().toISOString(), org: orgState.name, totalCount, truncated, items: rows };
  caches.api.set('blocked', result, TTL.blocked);
  return result;
}

function purlsMatch(rulePurl, eventPurl) {
  const norm = p => { try { return decodeURIComponent(p || ''); } catch { return p || ''; } };
  const rule = norm(rulePurl), ev = norm(eventPurl);
  if (rule === ev) return true;
  // Versionless rule blocks every version: compare against the event purl minus @version.
  const at = ev.lastIndexOf('@');
  return at > ev.indexOf('/') && rule === ev.slice(0, at);
}

function eventActiveNow(ev, policy) {
  if (ev.reason === 'cooldown') {
    return ev.unblocksAt ? Date.parse(ev.unblocksAt) > Date.now() : null;
  }
  if (ev.reason === 'malware') {
    const ecoDb = POLICY_TO_DB[ev.ecosystem];
    if (!ecoDb || !mirror.warm[ecoDb]) return null; // unknown while the mirror is cold
    const map = mirror.data[ecoDb];
    const entry = map.get(ev.name) || (ecoDb === 'PyPI' ? map.get(ev.name.toLowerCase()) : null);
    if (!entry) return false;
    return !!(entry.packageWide || (ev.version && entry.versions.has(ev.version)));
  }
  if (ev.reason === 'policy') {
    const pol = policy?.ecosystems?.[ev.ecosystem];
    if (!pol) return null;
    return (pol.blockList || []).some(p => purlsMatch(p, ev.purl));
  }
  return null;
}

// ── Input validation ──────────────────────────────────────────────────────────
// Package identifiers get spliced into upstream URL paths. Constrain them to
// each ecosystem's real charset so encoded traversal (..%2F) or query smuggling
// cannot address other paths on the upstream hosts with the server's identity.

const NPM_NAME_RE = /^(@[A-Za-z0-9._~*-]+\/)?[A-Za-z0-9._~*-]+$/;
const PYPI_NAME_RE = /^[A-Za-z0-9._-]+$/;
const MAVEN_PART_RE = /^[A-Za-z0-9._-]+$/;
const MAVEN_VERSION_RE = /^[A-Za-z0-9._+-]+$/;

// Decode a client-encoded npm name ("%40scope%2Fname") and validate it.
// Returns the decoded name, or null when it isn't a plausible npm package.
function decodeNpmName(raw) {
  let name;
  try { name = decodeURIComponent(raw || ''); } catch { return null; }
  if (!NPM_NAME_RE.test(name)) return null;
  if (name.split('/').some(s => s === '.' || s === '..')) return null;
  return name;
}

function decodePypiName(raw) {
  let name;
  try { name = decodeURIComponent((raw || '').replace(/\/+$/, '')); } catch { return null; }
  if (!PYPI_NAME_RE.test(name) || name === '.' || name === '..') return null;
  return name;
}

function validMavenCoord(group, artifact) {
  return MAVEN_PART_RE.test(group || '') && !group.includes('..') &&
         MAVEN_PART_RE.test(artifact || '') && !artifact.includes('..');
}

// ── HTTP helpers ──────────────────────────────────────────────────────────────

function sendJson(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    'Content-Type': 'application/json',
    'X-Content-Type-Options': 'nosniff',
  });
  res.end(body);
}

function sendBody(res, status, body, contentType, extraHeaders) {
  res.writeHead(status, {
    'Content-Type': contentType,
    'X-Content-Type-Options': 'nosniff',
    ...(extraHeaders || {}),
  });
  res.end(body);
}

function degraded(res, reason) {
  sendJson(res, 503, { degraded: true, reason });
}

function readBody(req, limit = 2 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', c => {
      size += c.length;
      if (size > limit) { reject(new Error('body too large')); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

async function readJsonBody(req) {
  try { return JSON.parse(await readBody(req) || '{}'); } catch { return {}; }
}

// Read an upstream response body with a hard byte cap — a handful of very
// large metadata documents fetched concurrently must not balloon the heap.
const MAX_PROXY_BYTES = 32 * 1024 * 1024;

async function readBodyCapped(up, cap = MAX_PROXY_BYTES) {
  const len = Number(up.headers.get('content-length') || 0);
  if (len > cap) throw new Error(`upstream response too large (${len} bytes)`);
  if (!up.body) return '';
  const chunks = [];
  let size = 0;
  for await (const chunk of up.body) {
    size += chunk.byteLength;
    if (size > cap) throw new Error('upstream response too large');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString('utf8');
}

// Cached upstream proxy: caches 2xx (ttl) and 404 (short ttl) bodies.
async function proxyCached(res, { cache, key, ttl, url, headers, contentType }) {
  const hit = cache.get(key);
  if (hit) {
    sendBody(res, hit.status, hit.body, hit.ct, { 'X-Cache': 'HIT' });
    return;
  }
  let up, body;
  try {
    up = await fetchUpstream(url, { headers });
    body = await readBodyCapped(up);
  } catch (err) {
    sendJson(res, 502, { error: err.message });
    return;
  }
  const ct = contentType || up.headers.get('content-type') || 'application/octet-stream';
  if (up.ok) cache.set(key, { status: up.status, body, ct }, ttl, body.length * 2);
  else if (up.status === 404) cache.set(key, { status: 404, body, ct }, TTL.notFound, body.length * 2);
  sendBody(res, up.status, body, ct);
}

// ── Static index ──────────────────────────────────────────────────────────────

async function serveIndex(req, res) {
  try {
    const st = await stat(htmlPath);
    const etag = `"${st.mtimeMs}-${st.size}"`;
    if (req.headers['if-none-match'] === etag) {
      res.writeHead(304, { ETag: etag });
      res.end();
      return;
    }
    const html = await readFile(htmlPath);
    sendBody(res, 200, html, 'text/html; charset=utf-8', {
      ETag: etag,
      'Cache-Control': 'no-cache',
      // Single-file SPA: inline script/style are its own, so 'unsafe-inline'
      // is required; everything else is locked to the app's origin.
      'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'self'",
      'X-Frame-Options': 'DENY',
      'Referrer-Policy': 'no-referrer',
    });
  } catch (err) {
    sendBody(res, 500, `index.html unavailable: ${err.message}`, 'text/plain');
  }
}

// ── Request handling ──────────────────────────────────────────────────────────

let shuttingDown = false;

async function handle(req, res) {
  const url = new URL(req.url, 'http://localhost');
  const p = url.pathname;

  if (p === '/' && req.method === 'GET') return serveIndex(req, res);

  if (p === '/healthz') return sendBody(res, 200, 'ok', 'text/plain');

  if (p === '/readyz') {
    const warm = ECOSYSTEMS.every(e => mirror.warm[e]);
    const body = {
      ready: !shuttingDown,
      pod: POD_NAME,
      tokens: { consoleApi: consoleApiTokenOk(), registry: await registryCredsOk() },
      authError: tokenState.lastError,
      org: { value: CHAINGUARD_ORG || null, resolved: !!orgState.uidp },
      blocklist: {
        warm, entries: mirror.entries, lastSyncAt: mirror.lastSyncAt,
        syncing: mirror.syncing, lastError: mirror.lastError,
        ...(mirror.progress ? { progress: mirror.progress } : {}),
      },
    };
    return sendJson(res, shuttingDown ? 503 : 200, body);
  }

  // ---- Chainguard registry proxies (server-held identity) ----

  if (p.startsWith('/api/cgr/') && req.method === 'GET') {
    const name = decodeNpmName(p.slice('/api/cgr/'.length));
    if (!name) return sendBody(res, 400, 'Invalid package name', 'text/plain');
    const auth = await registryAuthHeader().catch(() => null);
    if (!auth) return degraded(res, 'registry-auth');
    return proxyCached(res, {
      cache: caches.cgr, key: `js:${name}`, ttl: TTL.cgr,
      url: `${LIBRARIES}/javascript/${encodeURIComponent(name)}`,
      headers: { Authorization: auth },
      contentType: 'application/json',
    });
  }

  if (p === '/api/cgr-java' && req.method === 'GET') {
    const group = url.searchParams.get('group');
    const artifact = url.searchParams.get('artifact');
    if (!group || !artifact) return sendBody(res, 400, 'Missing group or artifact', 'text/plain');
    if (!validMavenCoord(group, artifact)) return sendBody(res, 400, 'Invalid Maven coordinates', 'text/plain');
    const auth = await registryAuthHeader().catch(() => null);
    if (!auth) return degraded(res, 'registry-auth');
    const groupPath = group.replace(/\./g, '/');
    return proxyCached(res, {
      cache: caches.cgr, key: `java:${group}:${artifact}`, ttl: TTL.cgr,
      url: `${LIBRARIES}/java/${groupPath}/${artifact}/maven-metadata.xml`,
      headers: { Authorization: auth },
      contentType: 'application/xml',
    });
  }

  if (p.startsWith('/api/cgr-python/') && req.method === 'GET') {
    // Only the PEP 503 per-package index is ever requested: simple/<name>/
    const m = /^simple\/([^/]+)\/?$/.exec(p.slice('/api/cgr-python/'.length));
    const name = m ? decodePypiName(m[1]) : null;
    if (!name) return sendBody(res, 400, 'Invalid package path', 'text/plain');
    const auth = await registryAuthHeader().catch(() => null);
    if (!auth) return degraded(res, 'registry-auth');
    return proxyCached(res, {
      cache: caches.cgr, key: `py:${name}`, ttl: TTL.cgr,
      url: `${LIBRARIES}/python/simple/${encodeURIComponent(name)}/`,
      headers: { Authorization: auth },
      // The client parses this with DOMParser; never let a browser render
      // upstream-shaped HTML from the dashboard's own origin.
      contentType: 'text/plain; charset=utf-8',
    });
  }

  // ---- Public registry proxies (browser has no egress in firewalled nets) ----

  if (p.startsWith('/api/npm-meta/') && req.method === 'GET') {
    const name = decodeNpmName(p.slice('/api/npm-meta/'.length));
    if (!name) return sendBody(res, 400, 'Invalid package name', 'text/plain');
    return proxyCached(res, {
      cache: caches.npmMeta, key: name, ttl: TTL.publicMeta,
      url: `https://registry.npmjs.org/${encodeURIComponent(name)}`,
      contentType: 'application/json',
    });
  }

  if (p.startsWith('/api/pypi-meta/') && req.method === 'GET') {
    const name = decodePypiName(p.slice('/api/pypi-meta/'.length));
    if (!name) return sendBody(res, 400, 'Invalid package name', 'text/plain');
    return proxyCached(res, {
      cache: caches.pypiMeta, key: name, ttl: TTL.publicMeta,
      url: `https://pypi.org/pypi/${encodeURIComponent(name)}/json`,
      contentType: 'application/json',
    });
  }

  if (p === '/api/maven-metadata' && req.method === 'GET') {
    const group = url.searchParams.get('group');
    const artifact = url.searchParams.get('artifact');
    if (!group || !artifact) return sendBody(res, 400, 'Missing group or artifact', 'text/plain');
    if (!validMavenCoord(group, artifact)) return sendBody(res, 400, 'Invalid Maven coordinates', 'text/plain');
    const groupPath = group.replace(/\./g, '/');
    return proxyCached(res, {
      cache: caches.maven, key: `meta:${group}:${artifact}`, ttl: TTL.publicMeta,
      url: `https://repo1.maven.org/maven2/${groupPath}/${artifact}/maven-metadata.xml`,
      headers: { 'User-Agent': 'cgr-dashboard/1.0', Accept: 'application/xml, */*' },
      contentType: 'application/xml',
    });
  }

  if (p === '/api/maven-timestamps' && req.method === 'GET') {
    const group = url.searchParams.get('group');
    const artifact = url.searchParams.get('artifact');
    const start = Math.min(Math.max(parseInt(url.searchParams.get('start') || '0', 10) || 0, 0), 20000);
    if (!group || !artifact) return sendBody(res, 400, 'Missing group or artifact', 'text/plain');
    if (!validMavenCoord(group, artifact)) return sendBody(res, 400, 'Invalid Maven coordinates', 'text/plain');
    const q = encodeURIComponent(`g:${group} AND a:${artifact}`);
    return proxyCached(res, {
      cache: caches.maven, key: `ts:${group}:${artifact}:${start}`, ttl: TTL.publicMeta,
      url: `https://search.maven.org/solrsearch/select?q=${q}&core=gav&rows=200&start=${start}&sort=timestamp+desc&wt=json`,
      contentType: 'application/json',
    });
  }

  if (p === '/api/maven-dates' && req.method === 'POST') {
    const { group, artifact, versions } = await readJsonBody(req);
    if (!group || !artifact || !Array.isArray(versions)) return sendBody(res, 400, 'Bad request', 'text/plain');
    if (!validMavenCoord(group, artifact)) return sendBody(res, 400, 'Invalid Maven coordinates', 'text/plain');
    const groupPath = group.replace(/\./g, '/');
    const list = versions
      .filter(v => typeof v === 'string' && MAVEN_VERSION_RE.test(v) && !v.includes('..'))
      .slice(0, 300);
    const out = [];
    // Bounded fan-out: one request must not burst hundreds of upstream calls.
    await runPool(list.map((v, i) => ({ v, i })), 8, async ({ v, i }) => {
      const key = `pom:${group}:${artifact}:${v}`;
      const hit = caches.maven.get(key);
      if (hit !== undefined) { out[i] = [v, hit]; return; }
      try {
        const r = await fetchUpstream(
          `https://repo1.maven.org/maven2/${groupPath}/${artifact}/${v}/${artifact}-${v}.pom`,
          { method: 'HEAD', headers: { 'User-Agent': 'cgr-dashboard/1.0' } },
        );
        const lm = r.headers.get('last-modified');
        const val = lm ? new Date(lm).getTime() : null;
        caches.maven.set(key, val, TTL.mavenDates, 64);
        out[i] = [v, val];
      } catch {
        out[i] = [v, null];
      }
    });
    return sendJson(res, 200, Object.fromEntries(out.filter(Boolean)));
  }

  // ---- Malware status (high-level membership only) ----

  if (p === '/api/malware-check' && req.method === 'GET') {
    const ecoDb = ECO_DB[url.searchParams.get('eco') || 'npm'];
    const pkg = url.searchParams.get('package') || '';
    if (!ecoDb) return sendBody(res, 400, 'Bad eco', 'text/plain');
    if (!pkg) return sendJson(res, 200, { blocked: false });
    try {
      const { entry, stale } = await malwareLookup(ecoDb, pkg);
      return sendJson(res, 200, { ...(malwareEntryPublic(entry) || { blocked: false }), stale });
    } catch (err) {
      log('warn', 'malware-check failed', { error: err.message });
      return sendJson(res, 200, { blocked: false, degraded: true, stale: true });
    }
  }

  // ---- Org policy + blocked packages ----

  if (p === '/api/policy' && req.method === 'GET') {
    try {
      return sendJson(res, 200, await policyData());
    } catch (err) {
      log('warn', 'policy fetch failed', { error: err.message });
      return degraded(res, err.message);
    }
  }

  if (p === '/api/blocked-packages' && req.method === 'GET') {
    try {
      const data = await blockedPackagesData();
      // Optional server-side narrowing; the dataset is small enough that the
      // client usually filters locally.
      const eco = url.searchParams.get('eco');
      const reason = url.searchParams.get('reason');
      const q = (url.searchParams.get('q') || '').toLowerCase();
      let items = data.items;
      if (eco) items = items.filter(i => i.ecosystem === eco);
      if (reason) items = items.filter(i => i.reason === reason);
      if (q) items = items.filter(i => i.name.toLowerCase().includes(q));
      return sendJson(res, 200, { ...data, items });
    } catch (err) {
      log('warn', 'blocked-packages fetch failed', { error: err.message });
      return degraded(res, err.message);
    }
  }

  sendBody(res, 404, 'Not found', 'text/plain');
}

// ── Server bootstrap ──────────────────────────────────────────────────────────

const server = http.createServer((req, res) => {
  handle(req, res).catch(err => {
    log('error', 'unhandled request error', { path: req.url, error: err.message });
    if (!res.headersSent) sendJson(res, 500, { error: 'internal error' });
    else res.destroy();
  });
});

server.keepAliveTimeout = 65000;
server.headersTimeout = 66000;

server.listen(PORT, () => {
  log('info', 'listening', { port: PORT, org: CHAINGUARD_ORG || '(unset)', identity: CHAINGUARD_IDENTITY ? 'set' : '(unset)' });

  // Warm the console-api token, resolve the org, and start the blocklist mirror.
  consoleApiToken()
    .then(() => orgUidp())
    .catch(err => log('warn', 'startup auth/org warmup failed (will retry on demand)', { error: err.message }));
  scheduleBlocklistSync();
});

function shutdown(signal) {
  if (shuttingDown) return;
  shuttingDown = true;
  log('info', 'shutting down', { signal });
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 10000).unref();
}
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));
