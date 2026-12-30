#!/usr/bin/env node
// xNinja Tac - Supabase Free Plan guard.
// Daily read-only keep-alive + usage monitor for GitHub Actions.
// Safety rules: no database writes, no service_role key, no customer data deletes,
// hard-coded conservative thresholds for the Supabase Free Plan.

const LIMITS = {
  databaseBytes: 500 * 1024 * 1024, // 500 MB
  storageBytes: 1024 * 1024 * 1024, // 1 GB
  monthlyEgressBytes: 5 * 1024 * 1024 * 1024, // 5 GB
  monthlyEdgeInvocations: 500000,
};

const WARN_RATIO = 0.8;
const DEDUPE_HOURS = 20;
const WORKFLOW_FILE = "supabase-free-plan-guard.yml";

const env = process.env;
const SUPABASE_URL = (env.SUPABASE_URL || "").replace(/\/+$/, "");
const ANON_KEY = env.SUPABASE_ANON_KEY || "";
const HEALTH_SECRET = env.HEALTH_SECRET || "";
const ACCESS_TOKEN = env.SUPABASE_ACCESS_TOKEN || "";
const PROJECT_REF = env.SUPABASE_PROJECT_REF || "";
const FORCE = String(env.FORCE_KEEPALIVE || "").toLowerCase() === "true" || env.FORCE_KEEPALIVE === "1";

const summaryLines = [];
const warnings = [];
const results = [];

function log(line) {
  console.log(line);
}
function summary(line) {
  summaryLines.push(line);
}
function fmtBytes(bytes) {
  const n = Number(bytes) || 0;
  if (n >= 1024 * 1024 * 1024) return (n / (1024 * 1024 * 1024)).toFixed(2) + " GB";
  if (n >= 1024 * 1024) return (n / (1024 * 1024)).toFixed(2) + " MB";
  if (n >= 1024) return (n / 1024).toFixed(1) + " KB";
  return n + " B";
}
function warn(message) {
  warnings.push(message);
  log("::warning::" + message);
}

async function fetchWithTimeout(url, options = {}, timeoutMs = 20000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...options, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

async function alreadyCheckedRecently() {
  if (FORCE || !env.GITHUB_ACTIONS || !env.GITHUB_REPOSITORY || !env.GITHUB_TOKEN) return false;
  const url = `https://api.github.com/repos/${env.GITHUB_REPOSITORY}/actions/workflows/${WORKFLOW_FILE}/runs?status=success&per_page=5`;
  try {
    const res = await fetchWithTimeout(url, {
      headers: {
        Authorization: `Bearer ${env.GITHUB_TOKEN}`,
        Accept: "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
      },
    });
    if (!res.ok) return false;
    const data = await res.json();
    const runs = Array.isArray(data.workflow_runs) ? data.workflow_runs : [];
    const now = Date.now();
    for (const run of runs) {
      if (run.id && env.GITHUB_RUN_ID && String(run.id) === String(env.GITHUB_RUN_ID)) continue;
      const at = Date.parse(run.updated_at || run.created_at || "");
      if (Number.isFinite(at) && now - at < DEDUPE_HOURS * 3600 * 1000) {
        return true;
      }
    }
  } catch (_) {
    // Never block the keep-alive because GitHub API hiccuped.
  }
  return false;
}

async function keepAliveRest() {
  if (!SUPABASE_URL || !ANON_KEY) {
    return { ok: false, detail: "SUPABASE_URL / SUPABASE_ANON_KEY secret missing" };
  }
  const res = await fetchWithTimeout(`${SUPABASE_URL}/rest/v1/subscription_plans?select=id&limit=1`, {
    headers: { apikey: ANON_KEY, Authorization: `Bearer ${ANON_KEY}`, Accept: "application/json" },
  });
  const text = await res.text();
  return { ok: res.ok, status: res.status, detail: res.ok ? "read-only SELECT subscription_plans ok" : `HTTP ${res.status} ${text.slice(0, 120)}` };
}

async function authHealth() {
  if (!SUPABASE_URL || !ANON_KEY) return { ok: false, detail: "missing secrets" };
  try {
    const res = await fetchWithTimeout(`${SUPABASE_URL}/auth/v1/health`, {
      headers: { apikey: ANON_KEY },
    });
    return { ok: res.ok, status: res.status, detail: res.ok ? "auth health ok" : `HTTP ${res.status}` };
  } catch (e) {
    return { ok: false, detail: String(e) };
  }
}

async function healthSnapshot() {
  if (!SUPABASE_URL || !HEALTH_SECRET) {
    return { ok: false, detail: "HEALTH_SECRET secret missing" };
  }
  try {
    const res = await fetchWithTimeout(`${SUPABASE_URL}/functions/v1/health`, {
      headers: { "x-health-secret": HEALTH_SECRET },
    });
    const text = await res.text();
    if (!res.ok) return { ok: false, detail: `HTTP ${res.status} ${text.slice(0, 160)}` };
    const parsed = JSON.parse(text);
    if (!parsed || parsed.ok !== true || !parsed.snapshot) return { ok: false, detail: "invalid snapshot payload" };
    return { ok: true, snapshot: parsed.snapshot };
  } catch (e) {
    return { ok: false, detail: String(e) };
  }
}

async function managementUsage() {
  if (!ACCESS_TOKEN || !PROJECT_REF) {
    return { ok: false, detail: "optional SUPABASE_ACCESS_TOKEN / SUPABASE_PROJECT_REF secret missing" };
  }
  const out = {};
  try {
    const res = await fetchWithTimeout(
      `https://api.supabase.com/v1/projects/${PROJECT_REF}/analytics/endpoints/usage.api-requests-count`,
      { headers: { Authorization: `Bearer ${ACCESS_TOKEN}` } },
    );
    if (res.ok) {
      const data = await res.json();
      const row = Array.isArray(data.result) ? data.result[0] : null;
      if (row && typeof row.count === "number") out.apiRequests = row.count;
    } else {
      out.apiRequestsError = `HTTP ${res.status}`;
    }
  } catch (e) {
    out.apiRequestsError = String(e);
  }
  try {
    const end = new Date();
    const start = new Date(end.getTime() - 24 * 3600 * 1000);
    const sql = "select count(*) as requests, sum(toInt64OrZero(log_attributes['response.headers.content_length'])) as bytes from logs where source = 'edge_logs'";
    const res = await fetchWithTimeout(
      `https://api.supabase.com/v1/projects/${PROJECT_REF}/analytics/endpoints/logs`,
      {
        method: "POST",
        headers: { Authorization: `Bearer ${ACCESS_TOKEN}`, "Content-Type": "application/json" },
        body: JSON.stringify({ sql, iso_timestamp_start: start.toISOString(), iso_timestamp_end: end.toISOString() }),
      },
    );
    if (res.ok) {
      const data = await res.json();
      const row = Array.isArray(data.result) ? data.result[0] : null;
      if (row) {
        out.edgeRequests24h = Number(row.requests) || 0;
        out.egressBytes24h = Number(row.bytes) || 0;
      }
    } else {
      out.logsError = `HTTP ${res.status}`;
    }
  } catch (e) {
    out.logsError = String(e);
  }
  out.ok = out.apiRequests !== undefined || out.edgeRequests24h !== undefined;
  return out;
}

async function main() {
  if (await alreadyCheckedRecently()) {
    log("A successful keep-alive already ran within the last " + DEDUPE_HOURS + "h - skipping duplicate request.");
    return 0;
  }

  const rest = await keepAliveRest();
  results.push(["REST keep-alive (anon read)", rest.ok, rest.detail]);
  const auth = await authHealth();
  results.push(["Auth health", auth.ok, auth.detail]);
  const health = await healthSnapshot();
  results.push(["Health snapshot", health.ok, health.ok ? (health.snapshot.cached ? "cached snapshot (no extra query)" : "fresh read-only snapshot") : health.detail]);

  summary("## xNinja Tac - Supabase Free Plan Guard");
  summary("");
  summary("| Check | Result | Detail |");
  summary("| --- | --- | --- |");
  for (const [name, ok, detail] of results) {
    summary(`| ${name} | ${ok ? "OK" : "FAIL"} | ${String(detail).replace(/\|/g, "/")} |`);
  }
  summary("");

  if (health.ok) {
    const snap = health.snapshot;
    const dbBytes = Number(snap.db_bytes) || 0;
    const storageRows = Array.isArray(snap.storage) ? snap.storage : [];
    const storageBytes = storageRows.reduce((sum, r) => sum + (Number(r.bytes) || 0), 0);
    const dbPct = (dbBytes / LIMITS.databaseBytes) * 100;
    const storagePct = (storageBytes / LIMITS.storageBytes) * 100;
    summary("### Database & Storage");
    summary("");
    summary("| Metric | Used | Free limit | % |");
    summary("| --- | --- | --- | --- |");
    summary(`| Database size | ${fmtBytes(dbBytes)} | ${fmtBytes(LIMITS.databaseBytes)} | ${dbPct.toFixed(1)}% |`);
    summary(`| Supabase Storage | ${fmtBytes(storageBytes)} | ${fmtBytes(LIMITS.storageBytes)} | ${storagePct.toFixed(1)}% |`);
    summary("");
    if (dbPct >= WARN_RATIO * 100) warn(`Database size is at ${dbPct.toFixed(1)}% of the Free Plan limit.`);
    if (storagePct >= WARN_RATIO * 100) warn(`Supabase Storage is at ${storagePct.toFixed(1)}% of the Free Plan limit (move media to Cloudflare R2).`);

    const tables = snap.tables && typeof snap.tables === "object" ? Object.entries(snap.tables) : [];
    if (tables.length) {
      tables.sort((a, b) => Number(b[1]) - Number(a[1]));
      summary("Largest tables (total relation size):");
      summary("");
      for (const [name, bytes] of tables.slice(0, 8)) {
        summary(`- \`${name}\`: ${fmtBytes(bytes)}`);
      }
      summary("");
    }
    if (Array.isArray(snap.storage) && snap.storage.length) {
      summary("Storage buckets:");
      summary("");
      for (const row of snap.storage) {
        summary(`- \`${row.bucket}\`: ${row.objects} objects, ${fmtBytes(row.bytes)}`);
      }
      summary("");
    }
    if (snap.counts && typeof snap.counts === "object") {
      summary("Row counts: " + Object.entries(snap.counts).map(([k, v]) => `${k}=${v}`).join(", "));
      summary("");
    }
    log(`DB ${fmtBytes(dbBytes)} (${dbPct.toFixed(1)}%) | Storage ${fmtBytes(storageBytes)} (${storagePct.toFixed(1)}%)`);
  }

  const usage = await managementUsage();
  if (usage.ok) {
    summary("### API & Bandwidth (24h window)");
    summary("");
    if (usage.apiRequests !== undefined) {
      summary(`- API requests: ${usage.apiRequests}`);
      if (usage.apiRequests > 100000) warn(`High 24h API request volume: ${usage.apiRequests}`);
      log(`API requests: ${usage.apiRequests}`);
    }
    if (usage.edgeRequests24h !== undefined) {
      const monthlyEgress = usage.egressBytes24h * 30;
      const monthlyEdge = usage.edgeRequests24h * 30;
      const egressPct = (monthlyEgress / LIMITS.monthlyEgressBytes) * 100;
      summary(`- Edge requests (24h): ${usage.edgeRequests24h} (projected ~${Math.round(monthlyEdge)}/month, limit ${LIMITS.monthlyEdgeInvocations})`);
      summary(`- Response egress (24h, content-length): ${fmtBytes(usage.egressBytes24h)} (projected ~${fmtBytes(monthlyEgress)}/month, ${egressPct.toFixed(1)}% of ${fmtBytes(LIMITS.monthlyEgressBytes)})`);
      log(`Edge requests 24h=${usage.edgeRequests24h} | Egress 24h=${fmtBytes(usage.egressBytes24h)}`);
      if (monthlyEdge >= LIMITS.monthlyEdgeInvocations * WARN_RATIO) warn(`Projected monthly edge invocations near the Free Plan limit (~${Math.round(monthlyEdge)}).`);
      if (egressPct >= WARN_RATIO * 100) warn(`Projected monthly egress is ${egressPct.toFixed(1)}% of the Free Plan limit.`);
    }
    summary("");
  } else {
    summary("### API & Bandwidth");
    summary("");
    summary(`- Skipped: ${usage.detail}. Add optional repo secrets \`SUPABASE_ACCESS_TOKEN\` (personal access token) and \`SUPABASE_PROJECT_REF\` to enable API/egress monitoring.`);
    summary("");
  }

  const keepAliveOk = rest.ok || health.ok || auth.ok;
  if (!keepAliveOk) {
    warn("All keep-alive probes failed. Check SUPABASE_URL / SUPABASE_ANON_KEY / HEALTH_SECRET secrets.");
  }
  if (warnings.length) {
    summary("### Warnings");
    summary("");
    for (const w of warnings) summary(`- ${w}`);
    summary("");
  } else {
    summary("No Free Plan warnings.");
  }

  if (env.GITHUB_STEP_SUMMARY) {
    const fs = await import("node:fs");
    fs.appendFileSync(env.GITHUB_STEP_SUMMARY, summaryLines.join("\n") + "\n");
  }
  return keepAliveOk ? 0 : 1;
}

main()
  .then((code) => process.exit(code))
  .catch((err) => {
    console.error("keep-alive failed:", err);
    process.exit(1);
  });
