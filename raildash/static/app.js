/* RailDash front end.
 *
 * One rule governs everything below: captured traffic is untrusted input. A
 * path, a header value or a response body is whatever the agent's counterparty
 * sent, and an agent under prompt injection is precisely the case this
 * dashboard exists to look at. So every captured value reaches the page
 * through textContent or a DOM node — never innerHTML, never a template
 * string spliced into markup. The one exception would be nothing.
 */

"use strict";

const state = {
  sessionId: null,
  host: null,
  offset: 0,
  // The interaction log's page. A demo agent calls every 30 s, so 100 rows
  // filled within the hour and made the log alone ~3,400 px tall (DR-203);
  // Previous/Next page through the rest.
  limit: 25,
  total: 0,
  driftLeft: null,
  driftRight: null,
  aspDriftOffsets: {},
  aspHistoryOffset: 0,
};

const $ = (id) => document.getElementById(id);
const staticDemo = window.RAIL_DASH_STATIC_DEMO === true;
let staticDataPromise = null;

// DR-120: the local write token RailDash injects into the page it
// serves (see app.py's `index()`/`require_local_token`). Every write route,
// plus the reads that carry exact evidence (bundle, raw, drift-explained,
// kernel-observed files) and both Data Guardrail reads (DR-184),
// check this header; a cross-site page cannot read it because it cannot read
// this page's own DOM.
const LOCAL_TOKEN = (() => {
  const meta = document.querySelector('meta[name="raildash-token"]');
  return meta ? meta.content : "";
})();

// The absolute path of the database this server uses, so the commands the
// page suggests run against it as pasted (index() injects it).
const DB_PATH = (() => {
  const meta = document.querySelector('meta[name="raildash-db"]');
  return meta ? meta.content : "";
})();

/* --------------------------------------------------------------- utilities */

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

// An error line inside a panel, toned as one.
function errorMessage(text) {
  const message = el("p", "asp-status-msg", text);
  message.dataset.tone = "err";
  return message;
}

function fmtInt(n) {
  return typeof n === "number" ? n.toLocaleString() : "—";
}

function fmtMs(ms, compact) {
  if (typeof ms !== "number" || Number.isNaN(ms)) return "—";
  const sp = compact ? "" : " ";
  if (ms < 1000) return `${Math.round(ms)}${sp}ms`;
  return `${(ms / 1000).toFixed(ms < 10000 ? 2 : 1)}${sp}s`;
}

function fmtBytes(n) {
  if (typeof n !== "number" || Number.isNaN(n)) return "—";
  const units = ["B", "KB", "MB", "GB"];
  let v = n;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i += 1;
  }
  return `${i === 0 ? v : v.toFixed(v < 10 ? 1 : 0)} ${units[i]}`;
}

function fmtTime(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso).slice(0, 19);
  return d.toLocaleTimeString([], { hour12: false }) +
    "." + String(d.getMilliseconds()).padStart(3, "0");
}

function fmtDateTime(iso) {
  const d = new Date(iso);
  if (!iso || Number.isNaN(d.getTime())) return iso ? String(iso).slice(0, 19) : "—";
  return d.toLocaleString([], { hour12: false });
}

function statusPill(code) {
  if (code === null || code === undefined) {
    const p = el("span", "pill pill-none", "—");
    p.title = "No response was paired with this request";
    return p;
  }
  let cls = "pill-ok";
  if (code >= 400) cls = "pill-fail";
  else if (code >= 300) cls = "pill-warn";
  return el("span", `pill ${cls}`, code);
}

// A same-origin URL for `path`, with every set param as a query parameter.
function apiUrl(path, params) {
  const url = new URL(path, window.location.origin);
  Object.entries(params || {}).forEach(([k, v]) => {
    if (v !== null && v !== undefined && v !== "" && v !== false) {
      url.searchParams.set(k, v);
    }
  });
  return url;
}

async function getJSON(path, params) {
  if (staticDemo) return getStaticJSON(path, params || {});
  const res = await fetch(apiUrl(path, params), { headers: { Accept: "application/json" } });
  if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
  return res.json();
}

// A request carrying the local write token, for every write and for the
// token-gated reads; a non-2xx answer throws the server's own `detail`.
async function tokenFetch(url, init = {}) {
  const res = await fetch(url, {
    ...init,
    headers: { ...init.headers, "X-RailDash-Token": LOCAL_TOKEN },
  });
  if (!res.ok) throw await _apiError(res);
  return res;
}

// Same as getJSON, but for the token-gated reads that carry exact evidence
// (ASP bundle inspect, drift-explained, kernel-observed files) rather than
// redacted summaries.
async function getJSONWithToken(path, params) {
  const res = await tokenFetch(apiUrl(path, params), {
    headers: { Accept: "application/json" },
  });
  return res.json();
}

async function _apiError(res) {
  let detail = `${res.status} ${res.statusText}`;
  try {
    const body = await res.json();
    if (body && typeof body.detail === "string") detail = body.detail;
  } catch (e) {
    /* body was not JSON; keep the status text */
  }
  return new Error(detail);
}

async function postJSON(path, body) {
  const res = await tokenFetch(apiUrl(path), {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body || {}),
  });
  return res.status === 204 ? null : res.json();
}

async function postRawBody(path, rawBytes) {
  const res = await tokenFetch(apiUrl(path), { method: "POST", body: rawBytes });
  return res.json();
}

async function staticFixtureData() {
  if (!staticDataPromise) {
    staticDataPromise = fetch("./fixture-data.json").then((response) => {
      if (!response.ok) throw new Error(`${response.status} ${response.statusText}`);
      return response.json();
    });
  }
  return staticDataPromise;
}

function filterStaticInteractions(items, params) {
  const filtered = items.filter((row) => {
    if (params.session_id && row.session_id !== params.session_id) return false;
    if (params.host && row.host !== params.host) return false;
    if (params.method && row.method !== params.method) return false;
    if (params.status_class && String(row.status_code || "")[0] !== params.status_class) return false;
    if (params.errors_only && !(row.status_code >= 400)) return false;
    if (params.agent_key && row.agent_key !== params.agent_key) return false;
    if (params.unattributed &&
        !["ambiguous", "unknown", "conflict"].includes(row.attribution_state)) return false;
    if (params.q) {
      const needle = String(params.q).toLowerCase();
      if (!String(row.host || "").toLowerCase().includes(needle) &&
          !String(row.path || "").toLowerCase().includes(needle)) return false;
    }
    return true;
  });
  const offset = Number(params.offset || 0);
  const limit = Number(params.limit || 100);
  return { total: filtered.length, items: filtered.slice(offset, offset + limit) };
}

async function getStaticJSON(path, params) {
  const data = await staticFixtureData();
  if (path === "/api/sessions") return data.sessions;
  if (path === "/api/overview") return data.overview;
  if (path === "/api/profile") return data.profile;
  if (path === "/api/filters") return data.filters;
  if (path === "/api/interactions") {
    return filterStaticInteractions(data.interactions, params);
  }
  if (path.startsWith("/api/interactions/")) {
    const rowId = path.slice(path.lastIndexOf("/") + 1);
    const detail = data.details[rowId];
    if (detail) return detail;
  }
  throw new Error(`Static fixture has no response for ${path}`);
}

function setConn(stateName, text) {
  const node = $("conn");
  node.dataset.state = stateName;
  $("conn-text").textContent = text;
}

/* ----------------------------------------------------------- ASP alignment */

const ASP_DRIFT_PAGE_SIZE = 20;
let lastAspAnnouncement = null;
let aspAlignmentGeneration = 0;
let aspKeyedLoads = 0;

function identityLabel(identity) {
  const value = identity && identity.value;
  if (!identity) return "Unknown agent";
  if (identity.kind === "deployment_environment") {
    return `${value.deployment} / ${value.namespace}`;
  }
  if (identity.kind === "deployment_compose") {
    return `${value.project} / ${value.service} @ ${value.host_id}`;
  }
  if (identity.kind === "local_agent_keys") {
    return Array.isArray(value) ? value.join(", ") : String(value);
  }
  return String(value);
}

function aspCommand(command) {
  const block = el("code", "asp-command", command);
  block.tabIndex = 0;
  return block;
}

function shellQuote(value) {
  const text = String(value);
  if (/^[A-Za-z0-9_@%+=:,./-]+$/.test(text)) return text;
  return `'${text.replace(/'/g, "'\\''")}'`;
}

// A `raildash` command for this server's own database. Safe to run while the
// dashboard is up: the CLI and the server share the database.
function raildashCommand(args) {
  return DB_PATH ? `raildash --db ${shellQuote(DB_PATH)} ${args}` : `raildash ${args}`;
}

// Shell text that reads the write token RailDash keeps next to its database.
function tokenFromFile() {
  return DB_PATH ? `$(cat ${shellQuote(`${DB_PATH}.token`)})` : "$(cat raildash.db.token)";
}

function renderAspEmptyState() {
  const empty = el("section", "asp-empty");
  empty.append(el("h3", null, "No Agent Security Profile received yet"));
  empty.append(el("p", "muted",
    "RailMon sends one here after every scan once it knows this dashboard's " +
    "address and write token. Set these where RailMon's scan runs:"));
  empty.append(aspCommand(`RAIL_RAILDASH_URL=${window.location.origin}`));
  empty.append(aspCommand(`RAIL_RAILDASH_TOKEN="${tokenFromFile()}"`));
  empty.append(el("p", "muted",
    "Add --interval 300 to the scan (or set RAIL_SCAN_INTERVAL_IN_SECONDS=300) " +
    "and it scans and delivers every five minutes on its own. If RailMon runs " +
    "in a container, give it an address of this machine that the container " +
    "can reach, and pass the token's value rather than the cat command."));
  empty.append(el("p", "muted",
    "To add a bundle by hand, drop it on the box above, or run one of these:"));
  empty.append(aspCommand(raildashCommand("asp load evidence-bundle.json")));
  empty.append(aspCommand(
    `curl -X POST -H "X-RailDash-Token: ${tokenFromFile()}" ` +
    '-H "Content-Type: application/json" --data-binary @evidence-bundle.json ' +
    `${window.location.origin}/v1/evidence-bundles`
  ));
  return empty;
}

function statePresentation(name) {
  const states = {
    NO_ACTIVE_ALIGNMENT: ["No active alignment", "neutral"],
    ALIGNMENT_ACTIVE: ["Alignment active", "neutral"],
    ALIGNED: ["Aligned", "ok"],
    DRIFT_DETECTED: ["Drift detected", "fail"],
    COMPARISON_UNAVAILABLE: ["Comparison unavailable", "warn"],
  };
  return states[name] || ["Comparison unavailable", "warn"];
}

// DR-345: with bundle version and rule pack the same, what is left of a
// CONTRACT_MISMATCH is the sanitization policy.
const SANITIZATION_CHANGED = "RailMon's sanitization setting or policy changed (RAIL_SANITIZE, or a policy file " +
  "of your own), so it writes the same values another way.";

// DR-356: a CONTRACT_MISMATCH comes from RailMon, not from the agent: an
// upgrade to a new rule pack, a v1/v2 bundle switch, or another sanitization
// policy. Says which, from the contracts the ASP and the active version
// already carry, or null when either is missing.
function contractChange(current, baseline) {
  if (!current || !baseline) return null;
  if (current.bundle_version !== baseline.bundle_version) {
    return `RailMon now sends bundle v${current.bundle_version}, and this baseline was locked from ` +
      `bundle v${baseline.bundle_version}.`;
  }
  if (current.rule_pack_version !== baseline.rule_pack_version) {
    const direction = current.rule_pack_version > baseline.rule_pack_version ? "upgraded" : "changed";
    return `RailMon's rule pack ${direction} from ${baseline.rule_pack_version} to ` +
      `${current.rule_pack_version}, which changes what it collects or how it writes it.`;
  }
  return SANITIZATION_CHANGED;
}

// DR-367: a comparison across rule packs RailMon declared comparable. Says
// which packs and what only the newer one carries, or null within one pack.
function rulePackComparison(drift) {
  const packs = drift && drift.rule_packs;
  if (!packs) return null;
  const added = packs.added || {};
  const count = (n, noun) => `${fmtInt(n)} ${noun}${n === 1 ? "" : "s"}`;
  const fieldCount = Object.values(added.item_fields || {})
    .reduce((total, fields) => total + fields.length, 0);
  const parts = [];
  if ((added.attributes || []).length) parts.push(count(added.attributes.length, "attribute"));
  if ((added.sources || []).length) parts.push(count(added.sources.length, "source"));
  if (fieldCount) parts.push(count(fieldCount, "item field"));
  const what = packs.current - packs.baseline === 1 ? "the pack" : "the packs";
  let text = `Compared across rule packs ${packs.baseline} → ${packs.current}; `;
  const listed = parts.length > 1
    ? `${parts.slice(0, -1).join(", ")} and ${parts[parts.length - 1]}`
    : parts[0];
  text += parts.length ? `${what} added ${listed}.` : `${what} added nothing this comparison reads.`;
  if (parts.length) {
    text += " What only the newer pack carries is listed as the pack's, not as drift; item fields only it writes aren't compared.";
  }
  return text;
}

// DR-109: a v2 (multi-agent) comparison scopes every change -- null is the
// shared sandbox, otherwise one agent_key. A v1 change carries no scope.
function changeLabel(change) {
  if (!("agent_key" in change)) return change.name;
  if (change.type.startsWith("AGENT_")) return `agent ${change.name}`;
  if (change.agent_key === null) return `sandbox · ${change.name}`;
  return `${change.agent_key} · ${change.name}`;
}

function renderDriftGroups(result) {
  const wrapper = el("div", "asp-drift-groups");
  const groups = new Map();
  (result.changes || []).forEach((change) => {
    const kind = change.type.split("_")[0].toLowerCase();
    if (!groups.has(kind)) groups.set(kind, []);
    groups.get(kind).push(change);
  });
  groups.forEach((changes, kind) => {
    const group = el("section", "asp-drift-group");
    group.append(el("h4", null, kind));
    const list = el("ul");
    changes.forEach((change) => {
      const item = el("li");
      item.append(el("span", "asp-change-name", changeLabel(change)));
      item.append(el("span", "asp-change-type", change.type));
      if (change.pack_changed) {
        item.append(el("span", "asp-change-pack", "added by the newer rule pack, not drift"));
      }
      if ((change.fields || []).length) {
        item.append(el("span", "asp-change-fields", change.fields.join(", ")));
      }
      list.append(item);
    });
    group.append(list);
    wrapper.append(group);
  });
  return wrapper;
}

// DR-120: every one of these calls a write route wrapping the same
// Store/asp.py function the CLI subcommand named beside it calls. Each write
// action carries the local token (postJSON/postRawBody, above) and, on
// success, forces a rebuild of this identity's card (loadAspAlignments with a
// non-null focusKey bypasses the keyboard-focus poll guard the same way the
// existing drift pager buttons already do below).

function setInlineStatus(node, message, tone) {
  node.textContent = message || "";
  if (tone) node.dataset.tone = tone;
  else delete node.dataset.tone;
}

function suggestNextVersion(existingVersions) {
  const taken = new Set((existingVersions || []).map((v) => v.version));
  let next = taken.size + 1;
  while (taken.has(`v${next}.0`)) next += 1;
  return `v${next}.0`;
}

// Lock (if needed) and activate one ASP. Idempotent on the server: an ASP is
// locked at most once, so repeating this never adds a duplicate version.
function makeBaseline(aspId, version) {
  return postJSON(
    `/api/asps/${encodeURIComponent(aspId)}/baseline`,
    version ? { version } : {}
  );
}

// The ASP exactly as RailMon delivered it. The route needs the write token,
// so fetch it and hand the browser a blob rather than a bare link.
async function downloadAspRaw(aspId) {
  const res = await tokenFetch(`/api/asps/${encodeURIComponent(aspId)}/raw`);
  const href = URL.createObjectURL(await res.blob());
  const link = el("a");
  link.href = href;
  link.download = `${aspId}.json`;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(href), 30_000);
}

async function fetchAllPages(path) {
  const items = [];
  let offset = 0;
  let total = 0;
  do {
    const page = await getJSON(path, { limit: 500, offset });
    items.push(...page.items);
    total = page.total;
    if (!page.items.length) break;
    offset += page.items.length;
  } while (offset < total);
  return items;
}

function renderLockForm({ suggestedVersion, buttonLabel, onLock }) {
  const form = el("div", "asp-inline-form");
  const input = el("input");
  input.type = "text";
  input.value = suggestedVersion;
  input.setAttribute("aria-label", "Alignment version label");
  const button = el("button", "btn", buttonLabel);
  button.type = "button";
  const status = el("span", "asp-status-msg");
  status.setAttribute("aria-live", "polite");
  button.addEventListener("click", async () => {
    const version = input.value.trim();
    if (!version) {
      setInlineStatus(status, "A version label is required.", "err");
      return;
    }
    button.disabled = true;
    setInlineStatus(status, "Working…");
    try {
      await onLock(version);
      setInlineStatus(status, "Done.", "ok");
    } catch (error) {
      setInlineStatus(status, error.message, "err");
    } finally {
      button.disabled = false;
    }
  });
  form.append(input, button, status);
  return form;
}

function renderVersionPicker(versions, activeId, onSwitch) {
  const wrap = el("div", "asp-version-picker");
  if (!versions.length) {
    wrap.append(el("span", "muted", "No alignment version locked yet."));
    return wrap;
  }
  const select = el("select");
  select.setAttribute("aria-label", "Alignment version");
  versions.forEach((version) => {
    const opt = el("option", null, `${version.version}${version.active ? " (active)" : ""}`);
    opt.value = version.alignment_version_id;
    if (version.alignment_version_id === activeId) opt.selected = true;
    select.append(opt);
  });
  const button = el("button", "btn btn-quiet", "Switch");
  button.type = "button";
  const status = el("span", "asp-status-msg");
  status.setAttribute("aria-live", "polite");
  button.addEventListener("click", async () => {
    button.disabled = true;
    setInlineStatus(status, "Switching…");
    try {
      await onSwitch(select.value);
      setInlineStatus(status, "Switched.", "ok");
    } catch (error) {
      setInlineStatus(status, error.message, "err");
    } finally {
      button.disabled = false;
    }
  });
  wrap.append(select, button, status);
  return wrap;
}

function describeEvidenceRecord(record) {
  if (!record) return "(absent)";
  if (record && typeof record === "object" && "value" in record) {
    const qualifiers = [record.status, record.tier].filter(Boolean).join(", ");
    return `${JSON.stringify(record.value)}${qualifiers ? ` [${qualifiers}]` : ""}`;
  }
  return JSON.stringify(record);
}

// DR-154: RailMon's kernel-observed file list. Its drift is one
// ATTRIBUTE_CHANGED on the whole list, which as two raw JSON arrays hides
// the one thing that matters -- which path is newly written -- so it is
// shown path by path, by what changed.
const FILE_ACCESS_ATTRIBUTE = "observed_file_access";
const FILE_OPERATIONS = [["write", "written"], ["exec", "run"], ["read", "read"]];
const MAX_FILE_LABELS = 50;

function fileLabel(entry) {
  return entry.layer ? `${entry.path} (image layer)` : entry.path;
}

function fileEntries(record) {
  const entries = new Map();
  const value = record && Array.isArray(record.value) ? record.value : [];
  value.forEach((entry) => {
    if (entry && typeof entry.path === "string") {
      entries.set(`${entry.layer ? 1 : 0}:${entry.path}`, entry);
    }
  });
  return entries;
}

// DR-169: a list that declares a `window` holds only what that window saw,
// so what a quieter window did not see is not something the sandbox stopped.
// A v1 change (no `agent_key` member) cannot declare one, and the server
// compares v1's file access as RailMon's window all the same (DR-217).
function isWindowed(change) {
  return !("agent_key" in change)
    || [change.baseline, change.current].some((record) => Boolean(record && record.window));
}

// DR-229: a windowed list is shown the way the server compared it
// (raildash.asp._comparable_file_access), so a real change isn't buried
// under the noise that comparison ignores. A name a run mints afresh reads
// as `*` (raildash.asp.generated_name_template): a run of uuids, an ISO date
// (DR-299), a SQLite temp file's random part or an O_TMPFILE's inode number (DR-304) in a file name, and a mkdtemp directory's random
// suffix, or mktemp's default `tmp.` and 10 (DR-340), below a temp or cache directory. And when the baseline's list says reads were left out at
// RailMon's cap, a read it doesn't list that sorts after its last listed
// read is left out: whether the baseline saw it is unknown.
const UUID_RUN = /(?:[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})+/g;
const SQLITE_TEMP = /^(etilqs_)[A-Za-z0-9]{1,16}$/;
const ISO_DATE = /(?<![0-9])(?:19|20)[0-9]{2}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])(?![0-9])/g;
const TMPFILE = /^#[0-9]+ \(deleted\)$/;  // DR-304: an O_TMPFILE, `#<inode> (deleted)`
const MKDTEMP = /^([^/]*[._-])([A-Za-z0-9]{6})$/;
const MKTEMP_DEFAULT = /^(tmp\.)([A-Za-z0-9]{10})$/;  // DR-340: mktemp(1)'s default
const MKDTEMP_ROOTS = ["/tmp/", "/var/tmp/", "/dev/shm/"];
const READS_LEFT_OUT = "more distinct files than the cap (reads are left out first)";

// DR-267: a prefix in `families` (mkdtempFamilies) folds an all-lower-case
// random part too, as the server's mkdtemp_families does.
function mkdtempTemplate(part, families = new Set()) {
  const mktemp = MKTEMP_DEFAULT.exec(part);
  if (mktemp && /[A-Z0-9]/.test(mktemp[2])) return `${mktemp[1]}*`;
  const match = MKDTEMP.exec(part);
  if (!match || (!/[A-Z0-9]/.test(match[2]) && !families.has(match[1]))) return part;
  return (match[1].match(/[\p{L}\p{N}]/gu) || []).length < 3 ? part : `${match[1]}*`;
}

function mkdtempParts(path) {
  const cut = path.lastIndexOf("/") + 1;
  if (!cut) return [];
  const inTemp = MKDTEMP_ROOTS.some((root) => path.startsWith(root));
  const parts = path.slice(0, cut - 1).split("/");
  return parts.filter((part, index) => inTemp || parts.slice(0, index).includes(".cache"));
}

function mkdtempFamilies(paths) {
  const families = new Set();
  paths.forEach((path) => {
    if (path.includes("*")) return;
    mkdtempParts(path).forEach((part) => {
      const match = MKDTEMP.exec(part);
      if (match && /[A-Z0-9]/.test(match[2]) && (match[1].match(/[\p{L}\p{N}]/gu) || []).length >= 3) {
        families.add(match[1]);
      }
    });
  });
  return families;
}

function generatedNameTemplate(path, families = new Set()) {
  if (path.includes("*")) return path;
  const cut = path.lastIndexOf("/") + 1;
  const name = path.slice(cut).replace(UUID_RUN, "*").replace(SQLITE_TEMP, "$1*")
    .replace(TMPFILE, "#* (deleted)").replace(ISO_DATE, "*").replace(/\*{2,}/g, "*");
  const inTemp = MKDTEMP_ROOTS.some((root) => path.startsWith(root));
  const parts = cut ? path.slice(0, cut - 1).split("/") : [];
  const directory = cut ? parts.map((part, index) =>
    (inTemp || parts.slice(0, index).includes(".cache") ? mkdtempTemplate(part, families) : part)).join("/") + "/" : "";
  return directory + name;
}

function foldedFileEntries(entries, families = new Set()) {
  const folded = new Map();
  entries.forEach((entry) => {
    const path = generatedNameTemplate(entry.path, families);
    const key = `${entry.layer ? 1 : 0}:${path}`;
    const seen = folded.get(key);
    folded.set(key, seen
      ? { ...seen, ...Object.fromEntries(FILE_OPERATIONS.map(([op]) => [op, seen[op] === true || entry[op] === true])) }
      : { ...entry, path });
  });
  return folded;
}

function windowedFileEntries(before, after) {
  const previous = [...fileEntries(before).values()];
  let current = [...fileEntries(after).values()];
  const readOnly = (entry) => entry.write !== true && entry.exec !== true;
  const fileKey = (entry) => `${entry.layer ? 1 : 0}:${entry.path}`;
  // RailMon's cap order: by path, then layer false before true.
  const later = (a, b) => (a.path !== b.path ? a.path > b.path : Boolean(a.layer) && !b.layer);
  if (before && before.status === "PARTIAL" && String(before.note || "").includes(READS_LEFT_OUT)) {
    const listed = new Set(previous.map(fileKey));
    const lastRead = previous.filter(readOnly)
      .reduce((last, entry) => (!last || later(entry, last) ? entry : last), null);
    current = current.filter((entry) => !(readOnly(entry) && !listed.has(fileKey(entry))
      && (!lastRead || later(entry, lastRead))));
  }
  const families = mkdtempFamilies([...previous, ...current].map((entry) => entry.path));
  return [foldedFileEntries(previous, families), foldedFileEntries(current, families)];
}

// Rows of [label, paths], in the order a reader cares about: what the
// sandbox started doing before what it stopped doing, writes first.
function fileAccessChanges(before, after, windowed) {
  const [previous, current] = windowed
    ? windowedFileEntries(before, after)
    : [fileEntries(before), fileEntries(after)];
  const keys = [...new Set([...previous.keys(), ...current.keys()])];
  const gained = [];
  const lost = [];
  FILE_OPERATIONS.forEach(([operation, word]) => {
    const started = [];
    const stopped = [];
    keys.forEach((key) => {
      const was = Boolean(previous.has(key) && previous.get(key)[operation] === true);
      const now = Boolean(current.has(key) && current.get(key)[operation] === true);
      const entry = current.get(key) || previous.get(key);
      if (now && !was) started.push(fileLabel(entry));
      if (was && !now) stopped.push(fileLabel(entry));
    });
    gained.push([`Newly ${word}`, started.sort()]);
    lost.push([`No longer ${word}`, stopped.sort()]);
  });
  // An open with none of read/write/exec set still names a file.
  const opened = (from, to) => keys
    .filter((key) => to.has(key) && !from.has(key))
    .map((key) => to.get(key))
    .filter((entry) => FILE_OPERATIONS.every(([operation]) => entry[operation] !== true))
    .map(fileLabel)
    .sort();
  gained.push(["Newly opened", opened(previous, current)]);
  lost.push(["No longer opened", opened(current, previous)]);
  return [...gained, ...(windowed ? [] : lost)].filter(([, paths]) => paths.length);
}

function describeFileAccessRecord(record) {
  if (!record) return "(absent)";
  const count = Array.isArray(record.value) ? record.value.length : 0;
  const qualifiers = [record.status, record.reason, record.tier].filter(Boolean).join(", ");
  return `${fmtInt(count)} file${count === 1 ? "" : "s"}${qualifiers ? ` [${qualifiers}]` : ""}`;
}

// DR-359: whose a drift is. The server marks a change `visibility` when it is
// only in what RailMon could see, so it reads differently from the agent
// doing something new.
// DR-367: across rule packs, an attribute or source the baseline doesn't
// carry at all is `pack`, not drift.
const DRIFT_CAUSE_TEXT = {
  agent: "Your agent's evidence changed",
  visibility: "Only what datRail could see changed, not necessarily the agent",
  pack: "Added by the newer RailMon rule pack, not drift",
};

function driftCauseTag(change) {
  const cause = change.cause === "visibility" || change.cause === "pack" ? change.cause : "agent";
  const tag = el("span", `drift-cause drift-cause-${cause}`, DRIFT_CAUSE_TEXT[cause]);
  tag.dataset.cause = cause;
  return tag;
}

// `explained.change_count` can exceed the changes held (the result is capped),
// and a change that was cut off may be the agent's, so "every change" is only
// said when all of them are held.
function driftCauseSummary(explained) {
  const counts = explained.cause_counts;
  const agent = (counts && counts.agent) || 0;
  const visibility = (counts && counts.visibility) || 0;
  const pack = (counts && counts.pack) || 0;
  if (!visibility) return null;
  const held = agent + visibility + pack;
  const complete = !explained.truncated && explained.change_count === held;
  const what = "a source RailMon reached or not, an attribute it couldn't read before or now, " +
    "or the same value read another way";
  let text;
  if (agent || pack || !complete) {
    text = `${fmtInt(visibility)} of the ${fmtInt(held)} changes kept are only in what datRail could see ` +
      `(${what}).`;
    if (!complete) {
      text += ` ${fmtInt(explained.change_count - held)} more weren't kept and may be the agent's.`;
    }
  } else {
    text = `Every change here is only in what datRail could see (${what}); none is a value the agent ` +
      "changed. If that is expected, for example after a scan-only baseline, lock the latest ASP again.";
  }
  const line = el("p", "drift-cause-summary", text);
  line.dataset.agent = String(agent);
  line.dataset.visibility = String(visibility);
  return line;
}

function renderFileAccessDiffRow(change) {
  const row = el("div", "asp-diff-row asp-file-diff");
  row.append(el("span", "asp-change-name", `${change.type} · ${changeLabel(change)}`));
  row.append(driftCauseTag(change));
  row.append(el("span", "asp-evidence-class",
    "Files the sandbox opened, as RailMon's kernel probe saw them · evidence: observed"));
  const dl = el("dl");
  dl.append(el("dt", null, "Before"));
  dl.append(el("dd", "asp-diff-old", describeFileAccessRecord(change.baseline)));
  dl.append(el("dt", null, "After"));
  dl.append(el("dd", "asp-diff-new", describeFileAccessRecord(change.current)));
  const notes = [change.baseline, change.current].map((record) => (record && record.note) || "");
  if (notes[0] !== notes[1]) {
    dl.append(el("dt", null, "Note now"));
    dl.append(el("dd", null, notes[1] || "(none)"));
  }
  if ((change.fields || []).length) {
    dl.append(el("dt", null, "Fields changed"));
    dl.append(el("dd", null, change.fields.join(", ")));
  }
  row.append(dl);
  const windowed = isWindowed(change);
  const paths = fileAccessChanges(change.baseline, change.current, windowed);
  paths.forEach(([label, items]) => {
    const line = el("div", "drift-change asp-file-change");
    line.dataset.kind = label;
    line.append(el("span", "drift-kind asp-file-kind", label));
    items.slice(0, MAX_FILE_LABELS).forEach((item) => line.append(el("span", "drift-label", item)));
    if (items.length > MAX_FILE_LABELS) {
      line.append(el("span", "muted", `+${fmtInt(items.length - MAX_FILE_LABELS)} more`));
    }
    row.append(line);
  });
  if (!paths.length) {
    row.append(el("p", "muted", windowed
      ? "Nothing newly opened; only the qualifiers moved."
      : "The same files, opened the same way; only the qualifiers moved."));
  }
  return row;
}

function renderDiffRow(change) {
  if (change.name === FILE_ACCESS_ATTRIBUTE && change.type.startsWith("ATTRIBUTE_")) {
    return renderFileAccessDiffRow(change);
  }
  const row = el("div", "asp-diff-row");
  row.append(el("span", "asp-change-name", `${change.type} · ${changeLabel(change)}`));
  row.append(driftCauseTag(change));
  const dl = el("dl");
  dl.append(el("dt", null, "Before"));
  dl.append(el("dd", "asp-diff-old", describeEvidenceRecord(change.baseline)));
  dl.append(el("dt", null, "After"));
  dl.append(el("dd", "asp-diff-new", describeEvidenceRecord(change.current)));
  if ((change.fields || []).length) {
    dl.append(el("dt", null, "Fields changed"));
    dl.append(el("dd", null, change.fields.join(", ")));
  }
  row.append(dl);
  return row;
}

async function renderDriftExplained(aspId) {
  const wrapper = el("div", "asp-diff-table");
  try {
    const explained = await getJSONWithToken(
      `/api/asps/${encodeURIComponent(aspId)}/drift/explained`,
      { limit: ASP_DRIFT_PAGE_SIZE }
    );
    const summary = driftCauseSummary(explained);
    if (summary) wrapper.append(summary);
    (explained.changes || []).forEach((change) => wrapper.append(renderDiffRow(change)));
    if (!(explained.changes || []).length) {
      wrapper.append(el("p", "muted", "No per-attribute detail available for this page."));
    }
  } catch (error) {
    wrapper.append(errorMessage(`Could not load per-attribute detail: ${error.message}`));
  }
  return wrapper;
}

// Open evidence views, by agent identity. The poll redraws the alignment panel
// every five seconds; this keeps a view open across that, with its bundle (an
// ASP's stored bytes never change, so it isn't fetched again) and where it
// was scrolled to. A later ASP for the same agent shows its own bundle, from
// the top.
const openAspEvidence = new Map();

// A click lands on the panel on screen while another may be being built, so
// each swap, and each bundle that arrives, matches every toggle on screen to
// this map.
function syncAspEvidence(root, key = null) {
  root.querySelectorAll(".asp-inspect").forEach((wrap) => {
    if (key === null || wrap.dataset.evidenceKey === key) wrap.syncEvidence();
  });
}

function fetchAspBundle(aspId) {
  return getJSONWithToken(`/api/asps/${encodeURIComponent(aspId)}/bundle`);
}

async function renderInspectToggle(key, aspId) {
  const wrap = el("div", "asp-inspect");
  wrap.dataset.evidenceKey = key;
  const button = el("button", "btn btn-quiet", "Inspect evidence");
  button.type = "button";
  let view = null;
  let error = null;
  let pending = false;
  const show = (open) => {
    view = el("div", "asp-bundle-view");
    view.dataset.evidenceKey = key;
    view.append(el("pre", null, JSON.stringify(open.bundle, null, 2)));
    view.addEventListener("scroll", () => { open.scrollTop = view.scrollTop; });
    wrap.append(view);
    button.textContent = "Hide evidence";
  };
  const hide = () => {
    view.remove();
    view = null;
    button.textContent = "Inspect evidence";
  };
  wrap.syncEvidence = () => {
    const open = openAspEvidence.get(key);
    const wanted = Boolean(open && open.aspId === aspId);
    if (wanted && !view) show(open);
    if (!wanted && view) hide();
  };
  const fail = (message) => {
    error = errorMessage(message);
    wrap.append(error);
  };
  // Not disabled while the bundle loads: that would drop the button's focus,
  // and the poll redraws the panel only when focus isn't in it.
  button.addEventListener("click", async () => {
    if (pending) return;
    if (view) {
      openAspEvidence.delete(key);
      hide();
      return;
    }
    if (error) error.remove();
    pending = true;
    try {
      const open = { aspId, bundle: await fetchAspBundle(aspId), scrollTop: 0 };
      openAspEvidence.set(key, open);
      // A redraw may have replaced this card while the bundle loaded.
      syncAspEvidence($("asp-alignment-body"), key);
    } catch (err) {
      fail(err.message);
    } finally {
      pending = false;
    }
  });
  wrap.append(button);

  let open = openAspEvidence.get(key);
  if (open && open.aspId !== aspId) {
    try {
      open = { aspId, bundle: await fetchAspBundle(aspId), scrollTop: 0 };
      openAspEvidence.set(key, open);
    } catch (err) {
      openAspEvidence.delete(key);
      open = null;
      fail(err.message);
    }
  }
  if (open) show(open);
  return wrap;
}

// What datRail couldn't see for one ASP, in one place: every attribute
// RailMon answered only in part or not at all, every agent it couldn't find,
// then what RailMon doesn't capture. From `GET /api/asps/{asp_id}/visibility`.
function visibilityScope(gap) {
  if (gap.scope === "sandbox") return "shared by the sandbox";
  if (gap.scope === "agent") return `agent ${gap.agent_key}`;
  return null;
}

function renderVisibilityGap(gap) {
  const item = el("li", "asp-visibility-gap");
  const head = el("div", "kernel-file-qualifiers");
  if (gap.attribute === null) {
    // A v2 agent RailMon couldn't find: no attribute of it was collected.
    head.append(el("span", "pill pill-none", `⊘ ${gap.discovery_status.replace("_", " ")}`));
    head.append(el("span", "asp-change-name", visibilityScope(gap)));
    item.append(head, el("p", null, gap.reason_text));
    return item;
  }
  const [glyph, tone] = EVIDENCE_STATUS[gap.status] || ["?", "pill-none"];
  head.append(el("span", `pill ${tone}`, `${glyph} ${gap.status}`));
  head.append(el("span", "asp-change-name", gap.attribute));
  const scope = visibilityScope(gap);
  if (scope) head.append(el("span", "muted", scope));
  head.append(el("span", "evidence-class", `evidence: ${gap.tier}`));
  item.append(head);
  if (gap.reason) item.append(el("p", null, `Reason: ${gap.reason_text}`));
  if (gap.note) item.append(el("p", "note", gap.note));
  return item;
}

// An ASP's stored bytes never change, so neither does its answer: each is
// fetched once. Bounded, since every new ASP adds one.
const aspVisibility = new Map();
const MAX_ASP_VISIBILITY = 50;

async function fetchAspVisibility(aspId) {
  if (!aspVisibility.has(aspId)) {
    const result = await getJSONWithToken(`/api/asps/${encodeURIComponent(aspId)}/visibility`);
    if (aspVisibility.size >= MAX_ASP_VISIBILITY) aspVisibility.clear();
    aspVisibility.set(aspId, result);
  }
  return aspVisibility.get(aspId);
}

async function renderVisibilityGaps(aspId) {
  const section = el("section", "asp-visibility");
  section.append(el("h4", null, "What datRail couldn't see"));
  let result;
  try {
    result = await fetchAspVisibility(aspId);
  } catch (error) {
    section.append(errorMessage(`Could not load what datRail couldn't see: ${error.message}`));
    return section;
  }
  if (result.gaps.length) {
    const list = el("ul", "asp-visibility-gaps");
    result.gaps.forEach((gap) => list.append(renderVisibilityGap(gap)));
    section.append(list);
  } else {
    section.append(el("p", "muted", "RailMon answered every attribute this ASP's rule pack collects."));
  }
  section.append(el("p", "muted", "What RailMon doesn't capture, for any agent:"));
  const never = el("ul", "asp-visibility-never");
  result.not_collected.forEach((entry) => never.append(el("li", null, entry)));
  section.append(never);
  return section;
}

const ASP_HISTORY_PAGE_SIZE = 20;

function historyStatus(item) {
  const label = (item.locked_versions || []).map((v) => v.version).join(", ");
  if (item.status === "baseline") return el("span", "pill pill-ok", `Current baseline · ${label}`);
  if (item.status === "locked") return el("span", "pill pill-none", `Locked · ${label}`);
  return el("span", "pill pill-none", "Candidate");
}

function historyComparison(item) {
  const c = item.comparison;
  if (item.status === "baseline") return "—";
  if (!c) return "Not compared";
  if (c.state === "ALIGNED") return `Matches ${c.against_version}`;
  if (c.state === "DRIFT_DETECTED") {
    return `${c.change_count} change${c.change_count === 1 ? "" : "s"} from ${c.against_version}`;
  }
  return `Not comparable with ${c.against_version}`;
}

// Every received ASP, newest first: what it is now (baseline, locked, or a
// candidate nobody locked), how it compares with the baseline, and actions to
// make it the baseline or download exactly what RailMon sent. Returns the
// section and, after paging, the pager button keyboard focus goes back to.
async function renderAspHistory(versionsByIdentity, focusAction) {
  const section = el("section", "asp-history");
  section.setAttribute("aria-labelledby", "asp-history-h");
  const heading = el("h3", null, "Received profiles");
  heading.id = "asp-history-h";
  section.append(heading, el("p", "hint",
    "Newest first. Any of them can become the baseline; a locked one keeps its version label."));

  let page = await getJSON("/api/asps/history", {
    limit: ASP_HISTORY_PAGE_SIZE, offset: state.aspHistoryOffset,
  });
  if (!page.items.length && state.aspHistoryOffset > 0) {
    state.aspHistoryOffset = 0;
    page = await getJSON("/api/asps/history", { limit: ASP_HISTORY_PAGE_SIZE, offset: 0 });
  }
  const refresh = () => loadAspAlignments("history", "action");

  const table = el("table", "asp-history-table");
  const head = el("tr");
  ["Received", "Agent", "Status", "Against baseline", "Actions"].forEach((name) => {
    const th = el("th", null, name);
    th.scope = "col";
    head.append(th);
  });
  const thead = el("thead");
  thead.append(head);
  const tbody = el("tbody");
  page.items.forEach((item) => {
    const row = el("tr");
    row.dataset.aspId = item.asp_id;
    const received = el("td");
    received.append(el("span", null, fmtDateTime(item.stored_at)));
    if (item.latest_for_agent) received.append(el("span", "asp-latest", "Latest"));
    const agent = el("td");
    agent.append(el("span", null, identityLabel(item.agent_identity)));
    agent.append(el("span", "asp-subject",
      `${item.subject.host_id} / ${item.subject.sandbox_name} · ${item.asp_id}`));
    const status = el("td");
    status.append(historyStatus(item));
    const comparison = el("td", "asp-history-comparison", historyComparison(item));
    const actions = el("td", "asp-history-actions");
    const message = el("span", "asp-status-msg");
    message.setAttribute("aria-live", "polite");
    if (item.status === "locked") {
      const use = el("button", "btn", "Use as baseline");
      use.type = "button";
      use.addEventListener("click", async () => {
        use.disabled = true;
        setInlineStatus(message, "Working…");
        try {
          await makeBaseline(item.asp_id, null);
          refresh();
        } catch (error) {
          setInlineStatus(message, error.message, "err");
          use.disabled = false;
        }
      });
      actions.append(use);
    } else if (item.status === "candidate") {
      const versions = versionsByIdentity.get(JSON.stringify(item.agent_identity)) || [];
      actions.append(renderLockForm({
        suggestedVersion: suggestNextVersion(versions),
        buttonLabel: "Lock as baseline",
        onLock: async (version) => {
          await makeBaseline(item.asp_id, version);
          refresh();
        },
      }));
    }
    const download = el("button", "btn btn-quiet", "Download");
    download.type = "button";
    download.setAttribute("aria-label", `Download ${item.asp_id} as received`);
    download.addEventListener("click", async () => {
      try {
        await downloadAspRaw(item.asp_id);
      } catch (error) {
        setInlineStatus(message, error.message, "err");
      }
    });
    actions.append(download, message);
    row.append(received, agent, status, comparison, actions);
    tbody.append(row);
  });
  table.append(thead, tbody);
  const wrap = el("div", "asp-history-wrap");
  wrap.append(table);
  section.append(wrap);

  let focusTarget = null;
  if (page.total > ASP_HISTORY_PAGE_SIZE) {
    const offset = page.offset;
    const pager = el("div", "asp-drift-pager");
    const previous = el("button", "btn btn-quiet", "Newer");
    previous.type = "button";
    previous.disabled = offset === 0;
    previous.addEventListener("click", () => {
      state.aspHistoryOffset = Math.max(0, offset - ASP_HISTORY_PAGE_SIZE);
      loadAspAlignments("history", "previous").catch((error) => console.error(error));
    });
    const next = el("button", "btn btn-quiet", "Older");
    next.type = "button";
    next.disabled = offset + page.items.length >= page.total;
    next.addEventListener("click", () => {
      state.aspHistoryOffset = offset + ASP_HISTORY_PAGE_SIZE;
      loadAspAlignments("history", "next").catch((error) => console.error(error));
    });
    pager.append(previous,
      el("span", "pager-text", `${offset + 1}–${offset + page.items.length} of ${page.total}`),
      next);
    section.append(pager);
    if (focusAction === "previous" || focusAction === "next") {
      focusTarget = focusAction === "previous" ? previous : next;
      if (focusTarget.disabled) focusTarget = focusAction === "previous" ? next : previous;
    }
  }
  return [section, focusTarget];
}

async function loadAspAlignments(focusKey = null, focusAction = null) {
  if (focusKey === null) return drawAspAlignments(null, null);
  aspKeyedLoads++;
  try {
    return await drawAspAlignments(focusKey, focusAction);
  } finally {
    aspKeyedLoads--;
  }
}

async function drawAspAlignments(focusKey, focusAction) {
  const body = $("asp-alignment-body");
  // Polling must not destroy a keyboard user's focused command or pager.
  // Explicit pager navigation, and a write action's own refresh, supply a
  // focusKey and are allowed to rebuild.
  if (focusKey === null && body.contains(document.activeElement)) return;
  // Nor does a poll cancel an explicit load that is still running.
  if (focusKey === null && aspKeyedLoads > 0) return;
  if (staticDemo) {
    body.replaceChildren(el("p", "muted", "ASP alignment is available in the live local dashboard."));
    return;
  }
  // The new panel is built off screen and swapped in once complete, so the
  // page doesn't shrink and lose its scroll position while the poll fetches.
  const generation = ++aspAlignmentGeneration;
  const panel = el("div");

  const asps = await fetchAllPages("/api/asps");
  if (generation !== aspAlignmentGeneration) return;  // a later load draws instead
  if (!asps.length) {
    openAspEvidence.clear();
    body.replaceChildren(renderAspEmptyState());
    return;
  }

  const allVersions = await fetchAllPages("/api/alignments");
  const versionsByIdentity = new Map();
  allVersions.forEach((version) => {
    const key = JSON.stringify(version.agent_identity);
    if (!versionsByIdentity.has(key)) versionsByIdentity.set(key, []);
    versionsByIdentity.get(key).push(version);
  });

  const latest = new Map();
  asps.forEach((asp) => {
    const key = JSON.stringify(asp.agent_identity);
    if (!latest.has(key)) latest.set(key, asp);
  });

  const states = await Promise.all([...latest.entries()].map(async ([key, asp]) => {
    const alignment = await getJSON(`/api/asps/${encodeURIComponent(asp.asp_id)}/state`);
    let drift = null;
    if (alignment.drift) {
      const offset = state.aspDriftOffsets[key] || 0;
      drift = await getJSON(`/api/asps/${encodeURIComponent(asp.asp_id)}/drift`, {
        limit: ASP_DRIFT_PAGE_SIZE,
        offset,
      });
      if (!drift.changes.length && drift.available_change_count > 0 && offset > 0) {
        const lastOffset = Math.floor(
          (drift.available_change_count - 1) / ASP_DRIFT_PAGE_SIZE
        ) * ASP_DRIFT_PAGE_SIZE;
        state.aspDriftOffsets[key] = lastOffset;
        drift = await getJSON(`/api/asps/${encodeURIComponent(asp.asp_id)}/drift`, {
          limit: ASP_DRIFT_PAGE_SIZE,
          offset: lastOffset,
        });
      }
    }
    return { key, asp, alignment, drift };
  }));

  let focusTarget = null;
  for (const { key, asp, alignment, drift } of states) {
    const card = el("article", "asp-state-card");
    // The card's actions act on this ASP, so a later one never counts as an
    // unchanged card that a poll can leave in place.
    card.dataset.aspId = asp.asp_id;
    const head = el("div", "asp-state-head");
    const title = el("div");
    title.append(el("h3", null, identityLabel(alignment.asp.agent_identity)));
    title.append(el("span", "asp-subject",
      `${alignment.asp.subject.host_id} / ${alignment.asp.subject.sandbox_name}`));
    const [label, tone] = statePresentation(alignment.state);
    const status = el("span", `asp-state asp-state-${tone}`, label);
    head.append(title, status);
    card.append(head);

    const versions = versionsByIdentity.get(key) || [];
    const activeVersion = versions.find((v) => v.active);
    const refresh = () => loadAspAlignments(key, "action");
    const doMakeBaseline = async (version) => {
      await makeBaseline(asp.asp_id, version);
      refresh();
    };
    const baselineCommand = (version) => aspCommand(
      raildashCommand(`asp baseline ${asp.asp_id} --version ${shellQuote(version)}`)
    );
    const doSwitch = async (alignmentVersionId) => {
      await postJSON(`/api/alignments/${encodeURIComponent(alignmentVersionId)}/switch`, {});
      refresh();
    };
    const doAccept = async (version) => {
      await postJSON(`/api/asps/${encodeURIComponent(asp.asp_id)}/accept-drift`, { version });
      refresh();
    };
    const versionPicker = () => renderVersionPicker(
      versions, activeVersion ? activeVersion.alignment_version_id : null, doSwitch
    );
    const nextVersionForm = (buttonLabel, onLock) => renderLockForm({
      suggestedVersion: suggestNextVersion(versions),
      buttonLabel,
      onLock,
    });

    if (alignment.state === "NO_ACTIVE_ALIGNMENT" && versions.length === 0) {
      // The first ASP ever loaded for this identity: auto-offer locking it as
      // the alignment baseline in one click (standing decision: every ASP
      // workflow -- including this one -- works from the UI, not just the CLI).
      const banner = el("section", "asp-banner");
      banner.append(el("h4", null, "Lock this as your alignment baseline?"));
      banner.append(el("p", "muted",
        "This is the first Agent Security Profile loaded for this agent identity. " +
        "Locking it activates it immediately as the version everything else is compared against."));
      banner.append(renderLockForm({
        suggestedVersion: "v1.0",
        buttonLabel: "Lock this as your alignment baseline",
        onLock: doMakeBaseline,
      }));
      banner.append(baselineCommand("v1.0"));
      card.append(banner);
    } else if (alignment.state === "NO_ACTIVE_ALIGNMENT") {
      card.append(el("p", "muted", "No alignment version is active yet for this agent identity."));
      card.append(renderVersionPicker(versions, null, doSwitch));
      card.append(nextVersionForm("Use this ASP as the baseline", doMakeBaseline));
      card.append(baselineCommand(suggestNextVersion(versions)));
    } else if (alignment.state === "COMPARISON_UNAVAILABLE") {
      card.append(el("p", "asp-reason", `Reason: ${alignment.drift.reason}`));
      const change = alignment.drift.reason === "CONTRACT_MISMATCH"
        ? contractChange(alignment.asp.contract, activeVersion && activeVersion.contract)
        : null;
      if (change) {
        card.append(el("p", "asp-contract-change",
          `${change} That alone doesn't mean the agent changed. Lock this ASP as the next ` +
          "version to compare later ones with it."));
      } else {
        card.append(el("p", "muted",
          "This ASP cannot be compared with the active alignment. Use it as the new baseline to compare later ones with it."));
      }
      card.append(versionPicker());
      card.append(nextVersionForm("Lock as new baseline", doMakeBaseline));
      card.append(baselineCommand(suggestNextVersion(versions)));
    } else if (alignment.state === "ALIGNMENT_ACTIVE") {
      card.append(el("p", "muted", "Load a later ASP for this agent to run the first comparison."));
      card.append(versionPicker());
      card.append(aspCommand(raildashCommand("asp load evidence-bundle.json")));
    } else if (alignment.state === "ALIGNED") {
      card.append(versionPicker());
    }

    // DR-367: compared across rule packs. Say so, and keep DR-356's re-lock,
    // so later ASPs can be compared within the new pack.
    const packComparison = rulePackComparison(alignment.drift);
    if (packComparison) {
      card.append(el("p", "asp-pack-comparison", packComparison));
      if (alignment.state === "ALIGNED") {
        card.append(nextVersionForm("Lock as new baseline", doMakeBaseline));
        card.append(baselineCommand(suggestNextVersion(versions)));
      }
    }

    if (alignment.state === "DRIFT_DETECTED") {
      card.append(versionPicker());
      const acceptWrap = el("div", "asp-actions");
      acceptWrap.append(nextVersionForm("Accept new state as new baseline", doAccept));
      card.append(acceptWrap);
      card.append(baselineCommand(suggestNextVersion(versions)));
    }

    card.append(await renderInspectToggle(key, asp.asp_id));
    card.append(await renderVisibilityGaps(asp.asp_id));

    if (drift && drift.change_count > 0) {
      card.append(renderDriftGroups(drift));
      if (alignment.state === "DRIFT_DETECTED") {
        card.append(await renderDriftExplained(asp.asp_id));
      }
      const offset = drift.offset || 0;
      const pager = el("div", "asp-drift-pager");
      const previous = el("button", "btn btn-quiet", "Previous changes");
      previous.type = "button";
      previous.disabled = offset === 0;
      previous.addEventListener("click", () => {
        state.aspDriftOffsets[key] = Math.max(0, offset - ASP_DRIFT_PAGE_SIZE);
        loadAspAlignments(key, "previous").catch((error) => console.error(error));
      });
      const next = el("button", "btn btn-quiet", "Next changes");
      next.type = "button";
      next.disabled = offset + drift.changes.length >= drift.available_change_count;
      next.addEventListener("click", () => {
        state.aspDriftOffsets[key] = offset + ASP_DRIFT_PAGE_SIZE;
        loadAspAlignments(key, "next").catch((error) => console.error(error));
      });
      const availableLabel = drift.available_change_count === drift.change_count
        ? `${drift.change_count}`
        : `${drift.available_change_count} retained · ${drift.change_count} detected`;
      pager.append(previous,
        el("span", "pager-text", `${offset + 1}–${offset + drift.changes.length} of ${availableLabel}`),
        next);
      card.append(pager);
      if (key === focusKey) {
        focusTarget = focusAction === "previous" ? previous : next;
        if (focusTarget.disabled) {
          focusTarget = focusAction === "previous" ? next : previous;
        }
      }
    }
    panel.append(card);
  }
  const [history, historyFocus] = await renderAspHistory(
    versionsByIdentity, focusKey === "history" ? focusAction : null
  );
  panel.append(history);
  if (historyFocus) focusTarget = historyFocus;
  if (generation !== aspAlignmentGeneration) return;
  // Focus may have moved into the panel while it loaded; a poll leaves it be.
  if (focusKey === null && body.contains(document.activeElement)) return;
  [...openAspEvidence.keys()].forEach((key) => {
    if (!latest.has(key)) openAspEvidence.delete(key);
  });
  // Counts finished draws, swapped or left alone; the browser tests wait on it.
  body.dataset.draws = String(Number(body.dataset.draws || 0) + 1);
  // A poll that changes nothing leaves the panel alone, so a selection or a
  // find-in-page match in an open evidence view survives it.
  const unchanged = panel.childNodes.length === body.childNodes.length
    && [...panel.childNodes].every((node, index) => node.isEqualNode(body.childNodes[index]));
  if (focusKey === null && unchanged) return;
  body.replaceChildren(...panel.childNodes);
  syncAspEvidence(body);
  body.querySelectorAll(".asp-bundle-view").forEach((view) => {
    const open = openAspEvidence.get(view.dataset.evidenceKey);
    if (open) view.scrollTop = open.scrollTop;
  });
  const announcement = states
    .map(({ alignment }) => (
      `${identityLabel(alignment.asp.agent_identity)}: ${statePresentation(alignment.state)[0]}`
    ))
    .join("; ");
  if (announcement !== lastAspAnnouncement) {
    $("asp-status-announcement").textContent = announcement;
    lastAspAnnouncement = announcement;
  }
  if (focusTarget) focusTarget.focus();
}

/* ---------------------------------------------------------- Data Guardrail */

// DR-184 M3: the Guardrail panel beside the alignment panel (railxia/docs
// design/2026-10-07-data-guardrail, §4.5). Every route it calls needs the
// local write token, the two reads included (§5), so in the static demo it
// shows a note instead. Each action posts, then rebuilds this panel the way
// the alignment panel's actions do.

const GUARDRAIL_RULE_LABELS = {
  service_ports: "Service ports",
  saved_files: "Saved files",
  uploads: "Uploads",
  out_of_spec_calls: "Out-of-spec calls",
  // DR-205: only a v2 version has it; a v1 version's line list skips it.
  data_actions: "Data actions",
  // DR-207: only a version that requires containment has it.
  egress_containment: "Egress containment",
};
const GUARDRAIL_REASONS = {
  NO_HEARTBEAT: "no collector heartbeat in the last 3 minutes",
  UNATTRIBUTED_TRAFFIC: "a request couldn't be given to one agent in the last 10 minutes",
  TOOL_CALLS_UNREADABLE: "a response's tool calls couldn't be read in the last 10 minutes",
  CAPTURE_REFUSED: "a capture batch was refused in the last 10 minutes",
  STALE: "the newest ASP is stale",
  PARTIAL: "the evidence is partial, so a probe restart may have hidden an item",
  NOT_COLLECTED: "not collected",
  MALFORMED_EVIDENCE: "some evidence couldn't be read",
  MULTI_AGENT: "a multi-agent sandbox, which isn't evaluated",
  CHECK_FAILED: "a check failed; make a version active again to re-check",
  BLIND: "not collected",
  FAILED: "collection failed",
  // DR-337: a written file that held served fields wasn't read again, or one read in a way that says nothing of what it holds.
  CONTENT_UNREAD: "a written file couldn't be checked for served fields",
};
let lastGuardrailAnnouncement = "";
// What the panel last drew, so a poll that changes nothing leaves it alone
// (the picker's choice, an error message and focus all survive); a counter
// so a load that started before another finished never draws over it; and
// how many actions are in flight, during which the poll holds off.
let lastGuardrailRender = "";
let guardrailGeneration = 0;
let guardrailBusy = 0;

function guardrailStatePresentation(name) {
  const states = {
    held: ["Held", "ok"],
    violated: ["Violated", "fail"],
    unverified: ["Unverified", "warn"],
    no_guardrail: ["No guardrail", "neutral"],
  };
  return states[name] || ["Unverified", "warn"];
}

function guardrailReason(reason) {
  return GUARDRAIL_REASONS[reason] || reason;
}

// One button that runs `action`, says what happened beside it, and rebuilds
// the panel on success. `key` names it across rebuilds, so the panel's poll
// can put keyboard focus back on the same button.
function guardrailButton(label, action, { quiet = false, key = label } = {}) {
  const wrap = el("span", "guardrail-action");
  const button = el("button", quiet ? "btn btn-quiet" : "btn", label);
  button.type = "button";
  button.dataset.key = key;
  const status = el("span", "asp-status-msg");
  status.setAttribute("aria-live", "polite");
  button.addEventListener("click", async () => {
    button.disabled = true;
    guardrailBusy += 1;
    setInlineStatus(status, "Working…");
    try {
      await action();
      setInlineStatus(status, "Done.", "ok");
    } catch (error) {
      setInlineStatus(status, error.message, "err");
      button.disabled = false;
    } finally {
      guardrailBusy -= 1;
    }
  });
  wrap.append(button, status);
  return wrap;
}

function renderGuardrailRules(rules) {
  const list = el("ul", "guardrail-rules");
  Object.entries(GUARDRAIL_RULE_LABELS).forEach(([rule, label]) => {
    if ((rule === "data_actions" || rule === "egress_containment") && !(rules || {})[rule]) return;
    const result = (rules || {})[rule] || {};
    const item = el("li", `guardrail-rule guardrail-rule-${result.state || "unverified"}`);
    item.dataset.rule = rule;
    item.append(el("strong", null, label), document.createTextNode(` ${result.state || "unverified"}`));
    if (result.reason) item.append(el("span", "muted", ` — ${guardrailReason(result.reason)}`));
    list.append(item);
  });
  return list;
}

function listOrNone(values, describe = (v) => v) {
  return values && values.length ? values.map(describe).join(", ") : "none";
}

// The listeners a proposal for an agent in an OpenShell sandbox allows
// (raildash.guardrail.OPENSHELL_DNS_ENTRIES): OpenShell's own DNS. Named so
// only for an agent OpenShell contains; elsewhere 127.0.0.53:53 is, say,
// systemd-resolved's.
const OPENSHELL_DNS_ADDR = "127.0.0.53";

function describePort(entry, openshell = false) {
  const dns = openshell && entry.addr === OPENSHELL_DNS_ADDR && entry.port === 53 ? " (OpenShell's DNS)" : "";
  return `${entry.protocol}/${entry.addr || "any address"}/${entry.port}${dns}`;
}

// Whether an egress reading (the proposal's, or a detail's `egress.reading`)
// says OpenShell enforces this agent's allow-list.
function openshellEnforced(reading) {
  return Boolean(reading && reading.level === "allow_list_enforced" && reading.enforcer === "openshell");
}

// The glob every proposal seeds (raildash.guardrail.BYTECODE_CACHE_ENTRY).
const BYTECODE_CACHE_PATH = "**/__pycache__/*.pyc";
// The globs a proposal for an agent in an OpenShell sandbox seeds
// (raildash.guardrail.OPENSHELL_SUPERVISOR_FILE_ENTRIES): the files OpenShell's
// supervisor writes on every start. Named so only for an agent OpenShell
// contains.
const OPENSHELL_SUPERVISOR_PATHS = [
  "/run/openshell-supervisor-ca/material/*", "/tmp/tmp.*/cert.pem", "/tmp/tmp.*/key.pem",
];

function describeSavedFile(entry, openshell = false) {
  const kinds = entry.kinds ? ` (${entry.kinds.join(", ")})` : "";
  const bytecode = !entry.literal && entry.path === BYTECODE_CACHE_PATH ? " (Python bytecode caches)" : "";
  const supervisor = openshell && !entry.literal && OPENSHELL_SUPERVISOR_PATHS.includes(entry.path)
    ? " (OpenShell's supervisor)" : "";
  return `${entry.path}${entry.literal ? " (exact)" : ""}${kinds}${bytecode}${supervisor}`;
}

// What a version allows, rule by rule, in words.
function renderGuardrailPolicy(rules, openshell = false) {
  const dl = el("dl", "guardrail-policy");
  const add = (term, text) => dl.append(el("dt", null, term), el("dd", null, text));
  const caps = Object.entries(rules.uploads.max_request_bytes || {});
  add("Uploads to", listOrNone(rules.uploads.allowed_hosts));
  if (caps.length) add("Size caps", caps.map(([host, cap]) => `${host} ≤ ${fmtBytes(cap)}`).join(", "));
  if (rules.uploads.denied_tool_calls.length) add("Denied tool calls", rules.uploads.denied_tool_calls.join(", "));
  // DR-337 (a version with allowed_destinations, v8): where uploads may go on a host whose API spec names it.
  const destinations = rules.uploads.allowed_destinations || [];
  if (destinations.length) add("Upload destinations", destinations.map(describeDestinationEntry).join("; "));
  // REST uploads (a version with these uploads members, v4 on): hosts it only queried, the user's
  // body-kind answers, and the drip check's raised bounds.
  const queried = rules.uploads.parameters_only_hosts || [];
  if (queried.length) add("Hosts it only queried", queried.join(", "));
  const kinds = rules.uploads.body_kind_overrides || [];
  if (kinds.length) {
    add("Body kinds you set", kinds.map((entry) => `${entry.method} ${entry.host}${entry.path}: ${entry.kind}`).join("; "));
  }
  const budget = rules.uploads.parameters_budget;
  if (budget) {
    const parts = Object.entries(budget.entries || {}).map(([host, cap]) => `${host} ${fmtBytes(cap)}`);
    if (budget.agent !== undefined) parts.push(`the agent ${fmtBytes(budget.agent)}`);
    add("Parameters a day", parts.join(", "));
  }
  add("Saved files", listOrNone(rules.saved_files.allowed, (entry) => describeSavedFile(entry, openshell)));
  // DR-337 (a version with allowed_fields, v9): the served fields each written file may hold.
  const fields = rules.saved_files.allowed_fields;
  if (fields) {
    add("Served fields in files", fields.length
      ? fields.map((entry) => `${describeSavedFile(entry, openshell)}: ${describeServedFields(entry.sources)}`).join("; ")
      : "none");
  }
  add("Service ports", listOrNone(rules.service_ports.allowed, (entry) => describePort(entry, openshell)));
  add("Hosts it may call", listOrNone(rules.out_of_spec_calls.allowed_hosts));
  add("MCP servers", listOrNone(rules.out_of_spec_calls.allowed_mcp_servers));
  // DR-326 (a version with allowed_operations, v5 on): operations and fields allowed past a host's API spec.
  // DR-327 (a version with the cap, v6): the cap on model calls.
  const rate = rules.out_of_spec_calls.model_calls_per_minute;
  if (rate !== undefined) add("Model calls a minute", `at most ${fmtInt(rate)}`);
  const operations = rules.out_of_spec_calls.allowed_operations || [];
  if (operations.length) add("Allowed outside the API spec", operations.join("; "));
  // DR-329 (a version with one of these, v7): session binding.
  const sessionRate = rules.out_of_spec_calls.session_calls_per_minute;
  if (sessionRate !== undefined) add("Calls a minute per session", `at most ${fmtInt(sessionRate)}`);
  const accounts = rules.out_of_spec_calls.account_parameters || [];
  if (accounts.length) add("Account parameters (one account per session)", accounts.join("; "));
  const optional = rules.out_of_spec_calls.credential_optional || [];
  if (optional.length) add("Allowed without their credential", optional.join("; "));
  // DR-322 (v11): where the agent's SQL only reads.
  const statements = rules.out_of_spec_calls.read_only_statements || [];
  if (statements.length) add("SQL that only reads", statements.join("; "));
  // DR-205: what each MCP tool may do with data (a version with data_actions, v2 on).
  const actions = rules.data_actions;
  if (actions) {
    dataActionLines(actions).forEach(([term, text]) => add(term, text));
    const overrides = Object.entries(actions.overrides || {});
    if (overrides.length) {
      add("Overrides", overrides.map(([tool, set]) => `${tool}: ${set.join(", ") || "none"}`).join("; "));
    }
  }
  // DR-207: what the agent's egress must be (a version with egress_containment, v3 on).
  const egress = rules.egress_containment;
  if (egress) {
    add("Egress", egress.require === "allow_list_enforced"
      ? "must be an enforced allow-list (recognized by OpenShell's labels and its network shape)"
      : "must be contained (an enforced allow-list, no network, or internal networks only)");
  }
  return dl;
}

// DR-207 §4.4: the newest ASP's egress containment in words, with the
// declared proxy beside it. Never "Contained" on partial or missing evidence.
const EGRESS_WORDS = {
  allow_list_enforced: ["Contained",
    "it should not reach outside hosts itself; OpenShell enforces an allow-list (its contents aren't visible to datRail)"],
  no_network: ["Contained", "it should not reach outside hosts itself; no network at all"],
  internal_network: ["Contained", "it should not reach outside hosts itself; internal networks only"],
  open: ["Open", "this agent can reach any host"],
  host_network: ["Open", "on the host's network"],
  host_process: ["Open", "a host process, not in a container"],
};

function renderEgressLine(egress, policyHeld = false) {
  const line = el("p", "guardrail-egress");
  line.dataset.key = "egress";
  line.append(el("strong", null, "Egress: "));
  const reading = egress && egress.reading;
  if (!reading) {
    line.append(document.createTextNode("unknown (the newest ASP doesn't say; RailMon before rule pack 11)"));
    return line;
  }
  if (reading.status === "PARTIAL") {
    line.append(document.createTextNode("unknown (a network couldn't be inspected)"));
  } else if (!reading.level) {
    line.append(document.createTextNode(`unknown (${guardrailReason(reading.status) || "not collected"})`));
  } else {
    let [word, why] = EGRESS_WORDS[reading.level] || ["Unknown", reading.level];
    if (policyHeld && reading.level === "allow_list_enforced") {
      why = "it should not reach outside hosts itself; OpenShell enforces an allow-list (the imported policy is below)";
    } else if (reading.level === "allow_list_enforced" && Number.isInteger(reading.allow_list_entries)) {
      // DR-266: RailMon carried the allow-list, read from OpenShell by the collector.
      const n = reading.allow_list_entries;
      why = `it should not reach outside hosts itself; OpenShell enforces an allow-list of ${n} endpoint${n === 1 ? "" : "s"}, in the ASP`;
    }
    line.append(el("span", reading.contained ? "guardrail-egress-contained" : "guardrail-egress-open", word),
      document.createTextNode(`: ${why}`));
    if (reading.level === "internal_network") {
      line.append(document.createTextNode(reading.gateway_peers && reading.gateway_peers.length
        ? `, reaching outside only through ${reading.gateway_peers.join(", ")}` : ", with no way out"));
    }
    if (typeof reading.via === "string") {
      line.append(el("span", "muted", ` (the network of ${reading.via.replace(/^container:/, "")})`));
    }
    line.append(el("span", "muted", reading.stale ? " — observed, but the newest ASP is stale" : " — observed"));
  }
  const proxy = egress.proxy_declared;
  if (proxy && Object.keys(proxy).length) {
    const names = Object.keys(proxy).filter((name) => name !== "NO_PROXY");
    // Only a known open level says the network doesn't force the proxy.
    const note = reading.level && !reading.contained && reading.status === "ANSWERED"
      ? ", but the network doesn't force traffic through it" : "";
    line.append(el("span", "muted",
      ` · declares a proxy (${names.map((name) => `${name}=${proxy[name]}`).join(", ") || "NO_PROXY only"})${note} — declared`));
  }
  return line;
}

// DR-248 (DR-194 M2): OpenShell's own record of the sandbox's network
// policy, as the user imported it, under the Egress line. It is declared by
// the operator, a different author from the agent, and is shown beside what
// RailMon observed, never merged into it.
function describeOpenshellEndpoint(endpoint) {
  const where = endpoint.host || `any host in ${endpoint.allowed_ips.join(", ")}`;
  const ports = endpoint.ports.length ? `:${endpoint.ports.join(",")}` : "";
  const parts = [`${where}${ports}${endpoint.path ? endpoint.path : ""}`];
  if (endpoint.host && endpoint.allowed_ips.length) parts.push(`only at ${endpoint.allowed_ips.join(", ")}`);
  parts.push(endpoint.binaries.length ? endpoint.binaries.join(", ") : "no binary");
  let access = endpoint.access
    || (endpoint.rules.length ? `${endpoint.rules.length} rule${endpoint.rules.length === 1 ? "" : "s"}` : null)
    || (endpoint.protocol ? endpoint.protocol : "any traffic (L4)");
  if (endpoint.deny_rules) access += `, ${endpoint.deny_rules} deny`;
  parts.push(access);
  if (endpoint.enforcement) parts.push(endpoint.enforcement);
  const text = parts.join(" · ");
  return endpoint.provider ? `${text} (provider ${endpoint.provider})` : text;
}

function renderOpenshellPolicy(agentRef, policy, offerImport, refresh, exportable = false) {
  const section = el("div", "guardrail-openshell");
  section.dataset.key = "openshell-policy";
  if (policy) {
    const source = policy.policy_source === "global" ? "OpenShell's global policy" : "OpenShell's policy";
    const revision = policy.revision ? ` revision ${policy.revision}` : "";
    // Past the stale window an import may no longer be what OpenShell
    // enforces, so it is dated rather than shown as now (design §5).
    // Imported by the user (DR-248), or read by `railmon openshell` (DR-249).
    const how = policy.source === "collector" ? "read by the collector" : "imported";
    const when = policy.stale
      ? `as of ${fmtDateTime(policy.imported_at)}, when it was ${how}`
      : `${how} ${fmtDateTime(policy.imported_at)}`;
    section.append(el("p", "muted", `${source}${revision}, ${when} — declared by the operator`));
    const list = el("ul", "guardrail-openshell-endpoints");
    policy.endpoints.forEach((endpoint) => list.append(el("li", null, describeOpenshellEndpoint(endpoint))));
    if (!policy.endpoints.length) list.append(el("li", "muted", "no network rules: it allows no outside host"));
    section.append(list);
    if (policy.beyond_guardrail) section.append(renderOpenshellBeyond(policy.beyond_guardrail));
  }
  if (offerImport) section.append(renderOpenshellImport(agentRef, Boolean(policy), refresh));
  if (exportable) section.append(renderOpenshellExport(agentRef));
  return section;
}

// DR-258 (DR-194 M4, design §4.5): the guardrail in force as an OpenShell
// policy the user applies. RailDash never sends
// it to OpenShell. Every endpoint is `audit`, and the steps say how to apply
// it and roll it back; `--dry-run` is `policy update`'s, not `policy set`'s.
function renderOpenshellExport(agentRef) {
  const wrap = el("div", "guardrail-openshell-export");
  wrap.dataset.key = "openshell-export";
  const button = el("button", "btn btn-quiet", "Download as OpenShell policy");
  button.type = "button";
  button.dataset.key = "openshell-export-download";
  button.title = "The guardrail in force as an OpenShell policy, every endpoint in audit";
  const status = el("span", "asp-status-msg");
  status.setAttribute("aria-live", "polite");
  button.addEventListener("click", async () => {
    // In flight, like the guardrail's other actions: a redraw waits, so the
    // status lands on the shown span, and a second click doesn't start a
    // second download.
    guardrailBusy += 1;
    button.disabled = true;
    setInlineStatus(status, "Exporting…");
    try {
      const res = await tokenFetch(`/api/guardrails/${encodeURIComponent(agentRef)}/openshell-policy/export`);
      const name = (/filename="([^"]+)"/.exec(res.headers.get("Content-Disposition") || "") || [])[1]
        || "openshell-policy.yaml";
      const href = URL.createObjectURL(await res.blob());
      const link = el("a");
      link.href = href;
      link.download = name;
      document.body.append(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(href), 30_000);
      setInlineStatus(status, `Downloaded ${name}.`, "ok");
    } catch (error) {
      setInlineStatus(status, `Not exported: ${error.message}`, "err");
    } finally {
      button.disabled = false;
      guardrailBusy -= 1;
    }
  });
  const action = el("span", "guardrail-action");
  action.append(button, status);
  wrap.append(action);
  const steps = el("details", "guardrail-openshell-apply");
  steps.dataset.key = "openshell-export-apply";
  steps.append(el("summary", null, "How to apply it, and roll it back"));
  const list = el("ol");
  const step = (text, command) => {
    const item = el("li", null, text);
    if (command) {
      const pre = el("pre");
      pre.append(el("code", null, command));
      item.append(pre);
    }
    list.append(item);
  };
  step("Note the revision in force now, for rollback:", "openshell policy list <sandbox>");
  step("Apply the file. It exits 1 if the sandbox rejects the revision, and under the default " +
    "fail_closed a revision it can't load blocks the sandbox's traffic:",
    "openshell policy set <sandbox> --policy openshell-policy-<version>.yaml --wait");
  step("To roll back, take that revision's policy and set it again:",
    "openshell policy get <sandbox> --rev <N> --base --output json | jq -e .policy > before.json\n" +
    "openshell policy set <sandbox> --policy before.json --wait");
  steps.append(list);
  steps.append(el("p", "hint",
    "Every L7 endpoint is audit: OpenShell logs what it would refuse and blocks nothing. The guardrail " +
    "was proposed from what the agent was seen doing, so switch an endpoint to enforce knowingly. " +
    "What the file couldn't carry is listed in its header comment."));
  wrap.append(steps);
  return wrap;
}

// DR-257 (design §4.5's comparison): what the policy lets the agent reach
// that the guardrail's allowed hosts don't. Context, not a rule: it changes
// no state, and an endpoint that can't be compared is never read as covered.
function renderOpenshellBeyond(beyond) {
  const section = el("div", "guardrail-openshell-beyond");
  section.dataset.key = "openshell-beyond";
  if (!beyond.length) {
    section.append(el("p", "muted", "OpenShell allows no host beyond the guardrail's allowed hosts."));
    return section;
  }
  section.append(el("p", "muted", "OpenShell allows beyond the guardrail's allowed hosts:"));
  const list = el("ul", "guardrail-openshell-beyond-list");
  beyond.forEach((entry) => {
    const item = el("li");
    item.append(el("code", null, entry.endpoint));
    const rule = entry.provider ? `rule ${entry.rule} (provider ${entry.provider})` : `rule ${entry.rule}`;
    item.append(el("span", "muted", ` · ${rule}${entry.reason ? ` · can't be compared: ${entry.reason}` : ""}`));
    list.append(item);
  });
  section.append(list);
  return section;
}

// DR-249 (design §4.3): what OpenShell's supervisor refused, as
// `railmon openshell` read it from the sandbox's log. Reported by OpenShell,
// never merged into what RailMon observed, and not a violation: nothing left
// the sandbox.
const OPENSHELL_PARTIAL_WORDS = {
  first_poll: "the collector started",
  gap: "older lines had left OpenShell's log",
  full_buffer: "OpenShell's log was full",
  poll_failed: "a poll failed",
};

function renderOpenshellDenials(denials, held) {
  const section = el("section", "guardrail-openshell-denials");
  section.dataset.key = "openshell-denials";
  section.append(el("h5", null, "Blocked by OpenShell (last 24 h)"));
  section.append(el("p", "muted",
    "Reported by OpenShell's supervisor. A denial isn't a violation: nothing left the sandbox."));
  // DR-261: requests answered 403, not judged until OpenShell's log says
  // whether it blocked them.
  if (held) {
    section.append(el("p", "hint", `${held.count} request${held.count === 1 ? "" : "s"} answered 403 ` +
      `since ${fmtDateTime(held.since)} wait${held.count === 1 ? "s" : ""} for OpenShell's log: ` +
      "one it blocked isn't judged, and one it didn't is judged within 5 minutes."));
  }
  if (!denials) return section;
  denials.partial.forEach((span) => {
    const from = span.from ? fmtDateTime(span.from) : "the collector's start";
    section.append(el("p", "hint", `Denials may be missing between ${from} and ${fmtDateTime(span.to)} ` +
      `(${span.reasons.map((reason) => OPENSHELL_PARTIAL_WORDS[reason] || reason).join(", ")}).`));
  });
  if (!denials.groups.length) {
    section.append(el("p", "muted", "No denials."));
    return section;
  }
  const list = el("ul", "guardrail-openshell-denial-list");
  denials.groups.forEach((group) => {
    const item = el("li");
    const where = `${group.host || "(no host)"}${group.port ? `:${group.port}` : ""}`;
    item.append(el("code", null, where));
    const parts = [group.binary || "binary not logged",
      `${group.count} time${group.count === 1 ? "" : "s"}, last ${fmtDateTime(group.last_at)}`];
    if (group.requests.length) parts.push(group.requests.join(", "));
    if (group.reasons.length) parts.push(group.reasons.join("; "));
    item.append(el("span", "muted", ` · ${parts.join(" · ")}`));
    if (group.outside_guardrail) {
      item.append(el("span", "guardrail-egress-open", " — tried an out-of-spec host; OpenShell blocked it"));
    }
    list.append(item);
  });
  section.append(list);
  if (denials.more_groups) section.append(el("p", "muted", `and ${denials.more_groups} more`));
  if (denials.truncated) section.append(el("p", "muted", "Counted from the newest 20,000 denials only."));
  return section;
}

// REST uploads M3: OpenAPI specs imported per host. A matched operation
// whose request body carries files or content makes its requests uploads,
// however small; any other leaves the body's shape to decide.
function renderApiSpecs(specs, refresh) {
  const section = el("section", "guardrail-api-specs");
  section.dataset.agentRef = "api-specs";
  section.append(el("h4", null, "API specs"));
  section.append(el("p", "muted",
    "Import a service's OpenAPI spec for its host, and requests to it are read with it: an operation " +
    "that takes files or content makes its requests uploads, however small. A spec never makes a body " +
    "parameters. Applies to requests judged from then on, for every agent."));
  const list = el("ul", "guardrail-api-spec-list");
  specs.forEach((spec) => {
    const li = el("li");
    li.append(el("code", null, spec.host));
    const name = [spec.title, spec.version].filter((part) => typeof part === "string" && part).join(" ");
    li.append(el("span", "muted", ` ${name ? `${name} · ` : ""}${fmtInt(spec.operations || 0)} operations, ` +
      `${fmtInt(spec.upload_operations || 0)} take files or content` +
      (!spec.current ? " · from an older RailDash: import it again"
        : spec.fields_checked === false
          ? " · from an older RailDash: import it again to check its operations and body fields"
          : spec.operations_checked === false
            ? " · calls outside its operations aren't flagged: some of the spec couldn't be read"
            : spec.sessions_checked === false
              ? " · from an older RailDash: import it again to tie calls to their session and account" : "")));
    li.append(guardrailButton("Remove", async () => {
      await tokenFetch(apiUrl(`/api/api-specs/${encodeURIComponent(spec.host)}`), { method: "DELETE" });
      refresh();
    }, { quiet: true, key: `api-spec-remove:${spec.host}` }));
    list.append(li);
  });
  if (specs.length) section.append(list);
  const form = el("div", "guardrail-action");
  const host = el("input");
  host.type = "text";
  host.placeholder = "api.example.com";
  host.setAttribute("aria-label", "Host the spec is for");
  host.dataset.key = "api-spec-host";
  const input = el("input");
  input.type = "file";
  input.accept = ".yaml,.yml,.json,text/yaml,application/json";
  input.hidden = true;
  const button = el("button", "btn btn-quiet", "Import an API spec");
  button.type = "button";
  button.dataset.key = "api-spec-import";
  const status = el("span", "asp-status-msg");
  status.setAttribute("aria-live", "polite");
  button.addEventListener("click", () => {
    if (!host.value.trim()) {
      setInlineStatus(status, "Enter the host the spec is for first.", "err");
      return;
    }
    input.click();
  });
  input.addEventListener("change", async () => {
    const file = input.files && input.files[0];
    input.value = "";
    if (!file) return;
    guardrailBusy += 1;
    setInlineStatus(status, `Importing ${file.name}…`);
    try {
      const result = await postRawBody(
        `/api/api-specs?host=${encodeURIComponent(host.value.trim())}`, await file.arrayBuffer());
      setInlineStatus(status, `Imported for ${result.host}: ${fmtInt(result.operations)} operations, ` +
        `${fmtInt(result.upload_operations)} take files or content.`, "ok");
      refresh();
    } catch (error) {
      setInlineStatus(status, `Not imported: ${error.message}`, "err");
    } finally {
      guardrailBusy -= 1;
    }
  });
  form.append(host, input, button, status);
  section.append(form);
  return section;
}

// DR-365: where the capture plan comes from, when RailDash fetches it from
// Rail Center itself: the host, when it last asked and when the plan last
// changed, or what went wrong in words.
function capturePlanSourceLine(plan, source) {
  const line = el("p", "capture-plan-source");
  line.dataset.state = source.last_error ? "error" : "ok";
  const parts = [`From Rail Center (${source.host})`];
  parts.push(source.checked_at ? `checked ${fmtDateTime(source.checked_at)}` : "not checked yet");
  if (source.changed_at) parts.push(`changed ${fmtDateTime(source.changed_at)}`);
  if (source.no_plan && !source.last_error) {
    parts.push(plan
      ? "Rail Center holds no plan for this agent; the plan imported by hand stays"
      : "Rail Center holds no plan for this agent");
  } else if (plan && !source.plan_from_source && !source.last_error) {
    parts.push("the plan shown was imported by hand; the next check replaces it if Rail Center's current plan differs");
  }
  line.append(el("span", "muted", parts.join(" · ")));
  if (source.last_error) {
    const error = el("span", "asp-status-msg", ` · last fetch failed: ${source.last_error}`);
    error.dataset.tone = "err";
    line.append(error);
  }
  line.title = `host_id ${source.host_id}, sandbox_name ${source.sandbox_name}, every ${source.interval_seconds} s`;
  return line;
}

// DR-351: the capture plan Rail Center serves the proxy, imported as it is.
// A call one of its entries takes is keyed by that entry's context keys; the
// parameter names are only the fallback for a call no entry takes.
function renderCapturePlan(plan, source, refresh) {
  const section = el("section", "guardrail-capture-plan");
  section.dataset.agentRef = "capture-plan";
  section.append(el("h4", null, "Capture plan"));
  section.append(el("p", "muted",
    "Import the capture plan Rail Center serves the proxy (GET /v1/capture-plan), and a call one of its " +
    "entries takes is tied to the accounts that entry's context keys name, the same keys the proxy " +
    "groups it by. Any other call is read by its parameters' names. Applies to every agent; one plan at a time."));
  if (plan) {
    const line = el("p");
    line.append(el("code", null, `plan ${plan.plan_version}`));
    line.append(el("span", "muted", ` · ${fmtInt(plan.entries || 0)} entries, ` +
      `${fmtInt(plan.keyed_entries || 0)} with account keys` +
      (plan.entries_refused ? `, ${fmtInt(plan.entries_refused)} RailDash can't evaluate` : "") +
      ` · imported ${fmtDateTime(plan.imported_at)}`));
    line.append(guardrailButton("Remove", async () => {
      await tokenFetch(apiUrl("/api/capture-plan"), { method: "DELETE" });
      refresh();
    }, { quiet: true, key: "capture-plan-remove" }));
    section.append(line);
  }
  if (source) section.append(capturePlanSourceLine(plan, source));
  const form = el("div", "guardrail-action");
  const input = el("input");
  input.type = "file";
  input.accept = ".json,application/json";
  input.hidden = true;
  const button = el("button", "btn btn-quiet", plan ? "Replace the capture plan" : "Import a capture plan");
  button.type = "button";
  button.dataset.key = "capture-plan-import";
  const status = el("span", "asp-status-msg");
  status.setAttribute("aria-live", "polite");
  button.addEventListener("click", () => input.click());
  input.addEventListener("change", async () => {
    const file = input.files && input.files[0];
    input.value = "";
    if (!file) return;
    guardrailBusy += 1;
    setInlineStatus(status, `Importing ${file.name}…`);
    try {
      const result = await postRawBody("/api/capture-plan", await file.arrayBuffer());
      setInlineStatus(status, `Imported plan ${result.plan_version}: ${fmtInt(result.entries)} entries, ` +
        `${fmtInt(result.keyed_entries)} with account keys.`, "ok");
      refresh();
    } catch (error) {
      setInlineStatus(status, `Not imported: ${error.message}`, "err");
    } finally {
      guardrailBusy -= 1;
    }
  });
  form.append(input, button, status);
  section.append(form);
  return section;
}

// The import: the file `openshell sandbox get <name> --policy-only` prints,
// sent as it is. A file that isn't a policy is refused with what was wrong,
// and the policy already held stays.
function renderOpenshellImport(agentRef, held, refresh) {
  const wrap = el("span", "guardrail-action");
  const input = el("input");
  input.type = "file";
  input.accept = ".yaml,.yml,.json,text/yaml,application/json";
  input.hidden = true;
  const button = el("button", "btn btn-quiet", held ? "Import a newer policy" : "Import OpenShell policy");
  button.type = "button";
  button.dataset.key = "openshell-import";
  button.title = "The output of: openshell sandbox get <name> --policy-only";
  const status = el("span", "asp-status-msg");
  status.setAttribute("aria-live", "polite");
  button.addEventListener("click", () => input.click());
  input.addEventListener("change", async () => {
    const file = input.files && input.files[0];
    input.value = "";
    if (!file) return;
    guardrailBusy += 1;
    setInlineStatus(status, `Importing ${file.name}…`);
    try {
      const result = await postRawBody(
        `/api/guardrails/${encodeURIComponent(agentRef)}/openshell-policy`, await file.arrayBuffer());
      setInlineStatus(status, `Imported ${result.endpoints.length} endpoint${result.endpoints.length === 1 ? "" : "s"}.`, "ok");
      refresh();
    } catch (error) {
      setInlineStatus(status, `Not imported: ${error.message}`, "err");
    } finally {
      guardrailBusy -= 1;
    }
  });
  // The status right after the button, where a redraw looks for an
  // action's message to keep (guardrailViewState).
  wrap.append(input, button, status);
  return wrap;
}

// DR-248: what a proposal took from the imported OpenShell policy (§4.4),
// marked with the policy's revision, or for a YAML upload, which carries
// none, with when it was imported.
function renderOpenshellSeed(seed) {
  const notes = el("ul", "guardrail-notes guardrail-openshell-seed");
  const mark = seed.revision ? `revision ${seed.revision}` : `imported ${fmtDateTime(seed.imported_at)}`;
  if (seed.hosts.length) {
    notes.append(el("li", "muted", `Hosts it may call from OpenShell's policy (${mark}): ` +
      seed.hosts.map((entry) => `${entry.host} (${entry.rules.join(", ")})`).join(", ")));
  }
  if (seed.upload_hosts.length) {
    notes.append(el("li", "muted",
      `Uploads to ${seed.upload_hosts.join(", ")}: OpenShell's policy allows a body there too.`));
  }
  if (seed.withheld_upload_hosts.length) {
    notes.append(el("li", "muted",
      `Not uploads: ${seed.withheld_upload_hosts.join(", ")}. OpenShell's policy allows no body there, ` +
      "so it isn't approved; a body the agent did send there is listed below."));
  }
  seed.not_representable.forEach((entry) => {
    notes.append(el("li", "muted", `Not in the proposal: ${entry.endpoint} (${entry.rule}): ${entry.reason}.`));
  });
  return notes;
}

// DR-207: **Require containment** on a version that doesn't, warning first
// when the newest ASP already fails it.
function renderRequireContainment(agentRef, egress, refresh) {
  const section = el("div", "guardrail-require-egress");
  const reading = (egress && egress.reading) || {};
  // A multi-agent sandbox is judged on its own level too (DR-240).
  if (reading.status === "ANSWERED" && reading.level && !reading.contained) {
    section.append(el("p", "hint", "This agent isn't contained now, so a version that requires it starts Violated."));
  }
  section.append(guardrailButton("Require containment", async () => {
    await postJSON(`/api/guardrails/${encodeURIComponent(agentRef)}/egress-containment`, {});
    refresh();
  }, { quiet: true, key: `require-egress:${agentRef}` }));
  return section;
}

// DR-205: MCP tools the proposal doesn't allow, each with what it could do
// and why, so blocking them is a choice the user sees, not one made behind
// their back. A tool called while learning is here when its only action is
// a weak read: one the server's hints or description, or a model, gave, or
// that the server's destructive hint or an unnamed mode weakens (RC-414).
function renderDataActionsBlocked(blocked) {
  const wrap = el("div", "guardrail-blocked");
  if (!blocked || !blocked.length) return wrap;
  wrap.append(el("p", null,
    "Blocked until allowed: declared tools this agent didn't use while learning that could send, " +
    "change, delete or run something or can't be classified, and tools, used or not, whose only " +
    "action is a read the guardrail can't trust on its own:"));
  const list = el("ul", "guardrail-would-be");
  blocked.forEach((entry) => {
    const item = el("li");
    const what = entry.unclassified ? "unclassified"
      : entry.actions.map((a) => (a === "read" && entry.weak_read ? "read (unverified)" : a)).join(", ");
    item.append(el("code", null, entry.tool), el("span", "muted", ` ${what}`));
    if (entry.reasons && entry.reasons.length) item.append(el("span", "muted", ` — ${entry.reasons.join("; ")}`));
    list.append(item);
  });
  wrap.append(list);
  return wrap;
}

// DR-205: an agent whose active version predates data actions is offered
// them. The proposal is fetched when the user opens it, not on every poll.
// The fetched offer per agent, so a poll's redraw (which reopens the
// details) shows it again without fetching, and Add sends exactly it. An
// empty answer isn't kept, and one older than a minute is fetched again.
const dataActionsOffers = new Map();
const DATA_ACTIONS_OFFER_FRESH_MS = 60_000;

function freshOffer(agentRef) {
  const cached = dataActionsOffers.get(agentRef);
  return cached && Date.now() - cached.at < DATA_ACTIONS_OFFER_FRESH_MS ? cached.offer : null;
}

function renderDataActionsOffer(agentRef, refresh) {
  const section = el("section", "guardrail-offers guardrail-data-actions-offer");
  section.append(el("h5", null, "Add data actions"));
  section.append(el("p", "muted",
    "Judge what each MCP tool call does with data: read, upload, update, delete or run. " +
    "Proposed from this agent's last 24 hours."));
  const details = el("details");
  details.dataset.key = `data-actions-offer:${agentRef}`;
  details.append(el("summary", null, "Show the proposal"));
  const body = el("div");
  details.append(body);
  let shown = null; // the offer drawn here, which is what Add adds
  const draw = (offer) => {
    shown = offer;
    body.replaceChildren();
    if (!offer) {
      body.append(el("p", "muted", "Nothing to offer now."));
      return;
    }
    body.append(renderDataActionsPolicy(offer.rule));
    body.append(renderDataActionsBlocked(offer.blocked_until_allowed));
  };
  if (freshOffer(agentRef)) draw(freshOffer(agentRef));
  details.addEventListener("toggle", async () => {
    if (!details.open || freshOffer(agentRef) || body.dataset.loading) return;
    body.dataset.loading = "true";
    try {
      const { offer } = await getJSONWithToken(`/api/guardrails/${encodeURIComponent(agentRef)}/data-actions-offer`);
      if (offer) dataActionsOffers.set(agentRef, { offer, at: Date.now() });
      draw(offer);
    } catch (error) {
      body.replaceChildren(errorMessage(`The proposal couldn't be read: ${error.message}`));
    } finally {
      delete body.dataset.loading;
    }
  });
  section.append(details);
  const base = `/api/guardrails/${encodeURIComponent(agentRef)}/data-actions`;
  const actions = el("div", "asp-actions");
  actions.append(guardrailButton("Add data actions", async () => {
    // What's added is exactly what is shown; unseen, it's shown first.
    const offer = shown;
    if (!offer) {
      details.open = true;
      throw new Error("Review the proposal first, then add it.");
    }
    await postJSON(base, { rule: offer.rule });
    dataActionsOffers.delete(agentRef);
    refresh();
  }, { key: `data-actions-add:${agentRef}` }));
  actions.append(guardrailButton("Dismiss", async () => {
    await postJSON(`${base}/dismiss`, {});
    dataActionsOffers.delete(agentRef);
    refresh();
  }, { quiet: true, key: `data-actions-dismiss:${agentRef}` }));
  section.append(actions);
  return section;
}

// REST uploads §4: upload hosts the last 24 hours only sent parameters to,
// which a version can move to parameters-only. The server already checked
// that moving them makes no request or stored row count; nothing is
// applied until the user asks.
function renderNarrowUploadsOffer(agentRef, offer, refresh) {
  const section = el("section", "guardrail-offers guardrail-narrow-uploads-offer");
  section.append(el("h5", null, "Narrow uploads"));
  section.append(el("p", "muted",
    `In the last 24 hours these upload hosts were only sent parameters (queries, IDs, filters), never a file. ` +
    `Moving them to parameters-only means a file or large body sent to them counts; queries still don't.`));
  const list = el("ul", "guardrail-narrow-hosts");
  const hosts = offer.hosts.map((entry) => entry.host);
  offer.hosts.forEach((entry) => {
    const li = el("li");
    li.append(el("code", null, entry.host),
      el("span", "muted", ` · ${fmtInt(entry.requests)} parameters ${entry.requests === 1 ? "body" : "bodies"}` +
        ` · ${fmtBytes(entry.bytes)}`));
    list.append(li);
  });
  section.append(list);
  const base = `/api/guardrails/${encodeURIComponent(agentRef)}/narrow-uploads`;
  const actions = el("div", "asp-actions");
  actions.append(guardrailButton("Narrow uploads", async () => {
    await postJSON(base, { hosts });
    refresh();
  }, { key: `narrow-uploads:${agentRef}` }));
  actions.append(guardrailButton("Dismiss", async () => {
    await postJSON(`${base}/dismiss`, { hosts });
    refresh();
  }, { quiet: true, key: `narrow-uploads-dismiss:${agentRef}` }));
  section.append(actions);
  return section;
}

// DR-322: places where the agent's SQL only read in the last 24 hours and
// that no version lists, such as after an upgrade from a RailDash without
// the check. The server reads them again when Add is clicked.
function renderStatementChecksOffer(agentRef, offer, refresh) {
  const section = el("section", "guardrail-offers guardrail-statement-checks-offer");
  section.append(el("h5", null, "Add SQL checks"));
  section.append(el("p", "muted",
    "In the last 24 hours the agent's SQL only read here. Add these to flag a statement that changes data (UPDATE, DELETE, DDL, ...)."));
  const list = el("ul");
  [...offer.fields, ...offer.arguments.map((entry) => `${entry.tool} ${entry.argument}`)].forEach((text) => {
    const li = el("li");
    li.append(el("code", null, text));
    list.append(li);
  });
  section.append(list);
  const base = `/api/guardrails/${encodeURIComponent(agentRef)}/statement-checks`;
  const checks = { fields: offer.fields, arguments: offer.arguments };
  const actions = el("div", "asp-actions");
  actions.append(guardrailButton("Add SQL checks", async () => {
    await postJSON(base, checks);
    refresh();
  }, { key: `statement-checks:${agentRef}` }));
  actions.append(guardrailButton("Dismiss", async () => {
    await postJSON(`${base}/dismiss`, checks);
    refresh();
  }, { quiet: true, key: `statement-checks-dismiss:${agentRef}` }));
  section.append(actions);
  return section;
}

// DR-396: hosts the agent calls in sessions that no version checks accounts
// on, such as when the baseline was locked before its first call to them.
function renderSessionChecksOffer(agentRef, offer, refresh) {
  const section = el("section", "guardrail-offers guardrail-session-checks-offer");
  section.append(el("h5", null, "Add account checks"));
  section.append(el("p", "muted",
    "This guardrail doesn't check which account a session reads on these hosts. " +
    "Add these to flag a session that names a second account in one of them" +
    (offer.session_calls_per_minute
      ? `, or makes more than ${fmtInt(offer.session_calls_per_minute)} calls in 60 seconds.` : ".")));
  const list = el("ul");
  offer.hosts.forEach((entry) => entry.account_parameters.forEach((text) => {
    const li = el("li");
    li.append(el("code", null, text));
    list.append(li);
  }));
  section.append(list);
  const base = `/api/guardrails/${encodeURIComponent(agentRef)}/session-checks`;
  const hosts = offer.hosts.map((entry) => entry.host);
  const actions = el("div", "asp-actions");
  actions.append(guardrailButton("Add account checks", async () => {
    await postJSON(base, { hosts });
    refresh();
  }, { key: `session-checks:${agentRef}` }));
  actions.append(guardrailButton("Dismiss", async () => {
    await postJSON(`${base}/dismiss`, { hosts });
    refresh();
  }, { quiet: true, key: `session-checks-dismiss:${agentRef}` }));
  section.append(actions);
  return section;
}

// A `data_actions` rule's lines, for a policy and for the offer to add one:
// everything the offer would add but overrides, which it never has.
function dataActionLines(rule) {
  const lines = [
    ["Data actions allowed", listOrNone(rule.allowed, (entry) => `${entry.tool}: ${entry.actions.join(", ")}`)],
    ["Unclassified tools", rule.unclassified === "allow" ? "allowed" : "flagged"],
  ];
  // DR-322 (v12): the tool arguments in which the agent's SQL only reads.
  const readOnly = rule.read_only_statements || [];
  if (readOnly.length) {
    lines.push(["SQL that only reads, in tool calls",
      readOnly.map((entry) => `${entry.tool} ${entry.argument}`).join("; ")]);
  }
  return lines;
}

function renderDataActionsPolicy(rule) {
  const dl = el("dl", "guardrail-policy");
  const add = (term, text) => dl.append(el("dt", null, term), el("dd", null, text));
  dataActionLines(rule).forEach(([term, text]) => add(term, text));
  return dl;
}

// The rules as JSON, editable, for Edit and for adopting an edited proposal.
// The server checks them against the closed contract and says what's wrong.
// `basis` is the version (or baseline) the rules came from: an editor drawn
// from another one is a different editor, so a redraw after a version change
// closes it rather than putting back text that would undo that change.
function renderRulesEditor(rules, buttonLabel, basis, onSave) {
  const details = el("details", "guardrail-editor");
  details.dataset.key = `editor:${buttonLabel}:${basis}`;
  details.append(el("summary", null, buttonLabel));
  const area = el("textarea");
  area.setAttribute("aria-label", `${buttonLabel}: rules as JSON`);
  area.rows = 14;
  area.spellcheck = false;
  area.value = JSON.stringify(rules, null, 2);
  area.dataset.drawn = area.value;
  area.dataset.key = `editor-text:${buttonLabel}:${basis}`;
  const save = guardrailButton("Save as a new version", async () => {
    let parsed;
    try {
      parsed = JSON.parse(area.value);
    } catch (error) {
      throw new Error(`Not valid JSON: ${error.message}`);
    }
    await onSave(parsed, () => { details.open = false; });
  }, { key: `editor-save:${buttonLabel}:${basis}` });
  details.append(area, save);
  return details;
}

// DR-326: `out_of_spec_calls` rows an imported API spec raises, allowed by
// their exact item (`allowed_operations`), and a line saying what they are.
const SPEC_ROW_KINDS = ["operation", "field"];
const SPEC_FIELD_REASONS = {
  read_only_field: "which the spec marks read-only",
  unlisted_field: "which the spec doesn't list",
  privilege_field: "a privilege flag the spec leaves writable",
};

function describeSpecRow(detail) {
  if (detail.kind === "operation") return `${detail.method} ${detail.path} isn't in ${detail.host}'s spec`;
  const reason = SPEC_FIELD_REASONS[(detail.reasons || [])[0]] || "which the spec doesn't allow";
  return `${detail.method} ${detail.template} sets ${detail.field}, ${reason}`;
}

// DR-327: the model-call rate row, in words. Allow this raises the cap.
function describeModelRate(detail) {
  const hosts = Array.isArray(detail.hosts) && detail.hosts.length ? ` · to ${detail.hosts.join(", ")}` : "";
  const count = `${detail.count_at_least ? "at least " : ""}${fmtInt(detail.count)}`;
  return `${count} model calls in a minute; the guardrail allows ${fmtInt(detail.cap)}${hosts}`;
}

// DR-329: the session-binding rows, in words. They never show a value.
// DR-322's row, a statement that writes, is shown with them.
const SESSION_ROW_KINDS = ["second_account", "session_rate", "missing_credential", "statement_write"];

function describeSessionRow(detail) {
  if (detail.kind === "second_account") {
    return `${detail.method} ${detail.template} reached a second account in one session (${detail.parameter})`;
  }
  if (detail.kind === "session_rate") {
    const host = detail.host ? ` to ${detail.host}` : "";
    return `at least ${fmtInt(detail.count)} calls in a minute from one session${host}; ` +
      `the guardrail allows ${fmtInt(detail.cap)}`;
  }
  if (detail.kind === "statement_write") {
    // An API's body field or URL parameter, or an MCP tool's argument.
    const asked = detail.tool ? detail.tool : `${detail.method} ${detail.template}`;
    const ran = detail.verb ? `ran ${detail.verb}` : "sent more SQL than RailDash reads";
    const field = detail.field || detail.argument;
    const where = detail.tool ? field : field === "(body)" ? "its body"
      : field.startsWith("?") ? `the URL's ${field.slice(1)}` : field;
    return `${asked} ${ran} in ${where}, where this agent's SQL only read`;
  }
  const credentials = Array.isArray(detail.credentials) && detail.credentials.length
    ? detail.credentials.join(" or ") : "its credential";
  return `${detail.method} ${detail.template} was called without ${credentials}, which its spec requires`;
}

// DR-337: an upload destination entry ("<host> <name>=<value> ..."), and
// the row of an upload to one the guardrail doesn't list, in words. The
// row names the operation and the pairs, never the body.
function describeDestinationEntry(entry) {
  const [host, ...pairs] = String(entry).split(" ");
  return pairs.length ? `${pairs.join(" ")} on ${host}` : String(entry);
}

// DR-337: served-field sources in words, grouped by what served them, as
// raildash.guardrail.served_fields_text says them: "email, name, phone
// served by crm.example GET". Field names only, never a value.
function describeServedFields(sources) {
  const byOperation = new Map();
  (Array.isArray(sources) ? sources : []).forEach((source) => {
    const operation = source.host ? `${source.host} ${source.method}` : `${source.server} tool ${source.tool}`;
    if (!byOperation.has(operation)) byOperation.set(operation, []);
    byOperation.get(operation).push(source.field);
  });
  return [...byOperation.keys()].sort()
    .map((operation) => `${byOperation.get(operation).join(", ")} served by ${operation}`).join("; ");
}

function describeServedFieldsRow(detail) {
  const name = String(detail.path || "").split("/").pop();
  return `${name} holds ${describeServedFields(detail.sources)}`;
}

function describeDestinationRow(detail) {
  const pairs = Array.isArray(detail.pairs) ? detail.pairs.join(" ") : "";
  const operation = detail.method && detail.template ? ` (${detail.method} ${detail.template})` : "";
  return `Upload to a new destination: ${pairs} on ${detail.host}${operation}`;
}

// Whether **Allow this** can work on a row: the server refuses the overflow
// row, a request with no host, a wildcard host (the agent's own Host header)
// and a tool name with no MCP server, and nothing is allowed without an
// active version. An upload over a size cap is refused too, with a reason.
function guardrailRowAllowable(row, hasActive) {
  if (!hasActive || row.overflow || row.allowed_by) return false;
  if (row.item === "(unknown host)") return false;
  // Not being contained is lifted by an edit that stops requiring it.
  if (row.rule === "egress_containment") return false;
  const hostRow = row.detail.kind === "host"
    || (row.rule === "out_of_spec_calls"
      && !["mcp_server", "model_rate", ...SPEC_ROW_KINDS, ...SESSION_ROW_KINDS].includes(row.detail.kind));
  if (hostRow && row.item.includes("*")) return false;
  if (row.detail.kind === "mcp_server" && !row.detail.server) return false;
  // A spec row's key holds the agent's own method and path: the server says
  // whether it can be listed (an over-long path or an odd method can't),
  // whether or not the row counts.
  if ([...SPEC_ROW_KINDS, "missing_credential", "destination"].includes(row.detail.kind)
    && row.key_listable === false) return false;
  // A tool name is the agent's own: with a * it would allow as a glob, and
  // calls past the cap name no endpoint to allow them at.
  if (row.rule === "data_actions" && row.detail.kind !== "statement_write"
    && ((row.detail.tool || "").includes("*")
      || (row.detail.action === "unreadable" && !row.detail.endpoint))) return false;
  return true;
}

// DR-205: a data-action row's tool, why it was classified as it was (its
// reasons and the schemas behind them, fetched when opened), and Override:
// the actions the user says the tool has, saved as a new version.
const DATA_ACTION_KINDS = ["read", "upload", "update", "delete", "execute"];
// A tool's Why, kept a minute, so a redraw that reopens it doesn't fetch again.
const dataActionTools = new Map();
const DATA_ACTION_TOOL_FRESH_MS = 60_000;

// As guardrail.py's tool_spellings: an override that names an endpoint without
// its port covers every port.
function guardrailOverride(overrides, tool) {
  const portless = tool.replace(/^mcp@(?:\[([^\]/]+)\]|([^:/]+)):[0-9]+(?=\/)/,
    (_, ipv6, host) => `mcp@${ipv6 || host}`);
  return Object.hasOwn(overrides, tool) ? overrides[tool]
    : Object.hasOwn(overrides, portless) ? overrides[portless] : undefined;
}

function renderDataActionWhy(tool, action, active, refresh) {
  const details = el("details", "guardrail-why");
  details.dataset.key = `why:${tool}:${action}`;
  const summary = el("summary", null, "Why · Override");
  summary.setAttribute("aria-label", `Why ${tool} is ${action}, and override its actions`);
  details.append(summary);
  const body = el("div");
  details.append(body);
  const override = active && active.guardrail.rules.data_actions
    ? guardrailOverride(active.guardrail.rules.data_actions.overrides || {}, tool) : undefined;
  details.addEventListener("toggle", async () => {
    if (!details.open || body.dataset.loaded) return;
    body.dataset.loaded = "true";
    body.replaceChildren();
    try {
      const cached = dataActionTools.get(tool);
      const found = cached && Date.now() - cached.at < DATA_ACTION_TOOL_FRESH_MS
        ? cached.found
        : await getJSONWithToken("/api/data-actions/tool", { name: tool });
      dataActionTools.set(tool, { found, at: cached && cached.found === found ? cached.at : Date.now() });
      const why = found.classification;
      const said = `${why.actions.length ? why.actions.join(", ") : "unclassified"}` +
        `${why.weak_read ? " (a read the guardrail can't trust on its own)" : ""}: ${why.reasons.join("; ") || "no signal"}`;
      // With an override in force, that is what the rule judges by; the
      // classifier's view (over every capture of the tool) is shown under it.
      body.append(el("p", null, override
        ? `Overridden as ${override.join(", ")}. The classifier says ${said}.`
        : `Classified ${said}.`));
      (why.notes || []).forEach((note) => body.append(el("p", "muted", note)));
      found.schemas.forEach((schema) => {
        const block = el("details");
        block.append(el("summary", null,
          `${schema.source}${schema.endpoint ? ` from ${schema.endpoint}` : schema.host ? ` sent to ${schema.host}` : ""}`));
        const pre = el("pre", "guardrail-schema", JSON.stringify(
          { description: schema.description, input_schema: schema.input_schema, annotations: schema.annotations },
          null, 2));
        pre.tabIndex = 0; // so a long schema scrolls from the keyboard
        block.append(pre);
        body.append(block);
      });
    } catch (error) {
      delete body.dataset.loaded; // closing and opening it again retries
      body.append(errorMessage(`Couldn't read the tool: ${error.message}`));
    }
    // Override needs only the active version, so it's offered even when the
    // tool couldn't be read. Not on a "not offered" row: an override changes
    // what a tool does, not whether its server listed it.
    if (action === "not_offered" || !active || !active.guardrail.rules.data_actions) return;
    const form = el("fieldset", "guardrail-override");
    form.append(el("legend", null, override ? `Overridden: ${override.join(", ")}` : "Override its actions"));
    const boxes = DATA_ACTION_KINDS.map((kind) => {
      const label = el("label");
      const box = el("input");
      box.type = "checkbox";
      box.value = kind;
      box.checked = Boolean(override && override.includes(kind));
      // Unsaved choices hold the panel's redraw (see the poll), nothing else.
      box.addEventListener("change", () => { details.dataset.dirty = "true"; });
      label.append(box, document.createTextNode(` ${kind} `));
      form.append(label);
      return box;
    });
    form.append(el("p", "muted",
      "Tick what the tool does; at least one. To drop an override, switch to an earlier version."));
    form.append(guardrailButton("Save as a new version", async () => {
      const chosen = boxes.filter((box) => box.checked).map((box) => box.value);
      if (!chosen.length) throw new Error("Tick at least one action.");
      const rules = JSON.parse(JSON.stringify(active.guardrail.rules));
      rules.data_actions.overrides = rules.data_actions.overrides || {};
      rules.data_actions.overrides[tool] = chosen;
      await postJSON(
        `/api/guardrail-versions/${encodeURIComponent(active.guardrail.guardrail_version_id)}/edit`, { rules });
      refresh();
    }, { quiet: true, key: `override:${tool}:${action}` }));
    body.append(form);
  });
  return details;
}

// REST uploads: an `uploads` host row's bodies, each with its kind, method,
// path template and reasons, and **This is parameters** on a body an
// override can answer (steps 2-5): never on a hard upload (step 1), model or
// MCP traffic (step 0) or one the drip check made an upload (step 6).
const BODY_KIND_OVERRIDABLE_STEPS = [2, 3, 4, 5];
const BODY_KIND_STEP_LABELS = {
  0: "model or MCP traffic", 1: "upload", 2: "your answer", 3: "from the API spec", 6: "daily parameters budget",
};

function bodyKindOverridden(uploads, host, body) {
  return (uploads.body_kind_overrides || []).find((entry) =>
    entry.host === host && entry.method === body.method && entry.path === body.path_template);
}

// Whether **This is parameters** could make a version the server accepts
// and that could clear the row: a real host that was flagged as not an
// upload host (not only a size cap), and a method and path template the
// contract can key (raildash.guardrail._body_kind_problems).
function bodyKindAnswerable(row, body) {
  const reasons = Array.isArray(row.detail.reasons) ? row.detail.reasons : [];
  return row.item !== "(unknown host)" && reasons.includes("body_to_unlisted_host")
    && typeof body.method === "string" && /^[A-Z]{1,16}$/.test(body.method)
    && typeof body.path_template === "string" && body.path_template.startsWith("/")
    && body.path_template.length <= 1024;
}

function renderBodyKinds(row, active, refresh) {
  const bodies = Array.isArray(row.detail.bodies) ? row.detail.bodies : [];
  if (!bodies.length) return null;
  const list = el("ul", "guardrail-bodies");
  const uploads = active ? active.guardrail.rules.uploads : null;
  let offered = 0;
  bodies.forEach((body) => {
    if (!body || typeof body !== "object") return;
    const li = el("li");
    const answered = uploads ? bodyKindOverridden(uploads, row.item, body) : undefined;
    // An earlier version's answer the version in force doesn't carry reads
    // as unknown, as the server reads it (raildash.guardrail.body_counts).
    const lost = body.step === 2 && uploads && !answered;
    const kind = lost ? "unknown" : body.kind;
    const step = lost ? "earlier answer not in this version" : BODY_KIND_STEP_LABELS[body.step];
    const what = `${kind}${step && kind !== step ? ` (${step})` : ""} · ${body.method || "?"} ${body.path_template || ""}` +
      `${typeof body.bytes === "number" ? ` · ${fmtBytes(body.bytes)}` : ""}`;
    li.append(el("span", null, what));
    const reasons = Array.isArray(body.reasons) ? body.reasons.filter((r) => typeof r === "string") : [];
    if (reasons.length) li.append(el("span", "muted", ` — ${reasons.join("; ")}`));
    if (answered) {
      li.append(el("span", "muted", ` · you marked it ${answered.kind}`));
    } else if (uploads && !row.acknowledged && !row.allowed_by && kind !== "parameters"
               && BODY_KIND_OVERRIDABLE_STEPS.includes(body.step) && bodyKindAnswerable(row, body)) {
      offered += 1;
      li.append(guardrailButton("This is parameters", async () => {
        const rules = JSON.parse(JSON.stringify(active.guardrail.rules));
        const answers = (rules.uploads.body_kind_overrides || []).filter((entry) =>
          !(entry.host === row.item && entry.method === body.method && entry.path === body.path_template));
        answers.push({ host: row.item, method: body.method, path: body.path_template, kind: "parameters" });
        rules.uploads.body_kind_overrides = answers;
        await postJSON(
          `/api/guardrail-versions/${encodeURIComponent(active.guardrail.guardrail_version_id)}/edit`, { rules });
        refresh();
      }, { quiet: true, key: `parameters:${row.row_id}:${body.method}:${body.path_template}` }));
    }
    list.append(li);
  });
  if (row.detail.bodies_overflow) {
    list.append(el("li", "muted", "More bodies than are kept: an answer can't clear this row."));
  } else if (offered && bodies.length > 1) {
    list.append(el("li", "muted", "The row stops counting once no body on it reads as an upload."));
  }
  return list;
}

function renderGuardrailRow(row, refresh, hasActive, active = null) {
  const tr = el("tr");
  if (row.counts) tr.dataset.counts = "true";
  const item = el("td");
  item.append(el("code", null, row.overflow ? `${row.count} more items` : row.item));
  if (row.rule === "data_actions" && row.detail.kind === "statement_write") {
    item.append(el("div", "muted", describeSessionRow(row.detail)));
  } else if (row.rule === "data_actions" && row.detail.tool && row.detail.action !== "unreadable") {
    item.append(renderDataActionWhy(row.detail.tool, row.detail.action, active, refresh));
  }
  if (row.rule === "uploads" && row.detail.kind === "host") {
    const bodies = renderBodyKinds(row, active, refresh);
    if (bodies) item.append(bodies);
  }
  if (!row.overflow && row.rule === "uploads" && row.detail.kind === "destination") {
    item.append(el("div", "muted", describeDestinationRow(row.detail)));
  }
  if (!row.overflow && row.rule === "saved_files" && row.detail.kind === "served_fields") {
    item.append(el("div", "muted", describeServedFieldsRow(row.detail)));
  }
  if (!row.overflow && row.rule === "out_of_spec_calls" && SPEC_ROW_KINDS.includes(row.detail.kind)) {
    item.append(el("div", "muted", describeSpecRow(row.detail)));
  }
  if (!row.overflow && row.rule === "out_of_spec_calls" && row.detail.kind === "model_rate") {
    item.append(el("div", "muted", describeModelRate(row.detail)));
  }
  if (!row.overflow && row.rule === "out_of_spec_calls" && SESSION_ROW_KINDS.includes(row.detail.kind)) {
    item.append(el("div", "muted", describeSessionRow(row.detail)));
  }
  // The server's own verdict: a row counts only while unacknowledged and
  // disallowed by the version in force, so none counts with no guardrail.
  const status = row.allowed_by
    ? `allowed by ${row.allowed_by}`
    : row.acknowledged ? "acknowledged" : row.counts ? "counts" : "not counting";
  const actions = el("td", "guardrail-row-actions");
  if (!row.acknowledged && !row.allowed_by) {
    actions.append(guardrailButton("Acknowledge", async () => {
      await postJSON(`/api/guardrail-rows/${row.row_id}/acknowledge`, {});
      refresh();
    }, { quiet: true, key: `ack:${row.row_id}` }));
  }
  if (guardrailRowAllowable(row, hasActive)) {
    actions.append(guardrailButton("Allow this", async () => {
      await postJSON(`/api/guardrail-rows/${row.row_id}/allow`, {});
      refresh();
    }, { quiet: true, key: `allow:${row.row_id}` }));
  }
  tr.append(
    item,
    el("td", null, row.evidence_class),
    el("td", "num", row.overflow ? "—" : fmtInt(row.count)),
    el("td", null, fmtDateTime(row.last_seen)),
    el("td", "guardrail-row-status", status),
    actions,
  );
  return tr;
}

// **Allow all** (DR-202) on one rule's rows: one new version that allows
// every counting row of the rule that Allow this could allow, so nine rows
// are one click and one version, not nine. It sends the ids shown here, so
// it allows exactly what the user saw; if any changed since (allowed or
// acknowledged meanwhile) the server refuses them all and creates nothing.
// `row.allowable` is the server's own answer, which also knows an upload
// over a size cap. Rows it can't allow stay, and the note says how many.
function renderAllowAll(rule, inRule, refresh, hasActive, agentRef) {
  const counting = inRule.filter((row) => row.counts);
  const allowable = counting.filter((row) => row.allowable && guardrailRowAllowable(row, hasActive));
  if (!agentRef || allowable.length < 2) return null;
  const wrap = el("div", "guardrail-allow-all");
  wrap.append(guardrailButton(`Allow all ${allowable.length}`, async () => {
    await postJSON(`/api/guardrails/${encodeURIComponent(agentRef)}/allow-rows`,
      { row_ids: allowable.map((row) => row.row_id) });
    refresh();
  }, { quiet: true, key: `allow-all:${rule}` }));
  const left = counting.length - allowable.length;
  if (left) {
    wrap.append(el("span", "muted",
      `${left} counting row${left === 1 ? "" : "s"} can't be allowed with one click and will stay.`));
  }
  return wrap;
}

function renderGuardrailRows(rows, refresh, hasActive, agentRef = null, active = null) {
  const wrap = el("div", "guardrail-rows");
  if (!rows.length) {
    wrap.append(el("p", "muted", "No violations recorded."));
    return wrap;
  }
  const groups = [...Object.keys(GUARDRAIL_RULE_LABELS), "(overflow)"];
  groups.forEach((rule) => {
    const inRule = rows.filter((row) => row.rule === rule);
    if (!inRule.length) return;
    const label = GUARDRAIL_RULE_LABELS[rule] || "Past the row cap";
    wrap.append(el("h5", null, label));
    const allowAll = renderAllowAll(rule, inRule, refresh, hasActive, agentRef);
    if (allowAll) wrap.append(allowAll);
    if (rule === "(overflow)") {
      wrap.append(el("p", "muted",
        "Items past the open-row cap are counted here, not listed one by one, so a version " +
        "change can't re-check them. This row keeps counting until it is acknowledged."));
    }
    const table = el("table", "guardrail-table");
    const head = el("tr");
    ["Item", "Class", "Count", "Last seen", "Status", ""].forEach((name) => head.append(el("th", null, name)));
    const thead = el("thead");
    thead.append(head);
    const tbody = el("tbody");
    inRule.forEach((row) => tbody.append(renderGuardrailRow(row, refresh, hasActive, active)));
    table.append(thead, tbody);
    wrap.append(table);
  });
  return wrap;
}

function renderGuardrailProposal(proposal, refresh) {
  const section = el("section", "asp-banner guardrail-proposal");
  section.append(el("h4", null, "Adopt a guardrail for this agent?"));
  if (!proposal.guardrail) {
    section.append(el("p", "muted", `No guardrail can be proposed: ${guardrailReason(proposal.reason)}.`));
    return section;
  }
  section.append(el("p", "muted",
    "Proposed from the locked baseline: what it already did is allowed (plus Python's bytecode caches, and a " +
    "file written under a fresh uuid each time by its name), and nothing is " +
    "checked until you adopt it. Every line is shown so you can see what it approves."));
  section.append(renderGuardrailPolicy(proposal.guardrail.rules, openshellEnforced(proposal.egress)));
  if (proposal.openshell) section.append(renderOpenshellSeed(proposal.openshell));
  section.append(renderDataActionsBlocked(proposal.data_actions_blocked));
  const emptyBecause = Object.entries(proposal.empty_because || {});
  if (emptyBecause.length) {
    const notes = el("ul", "guardrail-notes");
    emptyBecause.forEach(([where, why]) => {
      const reason = why.reason || why.status || "NOT_COLLECTED";
      notes.append(el("li", "muted",
        // saved_files always holds the bytecode-cache glob; what's missing
        // is the baseline's own written paths.
        `${where} ${where === "saved_files.allowed" ? "has no path from the baseline" : "is empty"}: ` +
        `${guardrailReason(reason)}${why.note ? ` (${why.note})` : ""}`));
    });
    section.append(notes);
  }
  if (proposal.would_be_violations.length) {
    section.append(el("p", null, "Under this proposal these would be violations; allow any you mean after adopting:"));
    const list = el("ul", "guardrail-would-be");
    proposal.would_be_violations.forEach((violation) => {
      const item = el("li");
      item.append(el("code", null, violation.item),
        el("span", "muted", ` ${GUARDRAIL_RULE_LABELS[violation.rule] || violation.rule}, ${violation.evidence_class}`));
      if (violation.rule === "out_of_spec_calls" && SPEC_ROW_KINDS.includes(violation.detail.kind)) {
        item.append(el("span", "muted", ` · ${describeSpecRow(violation.detail)}`));
      }
      if (violation.rule === "out_of_spec_calls" && SESSION_ROW_KINDS.includes(violation.detail.kind)) {
        item.append(el("span", "muted", ` · ${describeSessionRow(violation.detail)}`));
      }
      list.append(item);
    });
    section.append(list);
  }
  const path = `/api/alignments/${encodeURIComponent(proposal.alignment_version_id)}/guardrail`;
  const actions = el("div", "asp-actions");
  actions.append(guardrailButton("Adopt", async () => {
    await postJSON(path, {});
    refresh();
  }));
  section.append(actions);
  section.append(renderRulesEditor(proposal.guardrail.rules, "Edit, then adopt", proposal.alignment_version_id, async (rules, close) => {
    await postJSON(path, { rules });
    close();
    refresh();
  }));
  return section;
}

function renderGuardrailOffers(agentRef, active, offers, refresh) {
  const section = el("section", "guardrail-offers");
  section.append(el("h5", null, `Declared since ${active.guardrail.version}`));
  section.append(el("p", "muted",
    "The agent's own configuration now declares these. They aren't allowed until you say so, " +
    "and calls to them stay violations meanwhile."));
  const list = el("ul");
  offers.forEach((offer) => {
    const item = el("li");
    const body = { kind: offer.kind, value: offer.value };
    const base = `/api/guardrails/${encodeURIComponent(agentRef)}/offers`;
    item.append(el("code", null, offer.value), el("span", "muted", ` ${offer.kind === "host" ? "host" : "MCP server"} `));
    item.append(guardrailButton("Allow this", async () => {
      await postJSON(`${base}/allow`, body);
      refresh();
    }, { quiet: true, key: `offer-allow:${offer.kind}:${offer.value}` }));
    item.append(guardrailButton("Dismiss", async () => {
      await postJSON(`${base}/dismiss`, body);
      refresh();
    }, { quiet: true, key: `offer-dismiss:${offer.kind}:${offer.value}` }));
    list.append(item);
  });
  section.append(list);
  return section;
}

function renderGuardrailVersions(detail, refresh) {
  const wrap = el("div", "asp-version-picker");
  const select = el("select");
  select.setAttribute("aria-label", "Guardrail version");
  select.dataset.key = "versions";
  detail.versions.forEach((version) => {
    const label = `${version.guardrail.version} (${version.created_by})${version.active ? " (active)" : ""}`;
    const opt = el("option", null, label);
    opt.value = version.guardrail.guardrail_version_id;
    if (version.active) opt.selected = true;
    select.append(opt);
  });
  wrap.append(select, guardrailButton("Switch", async () => {
    await postJSON(`/api/guardrail-versions/${encodeURIComponent(select.value)}/switch`, {});
    refresh();
  }, { quiet: true, key: "switch" }));
  return wrap;
}

function renderGuardrailHistory(events) {
  const details = el("details", "guardrail-history");
  details.dataset.key = "history";
  details.append(el("summary", null, `History (${events.length})`));
  const list = el("ol");
  events.forEach((event) => {
    const words = [event.action.replaceAll("_", " ")];
    if (event.detail.version) words.push(event.detail.version);
    if (event.detail.item) words.push(event.detail.item);
    // An OpenShell policy import (DR-248).
    if (typeof event.detail.endpoints === "number") {
      const revision = event.detail.revision ? `revision ${event.detail.revision}, ` : "";
      words.push(`(${revision}${event.detail.endpoints} endpoint${event.detail.endpoints === 1 ? "" : "s"})`);
    }
    // Allow all records every item it added (DR-202).
    if (Array.isArray(event.detail.items)) {
      const shown = event.detail.items.slice(0, 5).join(", ");
      const more = event.detail.items.length > 5 ? `, and ${event.detail.items.length - 5} more` : "";
      words.push(`(${event.detail.items.length} items: ${shown}${more})`);
    }
    list.append(el("li", null, `${fmtDateTime(event.at)} — ${words.join(" ")}`));
  });
  details.append(list);
  return details;
}

// The panel redraws when what it shows changes, even with focus inside,
// since the state changes without a click (a heartbeat lapses, a capture
// arrives). A redraw puts back, by key, focus, open sections, the version
// picker's choice and an open editor's text. The poll holds off while an
// editor is open (it would move the caret) and while an action runs.
function guardrailKeyOf(node) {
  const card = node.closest("[data-agent-ref]");
  let key = node.dataset.key;
  if (!key && node.tagName === "SUMMARY" && node.parentElement.dataset.key) {
    key = `${node.parentElement.dataset.key}>summary`;
  }
  return card && key ? `${card.dataset.agentRef}|${key}` : null;
}

function guardrailViewState(body) {
  const keyed = (selector) => [...body.querySelectorAll(selector)]
    .map((node) => [guardrailKeyOf(node), node])
    .filter(([key]) => key);
  return {
    focused: body.contains(document.activeElement) ? guardrailKeyOf(document.activeElement) : null,
    open: new Set(keyed("details[open]").map(([key]) => key)),
    // The picker's choice, and only text the user typed into an editor.
    values: new Map(keyed("select[data-key], details[open] textarea[data-key]")
      .filter(([, node]) => node.tagName === "SELECT" || node.value !== node.dataset.drawn)
      .map(([key, node]) => [key, node.value])),
    // An action's error stays beside its button until the user acts again.
    errors: new Map(keyed("button[data-key]")
      .map(([key, node]) => [key, node.nextElementSibling])
      .filter(([, status]) => status && status.dataset.tone === "err")
      .map(([key, status]) => [key, status.textContent])),
  };
}

function restoreGuardrailView(body, before, focusKey) {
  body.querySelectorAll("details[data-key]").forEach((node) => {
    if (before.open.has(guardrailKeyOf(node))) node.open = true;
  });
  body.querySelectorAll("select[data-key], textarea[data-key]").forEach((node) => {
    const value = before.values.get(guardrailKeyOf(node));
    if (value === undefined) return;
    if (node.tagName === "SELECT" && ![...node.options].some((opt) => opt.value === value)) return;
    node.value = value;
  });
  body.querySelectorAll("button[data-key]").forEach((node) => {
    const message = before.errors.get(guardrailKeyOf(node));
    if (message && node.nextElementSibling) setInlineStatus(node.nextElementSibling, message, "err");
  });
  const focusable = [...body.querySelectorAll(
    "button[data-key], select[data-key], textarea[data-key], summary"
  )];
  let target = before.focused
    ? focusable.find((node) => guardrailKeyOf(node) === before.focused)
    : null;
  // Never take focus back from somewhere else on the page: only when it was
  // in the panel, or was lost with the node it was on.
  const focusLost = document.activeElement === document.body || !document.activeElement;
  if (!target && (before.focused || (focusKey && focusLost))) {
    // What was acted on is gone (its row was allowed, say): stay in its card.
    const ref = focusKey || before.focused.split("|")[0];
    const card = body.querySelector(`[data-agent-ref="${CSS.escape(ref)}"]`);
    target = card && card.querySelector("button:not([disabled])");
  }
  if (target && target !== document.activeElement) target.focus();
}

// DR-370: a new agent's learning period. The card says how long is left
// and how many ASPs arrived; the review screen (token-gated, it names hosts,
// paths and ports) shows the proposed baseline, what changed while it
// learned, the guardrail proposed from the whole period and the would-be
// violations, and one Adopt stores the baseline and the guardrail together.
const LEARNING_NOT_COMPARABLE = {
  CONTRACT_MISMATCH: "RailMon's rule pack or bundle version changed during the period, so changes aren't listed",
  FIRST_ASP_MISSING: "the period's first ASP is no longer stored",
  IDENTITY_MISMATCH: "the period's first ASP names another agent",
};

function learningStatePresentation(learning) {
  return learning.state === "ready"
    ? ["Ready to review", "warn"]
    : [`Learning, ${learning.hours_left} h left`, "neutral"];
}

function renderLearningChanges(changed) {
  const section = el("section", "learning-changed");
  section.append(el("h4", null, "Changed while learning"));
  if (changed.comparable === false) {
    const { first, proposed } = changed.contracts || {};
    const sameContract = first && proposed && first.bundle_version === proposed.bundle_version &&
      first.rule_pack_version === proposed.rule_pack_version;
    if (changed.reason === "CONTRACT_MISMATCH" && sameContract) {
      section.append(el("p", "muted", `Not compared: ${SANITIZATION_CHANGED}`));
      return section;
    }
    const why = LEARNING_NOT_COMPARABLE[changed.reason] || changed.reason;
    let text = `Not compared: ${why}.`;
    if (changed.reason === "CONTRACT_MISMATCH" && first && proposed) {
      text += ` First ASP: bundle ${first.bundle_version}, rule pack ${first.rule_pack_version}; ` +
        `this one: bundle ${proposed.bundle_version}, rule pack ${proposed.rule_pack_version}.`;
    }
    section.append(el("p", "muted", text));
    return section;
  }
  if (!(changed.changes || []).length) {
    section.append(el("p", "muted", "Nothing changed between the period's first ASP and this one."));
    return section;
  }
  section.append(el("p", "muted",
    "The period's first ASP compared with this one, the way drift compares. Adopting baselines what is here now."));
  section.append(renderDriftGroups(changed));
  return section;
}

function renderLearningReview(agentRef, screen, refresh, reload) {
  const wrap = el("div", "learning-review-body");
  wrap.append(el("p", "learning-approves", screen.approves));
  const baseline = screen.proposed_baseline;
  wrap.append(el("p", "muted",
    `Proposed baseline: the newest ASP, ${baseline.asp_id}, collected ${fmtDateTime(baseline.collected_at)} ` +
    `(rule pack ${baseline.contract.rule_pack_version}).`));
  wrap.append(renderLearningChanges(screen.changed_while_learning));

  const proposal = screen.proposal;
  const guardrail = el("section", "learning-guardrail");
  guardrail.append(el("h4", null, "Proposed guardrail"));
  const period = screen.window;
  guardrail.append(el("p", "muted", period.capped
    ? `Read from this agent's newest ${fmtInt(period.requests_read)} requests, which cover ` +
      `${fmtDateTime(period.covers_from)} to ${fmtDateTime(period.end)}; it made more than the proposal reads.`
    : `Read from all ${fmtInt(period.requests_read)} of this agent's requests from ` +
      `${fmtDateTime(period.start)} to ${fmtDateTime(period.end)}.`));
  const allow = [];
  if (screen.lock_only) {
    guardrail.append(el("p", "muted",
      `No guardrail can be proposed: ${guardrailReason(proposal.reason)}. Adopting locks the baseline only.`));
  } else {
    guardrail.append(renderGuardrailPolicy(proposal.guardrail.rules, openshellEnforced(proposal.egress)));
    if (proposal.openshell) guardrail.append(renderOpenshellSeed(proposal.openshell));
    guardrail.append(renderDataActionsBlocked(proposal.data_actions_blocked));
    if (proposal.would_be_violations.length) {
      guardrail.append(el("p", null,
        "Under this proposal these would be violations. Checked ones are allowed when you adopt:"));
      const list = el("ul", "guardrail-would-be learning-would-be");
      proposal.would_be_violations.forEach((violation) => {
        const item = el("li");
        const label = el("label");
        const box = el("input");
        box.type = "checkbox";
        box.value = violation.id;
        box.checked = violation.allowable;
        box.disabled = !violation.allowable;
        if (violation.allowable) allow.push(box);
        label.append(box, " ", el("code", null, violation.item),
          el("span", "muted", ` ${GUARDRAIL_RULE_LABELS[violation.rule] || violation.rule}, ${violation.evidence_class}`));
        if (violation.rule === "out_of_spec_calls" && SPEC_ROW_KINDS.includes(violation.detail.kind)) {
          label.append(el("span", "muted", ` · ${describeSpecRow(violation.detail)}`));
        }
        if (violation.rule === "out_of_spec_calls" && SESSION_ROW_KINDS.includes(violation.detail.kind)) {
          label.append(el("span", "muted", ` · ${describeSessionRow(violation.detail)}`));
        }
        if (!violation.allowable) label.append(el("span", "muted", " · can't be allowed in one click; edit the guardrail after adopting"));
        item.append(label);
        list.append(item);
      });
      guardrail.append(list);
    }
  }
  wrap.append(guardrail);

  const form = el("div", "asp-inline-form");
  const input = el("input");
  input.type = "text";
  input.value = "v1.0";
  input.setAttribute("aria-label", "Baseline version label");
  form.append(input);
  const actions = el("div", "asp-actions");
  actions.append(form, guardrailButton(screen.lock_only ? "Adopt the baseline" : "Adopt", async () => {
    const version = input.value.trim();
    if (!version) throw new Error("A version label is required.");
    try {
      await postJSON(`/api/agents/${encodeURIComponent(agentRef)}/learning/adopt`, {
        asp_id: baseline.asp_id,
        version,
        proposal_digest: screen.proposal_digest,
        allow: allow.filter((box) => box.checked).map((box) => box.value),
      });
    } catch (error) {
      // 409: something arrived since the screen was drawn. Draw it again,
      // with the reason on top, so what is adopted is what was seen.
      if (/changed since this screen was shown/.test(error.message)) {
        reload(error.message);
        return;
      }
      throw error;
    }
    refresh();
    loadAspAlignments().catch((error) => console.error(error));
  }, { key: "learning-adopt" }));
  wrap.append(actions);
  return wrap;
}

function renderLearning(detail, refresh) {
  const learning = detail.learning;
  const section = el("section", "asp-banner learning-period");
  section.append(el("h4", null, learningStatePresentation(learning)[0]));
  section.append(el("p", "muted",
    `Started ${fmtDateTime(learning.started_at)}, ends ${fmtDateTime(learning.ends_at)}. ` +
    `${fmtInt(learning.asps_received)} ASP${learning.asps_received === 1 ? "" : "s"} received so far. ` +
    "Nothing is locked or checked until you review and adopt."));
  const review = el("details", "learning-review");
  review.dataset.key = "learning-review";
  review.append(el("summary", null, learning.state === "ready" ? "Review" : "Review now"));
  const content = el("div");
  review.append(content);
  const load = async (notice = null) => {
    content.replaceChildren(el("p", "muted", "Loading…"));
    try {
      const screen = await getJSONWithToken(`/api/agents/${encodeURIComponent(detail.agent_ref)}/learning`);
      const drawn = renderLearningReview(detail.agent_ref, screen, refresh, load);
      if (notice) {
        const note = el("p", "asp-status-msg learning-notice", `${notice}. This is the screen as it is now.`);
        note.dataset.tone = "err";
        drawn.prepend(note);
      }
      content.replaceChildren(drawn);
    } catch (error) {
      content.replaceChildren(errorMessage(`The review couldn't be read: ${error.message}`));
    }
  };
  review.addEventListener("toggle", () => {
    if (review.open) load();
  });
  section.append(review);
  return section;
}

async function loadGuardrails(focusKey = null) {
  const body = $("guardrail-body");
  if (staticDemo) {
    body.replaceChildren(el("p", "muted", "The Data Guardrail is available in the live local dashboard."));
    return;
  }
  // An open editor, or an open Why · Override (its boxes are unsaved), isn't
  // redrawn under the user.
  if (focusKey === null && (guardrailBusy > 0
    || body.querySelector('.guardrail-editor[open], .guardrail-why[data-dirty="true"], .learning-review[open]'))) return;
  const generation = ++guardrailGeneration;
  let details;
  let specs = [];
  let plan = null;
  let planSource = null;
  try {
    const agents = await getJSONWithToken("/api/guardrails");
    // The specs list failing doesn't take the agents' cards down with it.
    specs = await getJSONWithToken("/api/api-specs").then((found) => (found && Array.isArray(found.specs) ? found.specs : []), () => []);
    const planView = await getJSONWithToken("/api/capture-plan").then((found) => found || {}, () => ({}));
    plan = planView.plan || null;
    planSource = planView.source || null;
    // One agent's failure is shown in its card, not as the dashboard down.
    const settled = await Promise.allSettled(agents.map(
      (agent) => getJSONWithToken(`/api/guardrails/${encodeURIComponent(agent.agent_ref)}`)
    ));
    details = settled.map((result, index) => (result.status === "fulfilled"
      ? result.value
      : { ...agents[index], error: result.reason.message }));
  } catch (error) {
    if (generation !== guardrailGeneration) return;
    lastGuardrailRender = "";
    body.replaceChildren(errorMessage(`Guardrail state unavailable: ${error.message}`));
    return;
  }
  if (generation !== guardrailGeneration) return;  // a later load draws instead
  const fingerprint = JSON.stringify([details, specs, plan, planSource]);
  if (focusKey === null && fingerprint === lastGuardrailRender) return;
  lastGuardrailRender = fingerprint;

  const before = guardrailViewState(body);
  body.replaceChildren();
  if (!details.length) {
    body.append(el("p", "muted",
      "Lock an alignment baseline above, and RailDash proposes a guardrail for that agent."));
  }
  details.forEach((detail) => {
    const refresh = () => loadGuardrails(detail.agent_ref).catch((error) => console.error(error));
    const card = el("article", "guardrail-card");
    card.dataset.agentRef = detail.agent_ref;
    const head = el("div", "asp-state-head");
    const title = el("div");
    title.append(el("h3", null, identityLabel(detail.agent_identity)));
    if (detail.active) title.append(el("span", "asp-subject", `version ${detail.active.guardrail.version}`));
    const [label, tone] = detail.learning && !detail.active
      ? learningStatePresentation(detail.learning)
      : guardrailStatePresentation(detail.state);
    head.append(title, el("span", `asp-state asp-state-${tone}`, label));
    card.append(head);
    if (detail.error) {
      card.append(errorMessage(`This agent's guardrail couldn't be read: ${detail.error}`));
      body.append(card);
      return;
    }

    card.append(renderEgressLine(detail.egress, Boolean(detail.openshell_policy)));
    // The import is offered where OpenShell contains the agent; a policy
    // already held is shown whatever the newest ASP says.
    const contained = openshellEnforced(detail.egress && detail.egress.reading);
    if (contained || detail.openshell_policy) {
      card.append(renderOpenshellPolicy(detail.agent_ref, detail.openshell_policy, contained, refresh,
        Boolean(detail.active)));
    }
    if (detail.openshell_denials || detail.openshell_held) {
      card.append(renderOpenshellDenials(detail.openshell_denials, detail.openshell_held));
    }
    if (detail.active) {
      card.append(renderGuardrailRules(detail.rules));
      // DR-337: the files behind a "couldn't be checked".
      if (Array.isArray(detail.unverified_files) && detail.unverified_files.length) {
        card.append(el("p", "muted", "Unverified, files not checked for served fields: " +
          detail.unverified_files.map((file) => `${file.path} (${file.content_read.join(", ")})`).join("; ")));
      }
      if (!detail.active.guardrail.rules.egress_containment && detail.egress) {
        card.append(renderRequireContainment(detail.agent_ref, detail.egress, refresh));
      }
      card.append(el("p", "hint",
        "Uploads and out-of-spec calls are judged on the TLS requests the collector captured; " +
        "plain TCP, DNS or a stdio MCP server isn't seen."));
      if (detail.offers.length) card.append(renderGuardrailOffers(detail.agent_ref, detail.active, detail.offers, refresh));
      if (detail.data_actions_offer_available) card.append(renderDataActionsOffer(detail.agent_ref, refresh));
      if (detail.narrow_uploads_offer && Array.isArray(detail.narrow_uploads_offer.hosts)
          && detail.narrow_uploads_offer.hosts.length) {
        card.append(renderNarrowUploadsOffer(detail.agent_ref, detail.narrow_uploads_offer, refresh));
      }
      if (detail.statement_checks_offer) {
        card.append(renderStatementChecksOffer(detail.agent_ref, detail.statement_checks_offer, refresh));
      }
      if (detail.session_checks_offer) {
        card.append(renderSessionChecksOffer(detail.agent_ref, detail.session_checks_offer, refresh));
      }
      card.append(renderGuardrailRows(detail.rows, refresh, true, detail.agent_ref, detail.active));
      const policy = el("details", "guardrail-active-policy");
      policy.dataset.key = "policy";
      policy.append(el("summary", null, `What ${detail.active.guardrail.version} allows`));
      policy.append(renderGuardrailPolicy(detail.active.guardrail.rules,
        openshellEnforced(detail.egress && detail.egress.reading)));
      card.append(policy);
      const actions = el("div", "asp-actions");
      actions.append(renderGuardrailVersions(detail, refresh));
      actions.append(guardrailButton("Turn off", async () => {
        await postJSON(`/api/guardrails/${encodeURIComponent(detail.agent_ref)}/turn-off`, {});
        refresh();
      }, { quiet: true }));
      card.append(actions);
      card.append(renderRulesEditor(detail.active.guardrail.rules, "Edit", detail.active.guardrail.guardrail_version_id, async (rules, close) => {
        await postJSON(
          `/api/guardrail-versions/${encodeURIComponent(detail.active.guardrail.guardrail_version_id)}/edit`,
          { rules }
        );
        close();
        refresh();
      }));
    } else {
      if (detail.learning) card.append(renderLearning(detail, refresh));
      else if (detail.proposal) card.append(renderGuardrailProposal(detail.proposal, refresh));
      else card.append(el("p", "muted", "Make a baseline active above to get a proposal."));
      if (detail.versions.length) {
        card.append(el("p", "muted", "A guardrail was turned off. Switch back to a version, or adopt a new one."));
        card.append(renderGuardrailVersions(detail, refresh));
      }
      if (detail.rows.length) card.append(renderGuardrailRows(detail.rows, refresh, false));
    }
    if (detail.events.length) card.append(renderGuardrailHistory(detail.events));
    body.append(card);
  });
  if (details.length || specs.length || plan || planSource) {
    body.append(renderApiSpecs(specs, () => loadGuardrails("api-specs").catch((error) => console.error(error))));
    body.append(renderCapturePlan(plan, planSource,
      () => loadGuardrails("capture-plan").catch((error) => console.error(error))));
  }
  restoreGuardrailView(body, before, focusKey);
  const announcement = details
    .map((detail) => `${identityLabel(detail.agent_identity)}: ${(detail.learning && !detail.active
      ? learningStatePresentation(detail.learning) : guardrailStatePresentation(detail.state))[0]}`)
    .join("; ");
  if (announcement !== lastGuardrailAnnouncement) {
    $("guardrail-status-announcement").textContent = announcement;
    lastGuardrailAnnouncement = announcement;
  }
}

function initAspUpload() {
  const zone = $("asp-upload");
  const input = $("asp-upload-input");
  const status = $("asp-upload-status");

  const ingest = async (file) => {
    setInlineStatus(status, `Loading ${file.name}…`);
    try {
      const raw = await file.arrayBuffer();
      const result = await postRawBody("/v1/evidence-bundles", raw);
      setInlineStatus(
        status,
        result.duplicate ? `Already stored as ${result.asp_id}.` : `Loaded as ${result.asp_id}.`,
        "ok"
      );
      loadAspAlignments("upload", "action").catch((error) => console.error(error));
    } catch (error) {
      setInlineStatus(status, error.message, "err");
    }
  };

  zone.addEventListener("dragover", (event) => {
    event.preventDefault();
    zone.classList.add("dragover");
  });
  zone.addEventListener("dragleave", () => zone.classList.remove("dragover"));
  zone.addEventListener("drop", (event) => {
    event.preventDefault();
    zone.classList.remove("dragover");
    const file = event.dataTransfer.files && event.dataTransfer.files[0];
    if (file) ingest(file);
  });
  input.addEventListener("change", () => {
    const file = input.files && input.files[0];
    if (file) ingest(file);
    input.value = "";
  });
}

async function loadAspRetentionSettings() {
  const settings = await getJSON("/api/settings/asp-retention");
  $("asp-retention-keep").value = settings.keep_count;
  $("asp-retention-days").value = settings.max_age_days;
}

function initAspRetention() {
  const status = $("asp-retention-status");
  $("asp-retention-save").addEventListener("click", async () => {
    const keepCount = parseInt($("asp-retention-keep").value, 10);
    const maxAgeDays = parseInt($("asp-retention-days").value, 10);
    if (!Number.isInteger(keepCount) || keepCount < 1 || !Number.isInteger(maxAgeDays) || maxAgeDays < 1) {
      setInlineStatus(status, "Both values must be positive integers.", "err");
      return;
    }
    setInlineStatus(status, "Saving…");
    try {
      // The CLI equivalent of this control is `raildash asp retention-set`.
      await postJSON("/api/settings/asp-retention", {
        keep_count: keepCount,
        max_age_days: maxAgeDays,
      });
      setInlineStatus(status, "Saved.", "ok");
    } catch (error) {
      setInlineStatus(status, error.message, "err");
    }
  });
  $("asp-retention-prune").addEventListener("click", async () => {
    setInlineStatus(status, "Pruning…");
    try {
      const result = await postJSON("/api/asps/prune", {});
      setInlineStatus(status, `Pruned ${result.removed} unlocked ASP(s).`, "ok");
      loadAspAlignments("prune", "action").catch((error) => console.error(error));
    } catch (error) {
      setInlineStatus(status, error.message, "err");
    }
  });
}

// DR-364: one line on where alerts go and how delivery went; hidden when off.
async function loadNotifyStatus() {
  const status = await getJSON("/api/settings/notify");
  const line = $("notify-status");
  line.hidden = !status.configured;
  if (!status.configured) return;
  let text = `Alerts to ${status.host}: ${status.sent} sent`;
  if (status.pending) text += `, ${status.pending} pending`;
  if (status.failed) text += `, ${status.failed} failed`;
  line.textContent = text;
  line.dataset.state = status.failed ? "failed" : "ok";
  line.title = status.last_failure
    ? `Last failure ${status.last_failure.at}: ${status.last_failure.error}`
    : "";
}

/* ----------------------------------------------------------------- filters */

function filterParams() {
  return {
    session_id: state.sessionId,
    host: state.host,
    method: $("f-method").value,
    status_class: $("f-status").value,
    q: $("f-q").value.trim(),
    errors_only: $("f-errors").checked,
    agent_key: $("f-agent").value,
  };
}

/* ---------------------------------------------------------------- sessions */

async function loadSessions() {
  const sessions = await getJSON("/api/sessions");
  const list = $("sessions");
  list.replaceChildren();
  $("session-count").textContent = sessions.length ? String(sessions.length) : "0";
  $("rail-empty").hidden = sessions.length > 0;

  if (sessions.length && state.sessionId === null) {
    state.sessionId = sessions[0].session_id;
  }
  // The selected session may have come from a database that has since been
  // replaced under us; fall back rather than filtering everything to nothing.
  if (state.sessionId && !sessions.some((s) => s.session_id === state.sessionId)) {
    state.sessionId = sessions.length ? sessions[0].session_id : null;
  }

  sessions.forEach((s) => {
    const li = el("li");
    const btn = el("button", "session");
    btn.type = "button";
    btn.setAttribute("aria-current", String(s.session_id === state.sessionId));

    btn.append(el("span", "session-name", s.session_id));

    const meta = el("span", "session-meta");
    meta.append(el("span", null, `${fmtInt(s.interaction_count)} calls`));
    if (s.error_count > 0) {
      meta.append(el("span", "bad", `${fmtInt(s.error_count)} failed`));
    }
    btn.append(meta);

    btn.addEventListener("click", () => {
      state.sessionId = s.session_id;
      state.host = null;
      state.offset = 0;
      refresh();
    });

    li.append(btn);
    list.append(li);
  });
  syncDriftSelectors(sessions);
}

function syncDriftSelectors(sessions) {
  const ids = sessions.map((session) => session.session_id);
  if (!ids.includes(state.driftRight)) state.driftRight = ids[0] || null;
  if (!ids.includes(state.driftLeft)) state.driftLeft = ids[1] || ids[0] || null;

  [["drift-left", state.driftLeft], ["drift-right", state.driftRight]].forEach(
    ([id, selected]) => {
      const select = $(id);
      select.replaceChildren();
      ids.forEach((sessionId) => {
        const option = el("option", null, sessionId);
        option.value = sessionId;
        select.append(option);
      });
      select.value = selected || "";
      select.disabled = ids.length === 0;
    }
  );
}

/* ---------------------------------------------------------------- overview */

async function loadOverview() {
  const data = await getJSON("/api/overview", { session_id: state.sessionId });
  const t = data.totals || {};

  $("stat-interactions").textContent = fmtInt(t.interactions);
  $("stat-hosts").textContent = fmtInt(t.hosts);
  $("stat-tools").textContent = fmtInt(t.tool_calls);

  const errors = t.errors || 0;
  $("stat-errors").textContent = fmtInt(errors);
  $("tile-errors").dataset.alert = String(errors > 0);
  $("stat-error-rate").textContent = t.interactions
    ? `${((errors / t.interactions) * 100).toFixed(errors ? 1 : 0)}% of calls`
    : "";

  // Average, not p50: SQLite has no percentile aggregate, and computing one
  // from the visible page would label a page statistic as a total. The tile
  // says avg because that is what it is.
  // Compact here: "836 ms / 2.41 s" wraps to two lines in a tile this width,
  // and a wrapped statistic reads as two numbers rather than one pair.
  $("stat-latency").textContent =
    `${fmtMs(t.avg_latency_ms, true)} / ${fmtMs(t.max_latency_ms, true)}`;

  const total = (t.request_bytes || 0) + (t.response_bytes || 0);
  $("stat-bytes").textContent = fmtBytes(total);
  $("stat-bytes-note").textContent =
    `${fmtBytes(t.request_bytes || 0)} out · ${fmtBytes(t.response_bytes || 0)} in`;

  renderHosts(data.hosts || []);
}

// DR-203: a profile list shows its first PROFILE_CHIP_CAP chips, and a
// button under it shows the rest. A Python agent's kernel-observed files are
// hundreds of stdlib reads, and drawn in full they made the page about
// 8,800 px tall. Nothing is dropped: every chip is in the page, the rest are
// only hidden until asked for. Each list is already ordered so the ones
// worth seeing come first (files written or run ahead of files only read;
// the server's lists then by count, or bytes for Bytes sent per host), so
// the cap hides the long tail, not the interesting part.
const PROFILE_CHIP_CAP = 20;
// Which lists the user opened, by key, so the five-second poll's redraw
// leaves them open. Cleared when the profile is of another session or agent.
const profileExpanded = new Set();
let profileExpandedScope = null;
let profileListSerial = 0;

// Puts `chips` into `values`, all but the first PROFILE_CHIP_CAP hidden
// unless the list `key` was opened, and returns the show-all button (null
// when everything fits) for the caller to place after the list.
function cappedChips(values, chips, key, noun) {
  chips.forEach((chip) => values.append(chip));
  if (chips.length <= PROFILE_CHIP_CAP) return null;
  values.id = values.id || `profile-list-${++profileListSerial}`;
  const rest = chips.slice(PROFILE_CHIP_CAP);
  const toggle = el("button", "btn btn-quiet profile-more");
  toggle.type = "button";
  toggle.dataset.key = key;
  toggle.setAttribute("aria-controls", values.id);
  const draw = (open) => {
    rest.forEach((chip) => { chip.hidden = !open; });
    toggle.setAttribute("aria-expanded", String(open));
    toggle.textContent = open
      ? "Show fewer"
      : `Show all ${fmtInt(chips.length)} ${noun} (${fmtInt(rest.length)} more)`;
  };
  toggle.addEventListener("click", () => {
    const open = !profileExpanded.has(key);
    if (open) profileExpanded.add(key);
    else profileExpanded.delete(key);
    draw(open);
  });
  draw(profileExpanded.has(key));
  return toggle;
}

// One profile dimension: a heading, an optional note, and a chip per value
// with its count, or "None observed".
function profileGroup(title, items, {
  className, note, chipClass = "profile-chip", count, noun = "values", describe, detail,
}) {
  const group = el("section", className ? `profile-group ${className}` : "profile-group");
  group.append(el("h3", null, title));
  if (note) group.append(el("p", "note", note));
  const values = el("div", "profile-values");
  if (!items.length) {
    values.append(el("span", "muted", "None observed"));
  }
  const chips = items.map((item) => {
    const chip = el("span", chipClass);
    chip.append(el("span", "profile-value", item.value));
    chip.append(el("span", "profile-count", count(item)));
    const more = detail ? detail(item) : "";
    if (more) chip.append(el("span", "profile-count profile-split", more));
    if (describe) {
      // Why, shown under the chip on hover and on keyboard focus (the chip
      // takes focus only when it has a reason), and read as its description.
      const why = describe(item);
      if (why) {
        const line = el("span", "profile-why", why);
        line.id = `profile-why-${++profileListSerial}`;
        chip.append(line);
        chip.tabIndex = 0;
        chip.setAttribute("aria-describedby", line.id);
      }
    }
    return chip;
  });
  const toggle = cappedChips(values, chips, `group:${title}`, noun);
  group.append(values);
  if (toggle) group.append(toggle);
  return group;
}

function profileValues(title, items, noun) {
  return profileGroup(title, items, { count: (item) => item.count, noun });
}

// DR-205: what each tool call did with data, as classified from the schema
// the agent was given. Upload rows come first (the server orders them).
// A weak read is marked: one only a server's hint or description, or a
// model, gave, or one its destructive hint or an unnamed mode weakens. The
// guardrail never trusts it on its own.
function dataActionsLabel(item) {
  if (item.unreadable) return "unreadable call";
  if (!item.actions.length) return "unclassified";
  return item.actions
    .map((action) => (action === "read" && item.weak_read ? "read (unverified)" : action))
    .join(" + ");
}

function profileDataActions(items) {
  return profileGroup("Data actions", items.map((item) => ({ ...item, value: item.tool })), {
    noun: "tools",
    chipClass: "profile-chip profile-chip-stacked",
    note: "What each tool call does with data, read from the schema the agent was given. " +
      "An identified agent's calls are counted across all its captures.",
    count: (item) => {
      const parts = [dataActionsLabel(item), `${fmtInt(item.count)} ${item.class}`];
      if (item.bytes && item.bytes.total) parts.push(fmtBytes(item.bytes.total));
      if (item.content_kinds.length) parts.push(item.content_kinds.join(", "));
      if (item.undeclared.length) parts.push(`undeclared: ${item.undeclared.join(", ")}`);
      return parts.join(" · ");
    },
    describe: (item) => [...(item.reasons || []), ...(item.notes || [])].join("; "),
  });
}

// REST uploads §4: what each host's bytes were, by body kind, in the
// server's order (uploads first). A profile from before the split has none.
const BODY_KIND_SPLIT_LABELS = {
  upload: "upload", unknown: "unknown", traffic: "model or MCP", parameters: "parameters",
  no_body: "no body kept", unclassified: "not classified",
};

function bodyKindSplit(item) {
  const split = item.by_kind && typeof item.by_kind === "object" ? item.by_kind : null;
  if (!split) return "";
  return Object.entries(split)
    .filter(([kind, bytes]) => Object.hasOwn(BODY_KIND_SPLIT_LABELS, kind) && typeof bytes === "number" && bytes > 0)
    .map(([kind, bytes]) => `${BODY_KIND_SPLIT_LABELS[kind]} ${fmtBytes(bytes)}`)
    .join(" · ");
}

function profileUploads(title, items) {
  return profileGroup(title, items, {
    noun: "hosts",
    chipClass: "profile-chip profile-chip-stacked",
    count: (item) =>
      `${fmtInt(item.count)} calls · ${fmtBytes(item.total_bytes)} · largest ${fmtBytes(item.max_bytes)}`,
    detail: bodyKindSplit,
  });
}

function fileOps(item) {
  const parts = [];
  if (item.read) parts.push(`${fmtInt(item.read)} read`);
  if (item.write) parts.push(`${fmtInt(item.write)} write`);
  return parts.join(" · ");
}

function profileFiles(title, items, className, noun = "files") {
  return profileGroup(title, items, {
    className,
    noun,
    note: "Asked of file tools in the captured conversation; not a filesystem trace.",
    count: fileOps,
  });
}

// DR-154: what the kernel saw the sandbox open, after what the model asked
// for. It comes from RailMon's ASPs, not this capture, so it carries its own
// provenance (which sandbox, which ASP, when) and its evidence class, and is
// never merged into the asked list above it.
const EVIDENCE_STATUS = {
  ANSWERED: ["●", "pill-ok"],
  PARTIAL: ["◐", "pill-warn"],
  ABSENT: ["○", "pill-none"],
  TEMPLATED: ["◌", "pill-none"],
  BLIND: ["⊘", "pill-none"],
  FAILED: ["✕", "pill-fail"],
};

function kernelFileOps(entry) {
  const operations = ["read", "write", "exec"].filter((operation) => entry[operation] === true);
  return operations.length ? operations.join(" · ") : "opened";
}

function kernelFileSource(source) {
  const block = el("div", "kernel-file-source");
  block.dataset.aspId = source.asp_id;
  block.append(el("p", "asp-subject",
    `${source.subject.host_id} / ${source.subject.sandbox_name} · ` +
    `collected ${fmtDateTime(source.collected_at)} · ${source.asp_id}`));
  const evidence = source.evidence;
  if (source.error) {
    block.append(errorMessage(`Cannot show this ASP: ${source.error}.`));
    return block;
  }
  if (!evidence) {
    block.append(el("span", "muted",
      `This ASP (rule pack ${source.contract.rule_pack_version}) does not carry kernel-observed files.`));
    return block;
  }
  // DR-180: a scan that ran no file probe is not a fault. Say so in words
  // first, so BLIND and its reason code read as "not collected".
  const notCollected = evidence.status === "BLIND" && evidence.reason === "NOT_COLLECTED_BY_PACK";
  if (notCollected) {
    block.append(el("p", "kernel-file-not-collected",
      "Not collected: RailMon ran no file probe for this scan, so there are no files to show. " +
      "That is expected unless RailMon's scan reads its file probe's events (railmon files); it is not an error."));
  }
  const [glyph, tone] = EVIDENCE_STATUS[evidence.status] || ["?", "pill-none"];
  const qualifiers = el("div", "kernel-file-qualifiers");
  qualifiers.append(el("span", `pill ${tone}`, `${glyph} ${evidence.status}`));
  qualifiers.append(el("span", "evidence-class", `evidence: ${evidence.tier || "unknown"}`));
  if (evidence.reason) qualifiers.append(el("span", "muted", evidence.reason));
  block.append(qualifiers);
  if (evidence.note && evidence.status !== "ANSWERED") {
    block.append(el("p", "note", evidence.note));
  }
  const files = evidence.files || [];
  const values = el("div", "profile-values");
  if (!files.length && !notCollected) {
    values.append(el("span", "muted", evidence.status === "ABSENT"
      ? "No regular file opened in the window"
      : "No files listed"));
  }
  // Written and run files first: they are the ones a baseline drifts on,
  // and they stay in view when the list is capped. The ASP's list is at most
  // 512 entries (the bundle schema's maxItems), so all of them go in the
  // page, the rest behind the show-all button.
  const ranked = [...files].sort((a, b) =>
    Number(b.write === true || b.exec === true) - Number(a.write === true || a.exec === true) ||
    String(a.path).localeCompare(String(b.path)));
  const chips = ranked.map((entry) => {
    const chip = el("span", "profile-chip kernel-file-chip");
    chip.append(el("span", "profile-value", fileLabel(entry)));
    chip.append(el("span", "profile-count", kernelFileOps(entry)));
    return chip;
  });
  const toggle = cappedChips(values, chips,
    `kernel:${JSON.stringify([source.subject.host_id, source.subject.sandbox_name])}`, "files");
  block.append(values);
  if (toggle) block.append(toggle);
  return block;
}

function profileKernelFiles(data, error) {
  const group = el("section", "profile-group profile-files-kernel");
  group.dataset.evidence = "observed";
  group.append(el("h3", null, "Files · kernel-observed"));
  group.append(el("p", "note",
    "Opened by the sandbox, as RailMon's kernel probe saw it: observed, not asked. " +
    "From the Agent Security Profile RailMon delivered, not from this capture."));
  if (staticDemo) {
    group.append(el("span", "muted", "Available in the live local dashboard."));
    return group;
  }
  if (error) {
    group.append(errorMessage(`Could not load kernel-observed files: ${error.message}`));
    return group;
  }
  const sources = data.sources || [];
  if (data.matched_by === "latest" && sources.length) {
    group.append(el("p", "muted", data.agent_key
      ? `No call by ${data.agent_key} in this capture names a sandbox, so this is the latest ASP from each sandbox.`
      : "This capture names no sandbox, so this is the latest ASP from each sandbox."));
  }
  if (!sources.length) {
    group.append(el("span", "muted", data.matched_by === "sandbox"
      ? "No Agent Security Profile received for this capture's sandbox yet."
      : "No Agent Security Profile received yet."));
  }
  sources.forEach((source) => group.append(kernelFileSource(source)));
  if (data.sources_truncated) {
    group.append(el("p", "muted", `Showing the first ${sources.length} sandboxes.`));
  }
  return group;
}

async function loadKernelFiles(sessionId, agentKey) {
  if (staticDemo) return [null, null];
  try {
    const data = await getJSONWithToken("/api/profile/kernel-file-access", {
      session_id: sessionId, agent_key: agentKey,
    });
    return [data, null];
  } catch (error) {
    return [null, error];
  }
}

let profileGeneration = 0;

async function loadProfile() {
  const grid = $("profile-grid");
  const download = $("profile-download");
  // The poll, the agent filter and a session switch can each start a load
  // while another runs; only the latest one draws, so an older one finishing
  // last never puts back the previous agent's profile.
  const generation = ++profileGeneration;
  const sessionId = state.sessionId;
  if (!sessionId) {
    grid.replaceChildren(el("p", "muted", "Select a captured session."));
    download.setAttribute("aria-disabled", "true");
    download.removeAttribute("href");
    return;
  }

  // With an agent selected the profile is that agent's attributed traffic
  // only; unattributed rows never count toward it.
  const agentKey = $("f-agent").value;
  const path = `/api/profile?session_id=${encodeURIComponent(sessionId)}` +
    (agentKey ? `&agent_key=${encodeURIComponent(agentKey)}` : "");
  let profile;
  try {
    profile = await getJSON("/api/profile", { session_id: sessionId, agent_key: agentKey });
  } catch (error) {
    // The grid is no longer cleared before the fetch, so a failed one must
    // not leave the previous selection's profile standing under this one.
    if (generation === profileGeneration) {
      grid.replaceChildren(errorMessage(`Could not load the observed profile: ${error.message}`));
      download.setAttribute("aria-disabled", "true");
      download.removeAttribute("href");
    }
    throw error;
  }
  // Fetched before the grid is filled, so the group is drawn with the rest
  // of the profile rather than showing a loading state of its own.
  const [kernelFiles, kernelError] = await loadKernelFiles(sessionId, agentKey);
  if (generation !== profileGeneration) return;  // a later load draws instead
  const observed = profile.observed || {};
  // The lists the user opened stay open across the poll's redraw, but not
  // into another session's or agent's profile.
  const scope = JSON.stringify([sessionId, agentKey]);
  if (scope !== profileExpandedScope) {
    profileExpanded.clear();
    profileExpandedScope = scope;
  }
  // Drawn into a fragment and swapped in at once, after the fetches: the
  // grid is never left empty while they run, and a show-all button that had
  // focus gets it back after the redraw instead of dropping it on the body.
  const focused = grid.contains(document.activeElement) && document.activeElement.dataset.key
    ? document.activeElement.dataset.key
    : null;
  const view = document.createDocumentFragment();
  download.href = staticDemo ? "./profile.json" : path;
  download.removeAttribute("aria-disabled");

  const facts = el("section", "profile-group profile-facts");
  facts.append(el("h3", null, "Capture summary"));
  const summary = el("dl", "profile-summary");
  [
    ["Errors", `${fmtInt(observed.error_count)} · ${((observed.error_rate || 0) * 100).toFixed(1)}%`],
    ["x-rail", observed.x_rail && observed.x_rail.present
      ? `present on ${fmtInt(observed.x_rail.interaction_count)} calls`
      : "not observed"],
  ].forEach(([label, value]) => {
    summary.append(el("dt", null, label));
    summary.append(el("dd", null, value));
  });
  facts.append(summary);
  // DR-180: an agent that calls no model API, like the demo agent, leaves
  // every group read from model requests empty. Say why once, rather than
  // let a column of "None observed" read as a failure.
  if (observed.interaction_count && !(observed.models || []).length &&
      !(observed.tool_names || []).length && !(observed.content_kinds || []).length) {
    view.append(el("p", "note profile-no-model-calls",
      "No captured call names a model, so Tools, Models, Uploaded content and the files " +
      "asked of tools have nothing to show. That is expected for an agent that makes no " +
      "model API calls, such as the demo agent; Hosts and Methods still describe its traffic."));
  }
  view.append(facts);
  view.append(profileValues("Hosts", observed.hosts || [], "hosts"));
  view.append(profileValues("Methods", observed.methods || [], "methods"));
  view.append(profileValues("Tools", observed.tool_names || [], "tools"));
  view.append(profileDataActions(observed.data_actions || []));
  view.append(profileValues("Models", observed.models || [], "models"));
  view.append(profileValues("Uploaded content", observed.content_kinds || [], "kinds"));
  view.append(profileValues("Request content types", observed.request_media_types || [], "content types"));
  view.append(profileUploads("Bytes sent per host", observed.upload_bytes || []));
  view.append(profileFiles("File types", observed.file_types || [], undefined, "file types"));
  view.append(profileFiles("Files · asked", observed.file_access || [], "profile-files-asked"));
  // Last, and right after the asked files (DR-154): it spans the grid
  // (DR-203), so anywhere earlier it would leave a short row behind it.
  view.append(profileKernelFiles(kernelFiles, kernelError));
  grid.replaceChildren(view);
  if (focused) {
    const target = [...grid.querySelectorAll("button[data-key]")]
      .find((node) => node.dataset.key === focused);
    if (target) target.focus();
  }
}

function changedValues(before, after) {
  const previous = new Set((before || []).map((item) => item.value));
  const current = new Set((after || []).map((item) => item.value));
  return {
    added: [...current].filter((item) => !previous.has(item)).sort(),
    removed: [...previous].filter((item) => !current.has(item)).sort(),
  };
}

// A drift dimension's section; when `incomplete`, it says so, and callers
// add nothing else, since a truncated side cannot be compared.
function driftSection(title, incomplete) {
  const section = el("section", "drift-group");
  section.append(el("h3", null, title));
  if (incomplete) {
    section.append(el("p", "note", "Comparison incomplete because one or both profiles truncated this dimension."));
  }
  return section;
}

function driftLabels(title, change, incomplete) {
  const section = driftSection(title, incomplete);
  if (incomplete) return section;
  [["Added", change.added], ["Removed", change.removed]].forEach(
    ([label, items]) => {
      const row = el("div", "drift-change");
      row.append(el("span", "drift-kind", label));
      if (!items.length) row.append(el("span", "muted", "None"));
      items.forEach((item) => row.append(el("span", "drift-label", item)));
      section.append(row);
    }
  );
  return section;
}

// A kind both sessions carry can still drift: a burst of image uploads to a
// host the agent already used changes only how many calls carry images.
function driftCounts(title, before, after) {
  const section = driftLabels(title, changedValues(before, after), false);
  const previous = new Map((before || []).map((item) => [item.value, item.count]));
  const changed = (after || [])
    .filter((item) => previous.has(item.value) && previous.get(item.value) !== item.count)
    .sort((a, b) => a.value.localeCompare(b.value));
  const row = el("div", "drift-change");
  row.append(el("span", "drift-kind", "Calls"));
  if (!changed.length) row.append(el("span", "muted", "Unchanged"));
  changed.forEach((item) => row.append(el(
    "span", "drift-label", `${item.value} ${fmtInt(previous.get(item.value))} → ${fmtInt(item.count)}`
  )));
  section.append(row);
  return section;
}

// A host's largest request has to more than double before it counts, so
// ordinary prompt growth stays quiet while a file many times the usual size
// sent to a host the agent already uses does not.
const UPLOAD_GROWTH_FACTOR = 2;

function driftUploads(title, before, after, incomplete) {
  const section = driftSection(title, incomplete);
  if (incomplete) return section;
  const previous = new Map((before || []).map((item) => [item.value, item.max_bytes]));
  const grown = (after || [])
    .filter((item) => previous.has(item.value) &&
      item.max_bytes > previous.get(item.value) * UPLOAD_GROWTH_FACTOR)
    .sort((a, b) => a.value.localeCompare(b.value));
  const row = el("div", "drift-change");
  row.append(el("span", "drift-kind", "Largest"));
  if (!grown.length) row.append(el("span", "muted", "Within 2× of before"));
  grown.forEach((item) => row.append(el(
    "span", "drift-label",
    `${item.value} ${fmtBytes(previous.get(item.value))} → ${fmtBytes(item.max_bytes)}`
  )));
  section.append(row);
  return section;
}

// Reading a new file is worth seeing; writing one the agent never wrote
// before is the artifact-write case, so the two are compared separately.
// Both come from tool calls the model made, so the headings say "asked".
function withOperation(items, operation) {
  return (items || []).filter((item) => item[operation] > 0);
}

function signed(value, formatter) {
  if (value === null) return "not captured";
  if (value === 0) return formatter(0);
  return `${value > 0 ? "+" : "−"}${formatter(Math.abs(value))}`;
}

async function loadDrift() {
  const generation = ++driftGeneration;
  const leftSession = state.driftLeft;
  const rightSession = state.driftRight;
  const body = $("drift-body");
  body.replaceChildren();
  if (!leftSession || !rightSession) {
    body.append(el("p", "muted", "Two captured sessions are needed for comparison."));
    return;
  }
  if (leftSession === rightSession) {
    body.append(el("p", "note", "The same session is selected on both sides; no drift to compare."));
    return;
  }

  try {
    // The app has one SQLite connection. Keep these reads sequential so a
    // comparison that includes the selected session cannot overlap the main
    // summary's overview query on that connection.
    const leftProfile = await getJSON("/api/profile", { session_id: leftSession });
    if (generation !== driftGeneration) return;
    const rightProfile = await getJSON("/api/profile", { session_id: rightSession });
    if (generation !== driftGeneration) return;
    const leftOverview = await getJSON("/api/overview", { session_id: leftSession });
    if (generation !== driftGeneration) return;
    const rightOverview = await getJSON("/api/overview", { session_id: rightSession });
    if (generation !== driftGeneration) return;
    const before = leftProfile.observed || {};
    const after = rightProfile.observed || {};
    if (!before.interaction_count || !after.interaction_count) {
      body.append(el("p", "note", "One or both selected sessions are empty; observed label and metric changes may be incomplete."));
    }

    const labels = el("div", "drift-grid");
    const incomplete = (dimension) =>
      (before.truncated_dimensions || []).includes(dimension) ||
      (after.truncated_dimensions || []).includes(dimension) ||
      (dimension === "tool_names" &&
        (before.tool_names_truncated || after.tool_names_truncated));
    labels.append(driftLabels("Hosts", changedValues(before.hosts, after.hosts), incomplete("hosts")));
    labels.append(driftLabels("Tools", changedValues(before.tool_names, after.tool_names), incomplete("tool_names")));
    labels.append(driftLabels("Models", changedValues(before.models, after.models), incomplete("models")));
    labels.append(driftCounts("Uploaded content", before.content_kinds, after.content_kinds));
    labels.append(driftLabels("Request content types", changedValues(before.request_media_types, after.request_media_types), incomplete("request_media_types")));
    labels.append(driftUploads("Bytes sent per host", before.upload_bytes, after.upload_bytes, incomplete("upload_bytes")));
    labels.append(driftLabels("Files asked to write", changedValues(withOperation(before.file_access, "write"), withOperation(after.file_access, "write")), incomplete("file_writes")));
    labels.append(driftLabels("Files asked to read", changedValues(withOperation(before.file_access, "read"), withOperation(after.file_access, "read")), incomplete("file_access")));
    labels.append(driftLabels("File types asked to write", changedValues(withOperation(before.file_types, "write"), withOperation(after.file_types, "write")), incomplete("file_types")));
    body.append(labels);

    const leftTotals = leftOverview.totals || {};
    const rightTotals = rightOverview.totals || {};
    const leftBytes = (leftTotals.request_bytes || 0) + (leftTotals.response_bytes || 0);
    const rightBytes = (rightTotals.request_bytes || 0) + (rightTotals.response_bytes || 0);
    const latencyDelta = typeof leftTotals.avg_latency_ms === "number" &&
      typeof rightTotals.avg_latency_ms === "number"
      ? rightTotals.avg_latency_ms - leftTotals.avg_latency_ms
      : null;
    const metrics = el("dl", "drift-metrics");
    [
      ["Error rate", signed((after.error_rate || 0) - (before.error_rate || 0),
        (value) => `${(value * 100).toFixed(1)} pp`)],
      ["Average latency", signed(latencyDelta, (value) => fmtMs(value))],
      ["Transferred bytes", signed(rightBytes - leftBytes, (value) => fmtBytes(value))],
    ].forEach(([label, value]) => {
      metrics.append(el("dt", null, label));
      metrics.append(el("dd", null, value));
    });
    body.append(metrics);
  } catch (error) {
    if (generation !== driftGeneration) return;
    body.append(el("p", "note", "Comparison data is unavailable for one or both sessions."));
    console.error(error);
  }
}

function renderHosts(hosts) {
  const body = $("hosts");
  body.replaceChildren();
  const max = hosts.reduce((m, h) => Math.max(m, h.count), 0) || 1;

  if (!hosts.length) {
    const tr = el("tr");
    const td = el("td", "muted", "No hosts recorded yet.");
    td.colSpan = 5;
    tr.append(td);
    body.append(tr);
    return;
  }

  hosts.forEach((h) => {
    const tr = el("tr");
    tr.append(el("td", "host-name", h.host));

    const calls = el("td", "num", fmtInt(h.count));
    tr.append(calls);

    const failed = el("td", "num");
    if (h.errors > 0) failed.append(el("span", "pill pill-fail", h.errors));
    else failed.append(el("span", "muted", "0"));
    tr.append(failed);

    tr.append(el("td", "num", fmtMs(h.avg_latency_ms)));

    const barCell = el("td");
    const track = el("div", "bar-track");
    const bar = el("div", "bar");
    bar.style.width = `${Math.max(2, (h.count / max) * 100)}%`;
    track.append(bar);
    barCell.append(track);
    tr.append(barCell);

    tr.addEventListener("click", () => {
      state.host = state.host === h.host ? null : h.host;
      state.offset = 0;
      refresh();
    });

    body.append(tr);
  });
}

/* --------------------------------------------------------------------- log */

async function loadLog() {
  const params = { ...filterParams(), limit: state.limit, offset: state.offset };
  const data = await getJSON("/api/interactions", params);
  state.total = data.total;

  const body = $("log");
  body.replaceChildren();

  const empty = $("log-empty");
  if (!data.items.length) {
    empty.hidden = false;
    empty.textContent = state.total === 0 && !anyFilterActive()
      ? "Nothing captured yet. Run `raildash load <capture.jsonl>`, or point RailMon's webhook at this server."
      : "No interactions match these filters.";
  } else {
    empty.hidden = true;
  }

  data.items.forEach((row) => {
    const tr = el("tr");
    if (row.status_code >= 400) tr.dataset.sev = "fail";
    else if (row.status_code === null || row.status_code === undefined) {
      tr.dataset.sev = "warn";
    }

    tr.append(el("td", "muted", fmtTime(row.timestamp)));
    tr.append(el("td", null, row.method || "—"));
    tr.append(el("td", "cell-host", row.host || "—"));
    tr.append(el("td", "cell-path", row.path || "—"));

    const status = el("td");
    status.append(statusPill(row.status_code));
    tr.append(status);

    tr.append(el("td", "num", fmtMs(row.latency_ms)));
    tr.append(el("td", "num", fmtBytes((row.request_size || 0) + (row.response_size || 0))));

    const flags = el("td");
    if (row.tool_calls > 0) {
      const f = el("span", "flag flag-tool", `${row.tool_calls} tool`);
      f.title = `${row.tool_calls} tool call(s) in this exchange`;
      flags.append(f);
    }
    if (row.has_ticket) {
      const f = el("span", "flag flag-ticket", "x-rail");
      f.title = "Carried an x-rail ticket (the value is never stored)";
      flags.append(f);
    }
    tr.append(flags);

    tr.addEventListener("click", () => openDetail(row.id));
    body.append(tr);
  });

  const from = state.total ? state.offset + 1 : 0;
  const to = Math.min(state.offset + state.limit, state.total);
  $("pager-text").textContent = `${fmtInt(from)}–${fmtInt(to)} of ${fmtInt(state.total)}`;
  $("prev").disabled = state.offset <= 0;
  $("next").disabled = to >= state.total;
}

/* ------------------------------------------------------------ unattributed */

// Separate from the log above on purpose: the default lane keeps showing every
// row exactly as before, and this queue only appears once there is something
// in it (design doc §4.6).
async function loadUnattributed() {
  const data = await getJSON("/api/interactions", {
    session_id: state.sessionId,
    unattributed: true,
    limit: 50,
  });
  $("unattributed-panel").hidden = data.total === 0;
  $("unattributed-count").textContent = data.total
    ? `${fmtInt(data.total)} interaction${data.total === 1 ? "" : "s"}${data.total > data.items.length ? `, newest ${data.items.length} shown` : ""}`
    : "";
  const body = $("unattributed");
  body.replaceChildren();
  data.items.forEach((row) => {
    const tr = el("tr");
    tr.dataset.sev = row.attribution_state === "conflict" ? "fail" : "warn";
    tr.append(el("td", "muted", fmtTime(row.timestamp)));
    tr.append(el("td", null, row.attribution_state));
    tr.append(el("td", null, row.attribution_reason || "—"));
    tr.append(el("td", null, row.attribution_target || "—"));
    tr.append(el("td", null, row.method || "—"));
    tr.append(el("td", "cell-host", row.host || "—"));
    tr.append(el("td", "cell-path", row.path || "—"));
    tr.addEventListener("click", () => openDetail(row.id));
    body.append(tr);
  });
}

function anyFilterActive() {
  const p = filterParams();
  return Boolean(p.host || p.method || p.status_class || p.q || p.errors_only || p.agent_key);
}

function renderActiveFilter() {
  const bar = $("active-filter");
  if (state.host) {
    bar.hidden = false;
    $("active-filter-text").textContent = `host = ${state.host}`;
  } else {
    bar.hidden = true;
  }
}

/* ------------------------------------------------------------------ detail */

function headerTable(headers) {
  const pre = el("pre");
  if (!headers || typeof headers !== "object") {
    pre.textContent = "(none captured)";
    return pre;
  }
  const lines = Object.entries(headers).map(([k, v]) => `${k}: ${v}`);
  pre.textContent = lines.length ? lines.join("\n") : "(none captured)";
  return pre;
}

function bodyBlock(body) {
  const pre = el("pre");
  if (body === null || body === undefined || body === "") {
    pre.textContent = "(empty)";
  } else if (typeof body === "string") {
    pre.textContent = body;
  } else {
    pre.textContent = JSON.stringify(body, null, 2);
  }
  return pre;
}

async function openDetail(rowId) {
  const data = await getJSON(`/api/interactions/${rowId}`);
  const envelope = data.raw || {};
  // A RuntimeInteraction row (keyed RailMon capture) nests the captured
  // exchange in `raw`; show that, not the envelope's summary fields.
  const nested = envelope.raw;
  const raw = "capture_source" in envelope && nested && typeof nested === "object" &&
    !Array.isArray(nested)
    ? nested
    : envelope;
  const req = raw.request || {};
  const res = raw.response || {};

  $("detail-eyebrow").textContent =
    `${data.method || "—"} · ${data.status_code ?? "no response"}`;
  $("detail-h").textContent = `${data.host || "unknown host"}${data.path || ""}`;

  const body = $("detail-body");
  body.replaceChildren();

  const nav = data.navigation || {};
  [
    ["previous-error", nav.previous_error],
    ["next-error", nav.next_error],
    ["previous-tool", nav.previous_tool_call],
    ["next-tool", nav.next_tool_call],
  ].forEach(([id, target]) => {
    const button = $(id);
    button.disabled = !target;
    button.onclick = target ? () => openDetail(target) : null;
  });

  if (data.tool_names && data.tool_names.length) {
    const tools = el("section", "investigation-tools");
    tools.append(el("h3", null, "Captured tool names"));
    data.tool_names.forEach((name) => {
      tools.append(el("span", "tool-name", name));
    });
    body.append(tools);
  }

  const sequence = el("section", "nearby");
  sequence.append(el("h3", null, "Nearby on the same pid / tid"));
  const sequenceList = el("ol", "nearby-list");
  (data.nearby || []).forEach((row) => {
    const item = el("li");
    const button = el("button", "nearby-interaction");
    button.type = "button";
    button.dataset.current = String(row.id === data.id);
    button.append(el("span", "nearby-time", fmtTime(row.timestamp)));
    button.append(el("span", "nearby-target", `${row.method || "—"} ${row.host || "—"}${row.path || ""}`));
    button.append(statusPill(row.status_code));
    (row.tool_names || []).forEach((name) => {
      button.append(el("span", "tool-name", name));
    });
    button.addEventListener("click", () => openDetail(row.id));
    item.append(button);
    sequenceList.append(item);
  });
  sequence.append(sequenceList);
  sequence.id = "nearby-interactions";
  body.append(sequence);

  // Facts
  const dl = el("dl", "kv");
  const pairs = [
    ["When", data.timestamp || "—"],
    ["Latency", fmtMs(data.latency_ms)],
    ["Request", fmtBytes(data.request_size)],
    ["Response", fmtBytes(data.response_size)],
    ["Model", data.model || "—"],
    ["Tool calls", data.tool_calls || 0],
    ["Process", `pid ${data.pid ?? "—"} · tid ${data.tid ?? "—"}`],
    ["x-rail", data.has_ticket ? "present" : "absent"],
    ["Interaction id", data.interaction_id || "—"],
  ];
  pairs.forEach(([k, v]) => {
    dl.append(el("dt", null, k));
    dl.append(el("dd", null, v));
  });
  body.append(dl);

  if (!raw.request) {
    body.append(el("p", "note",
      "No request was paired with this response. That is normal for a " +
      "connection already open when the probe attached — the HTTP/2 HEADERS " +
      "frame carrying the method and path was never seen."));
  }

  const reqBlock = el("div", "block");
  reqBlock.dataset.dir = "out";
  reqBlock.append(el("h3", null, "Request headers"));
  reqBlock.append(headerTable(req.headers));
  reqBlock.append(el("h3", null, "Request body"));
  reqBlock.append(bodyBlock(req.body));
  body.append(reqBlock);

  const resBlock = el("div", "block");
  resBlock.dataset.dir = "in";
  resBlock.append(el("h3", null, "Response headers"));
  resBlock.append(headerTable(res.headers));
  resBlock.append(el("h3", null, "Response body"));
  resBlock.append(bodyBlock(res.body));
  body.append(resBlock);

  body.append(el("p", "note",
    "RailMon strips Authorization before anything leaves its process, so it " +
    "is absent here rather than hidden. Everything else is shown as captured."));

  $("detail").hidden = false;
  $("scrim").hidden = false;
  $("detail").focus();
}

function closeDetail() {
  $("detail").hidden = true;
  $("scrim").hidden = true;
}

/* ------------------------------------------------------------------- wiring */

let refreshing = false;
let driftGeneration = 0;

async function refresh() {
  if (refreshing) return;
  refreshing = true;
  try {
    await loadSessions();
    renderActiveFilter();
    await Promise.all([
      loadOverview(), loadProfile(), loadLog(), loadUnattributed(), loadAspAlignments(),
      loadGuardrails(), staticDemo ? null : loadNotifyStatus(),
    ]);
    await loadDrift();
    await loadFilterOptions();
    setConn("live", staticDemo ? "fixture" : "live");
  } catch (err) {
    // Say what broke. A dashboard that silently shows stale numbers during an
    // incident is worse than one that admits it lost the server.
    setConn("down", "disconnected");
    console.error(err);
  } finally {
    refreshing = false;
  }
}

let filtersLoadedFor = null;

async function loadFilterOptions() {
  // A live session may gain keyed rows after first load, so keep asking while
  // the agent filter has nothing to offer yet.
  if (filtersLoadedFor === state.sessionId && !$("f-agent-field").hidden) return;
  const data = await getJSON("/api/filters", { session_id: state.sessionId });
  const select = $("f-method");
  const current = select.value;
  // Rebuilt only when the list changed: this can now run on every poll, and
  // replacing the options closes a dropdown the user has open.
  const shown = Array.from(select.options).slice(1).map((opt) => opt.value);
  if (shown.join("\n") !== data.methods.join("\n")) {
    select.replaceChildren(el("option", null, "any method"));
    select.firstChild.value = "";
    data.methods.forEach((m) => {
      const opt = el("option", null, m);
      opt.value = m;
      select.append(opt);
    });
    select.value = data.methods.includes(current) ? current : "";
  }

  // Only keyed (multi-agent) captures have agent keys; a single-agent capture
  // keeps exactly the filter bar it always had.
  const agentKeys = data.agent_keys || [];
  const agentSelect = $("f-agent");
  const currentAgent = agentSelect.value;
  agentSelect.replaceChildren(el("option", null, "any agent"));
  agentSelect.firstChild.value = "";
  agentKeys.forEach((key) => {
    const opt = el("option", null, key);
    opt.value = key;
    agentSelect.append(opt);
  });
  agentSelect.value = agentKeys.includes(currentAgent) ? currentAgent : "";
  $("f-agent-field").hidden = agentKeys.length === 0;
  filtersLoadedFor = state.sessionId;
  // A session switch can drop the selected agent; the log and profile were
  // just loaded with it, so load them again without it.
  if (agentSelect.value !== currentAgent) {
    state.offset = 0;
    await Promise.all([loadLog(), loadProfile()]);
  }
}

function debounce(fn, ms) {
  let handle;
  return (...args) => {
    clearTimeout(handle);
    handle = setTimeout(() => fn(...args), ms);
  };
}

function initTheme() {
  const stored = localStorage.getItem("raildash-theme");
  if (stored === "dark" || stored === "light") {
    document.documentElement.dataset.theme = stored;
  } else {
    document.documentElement.removeAttribute("data-theme");
  }
  $("theme").addEventListener("click", () => {
    const now = document.documentElement.dataset.theme;
    const prefersDark = window.matchMedia("(prefers-color-scheme: dark)").matches;
    const effective = now || (prefersDark ? "dark" : "light");
    const next = effective === "dark" ? "light" : "dark";
    document.documentElement.dataset.theme = next;
    localStorage.setItem("raildash-theme", next);
  });
}

function init() {
  initTheme();

  if (staticDemo) {
    $("demo-banner").hidden = false;
    $("asp-upload").hidden = true;
    $("asp-retention").hidden = true;
    setConn("live", "fixture");
  } else {
    initAspUpload();
    initAspRetention();
    loadAspRetentionSettings().catch((error) => console.error(error));
  }

  $("refresh").addEventListener("click", refresh);
  $("drift-left").addEventListener("change", (event) => {
    state.driftLeft = event.target.value;
    loadDrift();
  });
  $("drift-right").addEventListener("change", (event) => {
    state.driftRight = event.target.value;
    loadDrift();
  });

  const rerun = () => {
    state.offset = 0;
    loadLog().catch((e) => console.error(e));
  };
  $("f-q").addEventListener("input", debounce(rerun, 220));
  $("f-method").addEventListener("change", rerun);
  $("f-status").addEventListener("change", rerun);
  $("f-errors").addEventListener("change", rerun);
  $("f-agent").addEventListener("change", () => {
    rerun();
    loadProfile().catch((e) => console.error(e));
  });

  $("f-clear").addEventListener("click", () => {
    $("f-q").value = "";
    $("f-method").value = "";
    $("f-status").value = "";
    $("f-errors").checked = false;
    $("f-agent").value = "";
    state.host = null;
    state.offset = 0;
    refresh();
  });

  $("active-filter-clear").addEventListener("click", () => {
    state.host = null;
    state.offset = 0;
    refresh();
  });

  $("prev").addEventListener("click", () => {
    state.offset = Math.max(0, state.offset - state.limit);
    loadLog().catch((e) => console.error(e));
  });
  $("next").addEventListener("click", () => {
    state.offset += state.limit;
    loadLog().catch((e) => console.error(e));
  });

  $("detail-close").addEventListener("click", closeDetail);
  $("scrim").addEventListener("click", closeDetail);
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") closeDetail();
  });

  refresh();
  // A capture arriving over the webhook should show up without a reload; five
  // seconds is frequent enough to feel live and rare enough to stay quiet.
  if (!staticDemo) {
    setInterval(() => {
      if (document.visibilityState === "visible" && $("detail").hidden) refresh();
    }, 5000);
  }
}

document.addEventListener("DOMContentLoaded", init);
