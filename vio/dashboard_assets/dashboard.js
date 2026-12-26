"use strict";

const byId = (id) => document.getElementById(id);
const number = new Intl.NumberFormat("en-US", { maximumFractionDigits: 2 });
const labels = { classical: "Classical", hybrid: "Hybrid", "post-quantum": "PQC" };
const bankNames = { classical: "Cedar", hybrid: "Maple", "post-quantum": "Pine" };
const suites = { classical: "Ed25519", hybrid: "Ed25519 + ML-DSA-65", "post-quantum": "ML-DSA-65" };
const benchmarkMetrics = {
  throughput: { unit: "transactions / second", get: (row) => row.throughput_transactions_per_second },
  latency: { unit: "milliseconds", get: (row) => row.posting_latency_ms.p95 },
  verify: { unit: "milliseconds", get: (row) => row.verification_ms },
  storage: { unit: "KiB growth", get: (row) => row.storage.growth_bytes / 1024 },
};
let session;
let recorded;
let source = "recorded";
let metric = "throughput";

function element(tag, text = "", css = "") {
  const node = document.createElement(tag);
  node.textContent = text;
  if (css) node.className = css;
  return node;
}

function tr(values) {
  const row = element("tr");
  values.forEach((value) => {
    const cell = element("td");
    cell.append(value instanceof Node ? value : String(value));
    row.append(cell);
  });
  return row;
}

function message(text, error = false) {
  const notice = byId("notice");
  notice.hidden = !text;
  notice.textContent = text;
  notice.classList.toggle("error", error);
}

function connection(online) {
  const badge = byId("connection");
  badge.replaceChildren(element("span", "", "dot"), online ? "Sandbox online" : "Sandbox unavailable");
  badge.classList.toggle("offline", !online);
}

function busy(value) {
  document.querySelectorAll("[data-action]").forEach((button) => { button.disabled = value; });
  document.querySelector("main").setAttribute("aria-busy", String(value));
}

async function request(path, options) {
  const response = await fetch(path, options);
  const body = await response.json();
  return { ok: response.ok, body };
}

function compatible(left, right) {
  return left === right || left === "hybrid" || right === "hybrid";
}

function renderNetwork() {
  const view = byId("network-map");
  view.replaceChildren();
  session.banks.forEach((bank, index) => {
    if (index) {
      const peer = session.banks[index - 1];
      const allowed = compatible(peer.policy, bank.policy) && compatible(peer.gateway, bank.policy)
        && compatible(bank.gateway, peer.policy);
      const link = element("span", "", allowed ? "connector" : "connector blocked");
      link.setAttribute("role", "img");
      link.setAttribute("aria-label", `${bankNames[peer.id]} to ${bankNames[bank.id]}: ${allowed ? "compatible" : "blocked"}`);
      view.append(link);
    }
    const node = element("article", "", `bank ${bank.id}`);
    const icon = element("span", "", "bank-icon");
    icon.setAttribute("aria-hidden", "true");
    node.append(icon, element("strong", bankNames[bank.id]), element("span", labels[bank.policy], "policy"),
      element("small", `Journal #${bank.sequence}`, "bank-evidence"));
    node.title = suites[bank.policy];
    view.append(node);
  });
  const cedar = session.banks.find((bank) => bank.id === "classical");
  const order = Object.keys(labels);
  const stage = order.indexOf(cedar.gateway);
  byId("migration-stages").replaceChildren(...order.map((mode, index) => {
    const state = index === stage ? "active" : index < stage ? "done" : "";
    const row = element("li", "", state);
    row.append(element("span", "", "step-dot"), element("strong", labels[mode]),
      element("span", state === "active" ? "Active" : state === "done" ? "Completed" : "Pending", "stage-state"));
    return row;
  }));
}

function latest(actions, id) {
  const outcome = session.activity.find((entry) => actions.includes(entry.action));
  const node = byId(id);
  node.textContent = outcome?.message || "";
  node.classList.toggle("error", outcome?.ok === false);
}

function renderSettlement() {
  const phase = session.settlement;
  const step = { idle: -1, prepared: 0, in_transit: 1, settled: 2 }[phase];
  const badge = byId("settlement-status");
  badge.textContent = { idle: "READY", prepared: "PREPARED", in_transit: "IN TRANSIT", settled: "SETTLED" }[phase];
  badge.className = `chip ${phase}`;
  byId("settlement-stages").replaceChildren(...["Intent prepared", "Debit verified", "Credit verified"].map((text, index) => {
    const row = element("li", "", index === step ? "active" : index < step ? "done" : "");
    if (index === step) row.setAttribute("aria-current", "step");
    row.append(element("span", "", "step-dot"), element("span", text));
    return row;
  }));
  latest(["send-payment", "reject-payment"], "payment-result");
  latest(["interrupt-settlement", "recover-settlement"], "settlement-result");
}

function renderReconciliation() {
  const figures = session.financial;
  byId("recon-summary").replaceChildren(...[["Customer balances", figures.customer_funds],
    ["Available reserves", figures.available_reserves], ["In transit", figures.funds_in_transit],
    ["Verified total", figures.total_funds]].map(([label, value]) => {
    const tile = element("div", label);
    tile.append(element("strong", number.format(value)));
    return tile;
  }));
  byId("recon-rows").replaceChildren(...session.banks.map((bank) => {
    const checkpoint = element("span", `#${bank.checkpoint_sequence} · ${bank.checkpoint_current ? "Current" : "Verified prefix"}`);
    checkpoint.append(element("span", bank.checkpoint_digest.slice(0, 10), "digest"));
    return tr([bankNames[bank.id], bank.accounts.alice, bank.accounts.bob, bank.accounts["@vio-settlement-reserve"],
      bank.sequence, checkpoint]);
  }));
  latest(["verify-checkpoints"], "checkpoint-result");
}

function observation(result) {
  const actual = result.actual || {};
  if (result.error) return result.error.message;
  if (actual.message) return actual.message;
  if (actual.simulated_gateway_after_migration) {
    return `${actual.incompatible_real_policies.message}. ${actual.simulated_gateway_after_migration.message}.`;
  }
  if (actual.recovered) return `${actual.in_transit.funds_in_transit} units in transit; recovered as ${actual.recovered}.`;
  if (actual.retry) return `Retry and replay: ${actual.retry}.`;
  return actual.result || "Expected outcome observed.";
}

function renderExperiments() {
  const cases = source === "recorded" ? recorded?.experiments.cases : session?.live_experiments;
  const list = byId("experiment-list");
  document.querySelectorAll("[data-source]").forEach((button) => {
    button.setAttribute("aria-pressed", String(button.dataset.source === source));
  });
  list.replaceChildren();
  if (!cases) {
    byId("experiment-summary").textContent = "";
    list.append(element("p", source === "live" ? "Run live experiments to see outcomes here." : "Recorded results unavailable.", "panel-note"));
    return;
  }
  const passed = cases.filter((item) => item.status === "passed").length;
  const unsupported = cases.filter((item) => item.classification === "unsupported").length;
  const failed = cases.filter((item) => item.status === "failed").length;
  byId("experiment-summary").textContent = `${passed} passed · ${unsupported} unsupported${failed ? ` · ${failed} failed` : ""}`;
  cases.forEach((result) => {
    const details = element("details");
    const summary = element("summary");
    const name = result.case.replaceAll("_", " ").replace(/^\w/, (character) => character.toUpperCase());
    const badge = result.status === "failed" ? "failed" : result.classification === "unsupported" ? "unsupported" : "passed";
    summary.append(element("span", name), element("span", result.status === "failed" ? "FAILED" : result.classification.toUpperCase(), `chip ${badge}`));
    const body = element("div", "", "experiment-detail");
    body.append(element("p", `Expected · ${result.expected}`), element("p", `Observed · ${observation(result)}`));
    if (result.closing?.total_funds !== undefined) body.append(element("p", `Reconciled · ${number.format(result.closing.total_funds)} units`));
    details.append(summary, body);
    list.append(details);
  });
}

function renderBenchmarks() {
  if (!recorded) return;
  const measurements = recorded.benchmarks.posting_workloads;
  const mode = benchmarkMetrics[metric];
  const complete = measurements.filter((row) => row.status === "completed" && row.requested_transactions === 100);
  const maximum = Math.max(1, ...complete.map(mode.get));
  byId("benchmark-unit").textContent = mode.unit;
  document.querySelectorAll("[data-metric]").forEach((button) => {
    button.setAttribute("aria-pressed", String(button.dataset.metric === metric));
  });
  byId("benchmark-chart").replaceChildren(...complete.map((row) => {
    const item = element("div", "", "chart-row");
    const value = mode.get(row);
    const bar = element("meter", "", row.policy);
    bar.min = 0;
    bar.max = maximum;
    bar.value = value;
    bar.setAttribute("aria-label", `${labels[row.policy]}: ${number.format(value)} ${mode.unit}`);
    item.append(element("span", labels[row.policy]), bar, element("strong", number.format(value)));
    return item;
  }));
  const count = (policy, size) => {
    const row = measurements.find((item) => item.policy === policy && item.requested_transactions === size);
    if (!row || row.status.startsWith("not_run")) return "Skipped";
    const fraction = `${number.format(row.posted_transactions)} / ${number.format(size)}`;
    return row.status === "completed" ? fraction : `${fraction} · partial`;
  };
  byId("benchmark-rows").replaceChildren(...Object.keys(labels).map((policy) =>
    tr([labels[policy], count(policy, 100), count(policy, 1000), count(policy, 10000)])));
  const runtime = recorded.benchmarks.runtime;
  byId("benchmark-hardware").textContent = `${runtime.processor} · Python ${runtime.python} · SQLite ${runtime.sqlite}. Partial workloads reached the 30-second budget.`;
}

function renderState(state) {
  session = state;
  byId("metric-banks").textContent = number.format(state.banks.length);
  byId("metric-funds").textContent = number.format(state.financial.total_funds);
  byId("metric-transit").textContent = number.format(state.financial.funds_in_transit);
  renderNetwork();
  renderSettlement();
  renderReconciliation();
  renderExperiments();
  const rows = state.activity.map((entry) => {
    const row = element("li", "", entry.ok ? "" : "failed");
    row.append(element("span", "", "dot"), element("span", entry.message));
    return row;
  });
  byId("activity-list").replaceChildren(...(rows.length ? rows : [element("li", "No actions in this sandbox yet.")]));
}

async function runAction(action) {
  busy(true);
  if (action === "run-experiments") byId("experiment-summary").textContent = "Running live experiments…";
  message(action === "run-experiments" ? "Running controlled experiments in separate sandboxes…" : "Verifying synthetic operation…");
  try {
    const { ok, body } = await request("/api/action", {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ action }),
    });
    if (action === "run-experiments" && body.state?.live_experiments) source = "live";
    if (action === "reset" && ok) source = "recorded";
    if (body.state) {
      connection(true);
      renderState(body.state);
    } else if (action === "run-experiments") renderExperiments();
    message(body.message, !ok);
  } catch {
    connection(false);
    if (action === "run-experiments") renderExperiments();
    message("The local dashboard could not be reached. Reload after restarting the server.", true);
  } finally {
    busy(false);
  }
}

document.querySelectorAll("[data-action]").forEach((button) => button.addEventListener("click", () => runAction(button.dataset.action)));
document.querySelectorAll("[data-source]").forEach((button) => button.addEventListener("click", () => {
  source = button.dataset.source;
  renderExperiments();
}));
document.querySelectorAll("[data-metric]").forEach((button) => button.addEventListener("click", () => {
  metric = button.dataset.metric;
  renderBenchmarks();
}));
function navLocation() {
  document.querySelectorAll("nav a").forEach((link) => {
    if (link.hash === (location.hash || "#overview")) link.setAttribute("aria-current", "location");
    else link.removeAttribute("aria-current");
  });
}
window.addEventListener("hashchange", navLocation);
navLocation();

async function start() {
  busy(true);
  const [reports, state] = await Promise.allSettled([request("/api/recorded"), request("/api/state")]);
  if (reports.status === "fulfilled" && reports.value.ok) {
    recorded = reports.value.body;
    const cases = recorded.experiments.cases;
    const supported = cases.filter((item) => item.classification !== "unsupported");
    byId("metric-experiments").textContent = `${supported.filter((item) => item.status === "passed").length}/${supported.length}`;
    byId("metric-experiment-note").textContent = `${cases.length - supported.length} unsupported case recorded`;
    renderBenchmarks();
  }
  const online = state.status === "fulfilled" && state.value.ok;
  if (online) renderState(state.value.body);
  else renderExperiments();
  connection(online);
  if (!online || !recorded) message("Some dashboard data could not be loaded. Check the local server and reload.", true);
  busy(false);
}

start();
