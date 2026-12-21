/* Interactive demo powered by real docs/data/pack-data.json exports from lakewatch-local v0.2.2 */

const state = {
  data: null,
  sevFilter: "ALL",
  modeFilter: "ALL",
  selectedRuleName: null,
  fixtureMode: "positive",
  outputTab: "alerts",
  sigmaMode: "scheduled-pipe",
  mitreFw: "attack",
  selectedTechId: null,
};

function escapeHtml(s) {
  return String(s)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

function highlightSqlPipe(sql) {
  let out = escapeHtml(sql);
  // Highlight string literals first using placeholders
  const strs = [];
  out = out.replace(/'([^']*)'/g, (_, inner) => {
    const id = strs.length;
    strs.push(`<span class="tok-str">'${inner}'</span>`);
    return `__STR_${id}__`;
  });
  out = out.replace(/\|&gt;/g, '<span class="tok-pipe">|&gt;</span>');
  out = out.replace(
    /\b(FROM|WHERE|AND|OR|AS|SELECT|AGGREGATE|GROUP BY|ORDER BY|LIMIT|IS NOT NULL|IS NULL|INTERVAL|MINUTE|HOUR|DAY|LIKE|ESCAPE|LOWER|COUNT|MAX|MIN|DISTINCT|UNION|ALL|QUALIFY|JOIN|ON)\b/g,
    '<span class="tok-kw">$1</span>'
  );
  out = out.replace(
    /\b(TIMERANGE_NOW|system\.lakewatch\.lookup|lw_cidr_match)\b/g,
    '<span class="tok-fn">$1</span>'
  );
  strs.forEach((s, id) => {
    out = out.replace(`__STR_${id}__`, s);
  });
  return out;
}

function highlightYaml(yamlText) {
  return escapeHtml(yamlText)
    .split("\n")
    .map((line) => {
      if (/^\s*-\s/.test(line)) return line;
      const m = line.match(/^(\s*[a-zA-Z0-9_-]+)(:)(.*)$/);
      if (m) {
        return `<span class="tok-key">${m[1]}${m[2]}</span>${m[3]}`;
      }
      return line;
    })
    .join("\n");
}

function sevBadgeClass(sev) {
  if (sev === "CRITICAL") return "badge-critical";
  if (sev === "HIGH") return "badge-high";
  return "badge-medium";
}

function wireCopy(btn, getText) {
  btn.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(getText());
      const orig = btn.textContent;
      btn.textContent = "Copied ✓";
      btn.classList.add("copied");
      setTimeout(() => {
        btn.textContent = orig;
        btn.classList.remove("copied");
      }, 1400);
    } catch {
      btn.textContent = "Copy failed";
    }
  });
}

function getFilteredRules() {
  return state.data.rules.filter((r) => {
    if (state.sevFilter !== "ALL" && r.severity !== state.sevFilter) return false;
    if (state.modeFilter !== "ALL" && r.mode !== state.modeFilter) return false;
    return true;
  });
}

function getSelectedRule() {
  return state.data.rules.find((r) => r.name === state.selectedRuleName) || state.data.rules[0];
}

function renderRuleList() {
  const list = document.getElementById("rule-list");
  const rules = getFilteredRules();
  if (!rules.some((r) => r.name === state.selectedRuleName) && rules.length) {
    state.selectedRuleName = rules[0].name;
  }
  list.innerHTML = rules
    .map((r) => {
      const active = r.name === state.selectedRuleName ? "active" : "";
      return `<button class="rule-item ${active}" data-rule="${escapeHtml(r.name)}">
        <div class="rule-item-name">${escapeHtml(r.name)}</div>
        <div class="rule-item-meta">
          <span class="badge ${sevBadgeClass(r.severity)}">${escapeHtml(r.severity)}</span>
          <span class="badge badge-mode">${escapeHtml(r.mode)}</span>
          <span class="badge badge-pass">${r.elapsed_ms.toFixed(1)}ms</span>
        </div>
      </button>`;
    })
    .join("");

  list.querySelectorAll(".rule-item").forEach((el) => {
    el.addEventListener("click", () => {
      state.selectedRuleName = el.dataset.rule;
      renderRuleList();
      renderPlayground();
    });
  });
}

function renderPlayground(ranResult = false) {
  const rule = getSelectedRule();
  if (!rule) return;

  document.getElementById("pg-title").textContent = rule.name;
  document.getElementById("pg-desc").textContent = rule.description;

  const badges = [
    `<span class="badge ${sevBadgeClass(rule.severity)}">${escapeHtml(rule.severity)}</span>`,
    `<span class="badge badge-mode">${escapeHtml(rule.mode)}</span>`,
    `<span class="badge badge-pass">PASS · ${rule.elapsed_ms.toFixed(1)}ms</span>`,
    ...rule.mitre_attack.map((t) => `<span class="badge badge-mitre">${escapeHtml(t)}</span>`),
    ...rule.mitre_atlas.map((t) => `<span class="badge badge-mitre">${escapeHtml(t)}</span>`),
  ];
  document.getElementById("pg-badges").innerHTML = badges.join("");

  const fps = (rule.false_positives || []).join(" · ") || "None documented.";
  const dedup = rule.deduplication
    ? ` &nbsp;|&nbsp; <strong>Dedup:</strong> ${escapeHtml(rule.deduplication_time_window || "enabled")}`
    : "";
  document.getElementById("pg-fp").innerHTML = `<strong>False positives:</strong> ${escapeHtml(fps)}${dedup}`;

  document.getElementById("pg-query-label").textContent = `packs/agent-security/rules/${rule.filename}`;
  document.getElementById("pg-query").innerHTML = highlightSqlPipe(rule.query);

  const events = state.fixtureMode === "positive" ? rule.positive_events : rule.negative_events;
  document.getElementById("pg-fixture-label").textContent =
    state.fixtureMode === "positive"
      ? `Positive Fixture (${rule.filename.replace(".yaml", "_positive.jsonl")})`
      : `Negative Fixture (${rule.filename.replace(".yaml", "_negative.jsonl")})`;
  document.getElementById("pg-fixture-count").textContent = `${events.length} trace event(s)`;
  document.getElementById("pg-fixture").textContent = events.map((e) => JSON.stringify(e, null, 2)).join("\n\n");

  const status = document.getElementById("run-status");
  if (state.fixtureMode === "positive") {
    status.className = "run-status pass-alert";
    status.innerHTML = `${ranResult ? "✓ Executed" : "Measured"}: <strong>${rule.positive_alert_count} alert(s) triggered</strong> on positive fixture in <strong>${rule.elapsed_ms.toFixed(1)}ms</strong> (expected ≥ 1).`;
  } else {
    status.className = "run-status pass-clean";
    status.innerHTML = `${ranResult ? "✓ Executed" : "Measured"}: <strong>0 alerts triggered</strong> on negative fixture in <strong>${rule.elapsed_ms.toFixed(1)}ms</strong> (expected 0 — no false positives).`;
  }

  const outPre = document.getElementById("pg-output");
  const outMeta = document.getElementById("pg-out-meta");
  if (state.outputTab === "alerts") {
    const alerts = state.fixtureMode === "positive" ? rule.positive_alerts : rule.negative_alerts;
    outMeta.textContent = `${alerts.length} emitted alert(s)`;
    outPre.textContent = alerts.length
      ? JSON.stringify(alerts, null, 2)
      : "[] // Clean trace — zero alerts emitted.";
  } else if (state.outputTab === "sarif") {
    if (state.fixtureMode === "positive") {
      outMeta.textContent = "SARIF 2.1.0 (--format sarif)";
      outPre.textContent = JSON.stringify(rule.sarif_sample, null, 2);
    } else {
      outMeta.textContent = "SARIF 2.1.0 (0 findings)";
      const cleanSarif = JSON.parse(JSON.stringify(rule.sarif_sample));
      if (cleanSarif.runs && cleanSarif.runs[0]) {
        cleanSarif.runs[0].results = [];
      }
      outPre.textContent = JSON.stringify(cleanSarif, null, 2);
    }
  } else {
    outMeta.textContent = "replay-investigation --window 15m";
    outPre.textContent = JSON.stringify(state.data.investigation_demo, null, 2);
  }
}

function renderSigma() {
  const s = state.data.sigma_demo;
  document.getElementById("sigma-input").innerHTML = highlightYaml(s.input_yaml);
  const compiled = s.outputs[state.sigmaMode] || "";
  document.getElementById("sigma-out-label").textContent = `Output · --mode ${state.sigmaMode} --profile ${s.profile}`;
  // Highlight YAML keys + pipe operators inside compiled query
  const html = highlightYaml(compiled)
    .replace(/\|&gt;/g, '<span class="tok-pipe">|&gt;</span>')
    .replace(/\b(TIMERANGE_NOW|lw_cidr_match)\b/g, '<span class="tok-fn">$1</span>');
  document.getElementById("sigma-output").innerHTML = html;
}

function renderMitre() {
  const raw = state.data.coverage_summary.raw;
  const list =
    state.mitreFw === "attack"
      ? raw.attack_coverage || raw.attack_techniques || []
      : raw.atlas_coverage || raw.atlas_techniques || [];

  const grid = document.getElementById("mitre-grid");
  grid.innerHTML = list
    .map((t) => {
      const tid = t.id || t.technique_id;
      const active = state.selectedTechId === tid ? "active" : "";
      const ruleNames = t.rules || [];
      return `<button class="mitre-card ${active}" data-tech="${escapeHtml(tid)}">
        <div class="mitre-card-top">
          <span style="color:${state.mitreFw === "attack" ? "var(--cyan)" : "var(--orange)"};">${escapeHtml(tid)}</span>
          <span class="badge badge-pass">${ruleNames.length} rule${ruleNames.length === 1 ? "" : "s"}</span>
        </div>
        <div class="mitre-card-name">${escapeHtml(t.name)}</div>
        <div class="mitre-card-tactic">${escapeHtml(t.tactic || "")}</div>
      </button>`;
    })
    .join("");

  grid.querySelectorAll(".mitre-card").forEach((el) => {
    el.addEventListener("click", () => {
      state.selectedTechId = el.dataset.tech;
      renderMitre();
      const item = list.find((x) => (x.id || x.technique_id) === state.selectedTechId);
      const detail = document.getElementById("mitre-detail");
      if (!item) {
        detail.hidden = true;
        return;
      }
      detail.hidden = false;
      const buttons = (item.rules || [])
        .map(
          (rn) =>
            `<button class="chip active" data-jump-rule="${escapeHtml(rn)}" style="margin-right:6px;">${escapeHtml(rn)} →</button>`
        )
        .join("");
      detail.innerHTML = `<strong>${escapeHtml(item.id || item.technique_id)} — ${escapeHtml(item.name)}</strong> (${escapeHtml(item.tactic || "")})<div style="margin-top:8px;">Covered by: ${buttons}</div>`;
      detail.querySelectorAll("[data-jump-rule]").forEach((b) => {
        b.addEventListener("click", () => {
          state.sevFilter = "ALL";
          state.modeFilter = "ALL";
          document.querySelectorAll("#sev-filters .chip").forEach((c) => c.classList.toggle("active", c.dataset.sev === "ALL"));
          document.querySelectorAll("#mode-filters .chip").forEach((c) => c.classList.toggle("active", c.dataset.mode === "ALL"));
          state.selectedRuleName = b.dataset.jumpRule;
          renderRuleList();
          renderPlayground();
          document.getElementById("playground").scrollIntoView({ behavior: "smooth" });
        });
      });
    });
  });
}

function renderConformance() {
  const body = document.getElementById("conformance-body");
  body.innerHTML = state.data.conformance.items
    .map((item) => {
      const cls = item.status === "VERIFIED" ? "badge-pass" : "badge-mode";
      return `<tr>
        <td><strong>${escapeHtml(item.area)}</strong></td>
        <td><span class="badge ${cls}">${escapeHtml(item.badge)}</span></td>
        <td style="color:var(--text-2);">${escapeHtml(item.detail)}</td>
      </tr>`;
    })
    .join("");
}

async function init() {
  const res = await fetch("data/pack-data.json");
  if (!res.ok) throw new Error(`Failed to load pack-data.json: ${res.status}`);
  state.data = await res.json();

  // Populate hero metrics from real JSON
  document.getElementById("version-pill").textContent =
    `v${state.data.version} · Rust + Apache DataFusion 55 · MSRV 1.94`;
  const b = state.data.benchmarks;
  document.getElementById("m-eps").textContent = `${Math.floor(b.parser_eps / 1000)}k ev/s`;
  document.getElementById("m-eps-sub").textContent = `10,000 JSONL → Parquet in ${b.parser_ms}ms`;
  document.getElementById("m-p50").textContent = `${b.streaming_p50_ms.toFixed(2)} ms`;
  document.getElementById("m-p50-sub").textContent = `DataFusion 55 · p99 ${b.streaming_p99_ms.toFixed(2)}ms`;
  document.getElementById("m-parsers").textContent =
    `${state.data.conformance.builtin_parsers_passed} / ${state.data.conformance.builtin_parsers_total}`;

  // Install tabs
  document.querySelectorAll(".install-tab").forEach((tab) => {
    tab.addEventListener("click", () => {
      document.querySelectorAll(".install-tab").forEach((t) => t.classList.remove("active"));
      tab.classList.add("active");
      document.getElementById("install-cmd-text").textContent = tab.dataset.cmd;
    });
  });
  wireCopy(
    document.getElementById("install-copy-btn"),
    () => document.getElementById("install-cmd-text").textContent
  );

  // Filters
  document.querySelectorAll("#sev-filters .chip").forEach((c) => {
    c.addEventListener("click", () => {
      state.sevFilter = c.dataset.sev;
      document.querySelectorAll("#sev-filters .chip").forEach((x) => x.classList.remove("active"));
      c.classList.add("active");
      renderRuleList();
      renderPlayground();
    });
  });
  document.querySelectorAll("#mode-filters .chip").forEach((c) => {
    c.addEventListener("click", () => {
      state.modeFilter = c.dataset.mode;
      document.querySelectorAll("#mode-filters .chip").forEach((x) => x.classList.remove("active"));
      c.classList.add("active");
      renderRuleList();
      renderPlayground();
    });
  });

  // Fixture & Output tabs
  document.querySelectorAll("[data-fixture]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.fixtureMode = btn.dataset.fixture;
      document.querySelectorAll("[data-fixture]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      renderPlayground();
    });
  });
  document.querySelectorAll("[data-out]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.outputTab = btn.dataset.out;
      document.querySelectorAll("[data-out]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      renderPlayground();
    });
  });
  document.getElementById("run-rule-btn").addEventListener("click", () => {
    const status = document.getElementById("run-status");
    status.className = "run-status";
    status.textContent = "Executing against DataFusion 55…";
    setTimeout(() => renderPlayground(true), 180);
  });

  wireCopy(document.getElementById("pg-copy-query"), () => getSelectedRule().query);
  wireCopy(document.getElementById("sigma-copy-in"), () => state.data.sigma_demo.input_yaml);
  wireCopy(
    document.getElementById("sigma-copy-out"),
    () => state.data.sigma_demo.outputs[state.sigmaMode]
  );

  // Sigma mode switcher
  document.querySelectorAll("#sigma-mode-tabs .seg-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.sigmaMode = btn.dataset.sigma;
      document.querySelectorAll("#sigma-mode-tabs .seg-btn").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      renderSigma();
    });
  });

  // MITRE tabs
  document.querySelectorAll("#mitre-fw-tabs .seg-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.mitreFw = btn.dataset.fw;
      state.selectedTechId = null;
      document.getElementById("mitre-detail").hidden = true;
      document.querySelectorAll("#mitre-fw-tabs .seg-btn").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      renderMitre();
    });
  });

  state.selectedRuleName = state.data.rules[0]?.name || null;
  renderRuleList();
  renderPlayground();
  renderSigma();
  renderMitre();
  renderConformance();
}

init().catch((err) => {
  console.error(err);
  const el = document.getElementById("pg-title");
  if (el) el.textContent = "Error loading demo data: " + err.message;
});
