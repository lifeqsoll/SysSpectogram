/* SysSpectogram fake demo — no backend, synthetic metrics only. */
(() => {
  "use strict";

  const HOST = "demo-vps";
  const WINDOW = 60;
  const TICK_MS = 280;
  const THRESHOLD = 0.75;

  const I18N = {
    en: {
      simBadge: "Simulation · no host connected", download: "Download", scenarios: "Scenarios",
      trainTitle: "Training simulation", risk: "Risk", cpu: "CPU", mem: "Memory", net: "Network",
      heatTitle: "Spectrogram", low: "Low", high: "High", now: "Now",
      alertTitle: "Alert feed", emptyAlert: "No alerts. Select a scenario to see what triggers one.",
    },
    ru: {
      simBadge: "Симуляция без доступа к хосту", download: "Скачать", scenarios: "Сценарии",
      trainTitle: "Симуляция обучения", risk: "Риск", cpu: "Процессор", mem: "Память", net: "Сеть",
      heatTitle: "Спектрограмма", low: "Мин.", high: "Макс.", now: "Сейчас",
      alertTitle: "Оповещения", emptyAlert: "Оповещений нет. Выберите сценарий, чтобы увидеть причину срабатывания.",
    },
  };

  const names = {
    idle: ["Idle / Reset", "Сброс нагрузки"], cpu: ["CPU miner", "Майнер на CPU"],
    mem: ["Memory pressure", "Нехватка памяти"], net: ["Network flood", "Сетевой флуд"],
    brute: ["SSH brute force", "Перебор паролей SSH"], scan: ["Port scan", "Сканирование портов"],
    flood: ["Inbound flood", "Входящий флуд"], neverban: ["Never-ban", "Исключение из бана"],
    protect: ["Background protection", "Фоновая защита"], egress: ["Egress denylist", "Запрет исходящих"],
    root: ["Unexpected root", "Неожиданный root"], ssh: ["Unexpected SSH", "Новый сеанс SSH"],
    kirk: ["Hidden module", "Скрытый модуль"], ebpf: ["eBPF file access", "Доступ к файлу (eBPF)"],
    notify: ["Telegram filter", "Фильтр Telegram"], onnx: ["ONNX fallback", "Резервный режим ONNX"],
    train: ["Train model", "Обучение модели"],
  };

  let lang = "en";
  const picker = document.getElementById("scenario-select");

  function updateTitle() {
    const idle = lang === "ru" ? "Фоновая нагрузка" : "Idle baseline";
    document.getElementById("pattern-label").textContent =
      state.scenario === "idle" ? idle : names[state.scenario][Number(lang === "ru")];
  }

  function applyI18n() {
    const pack = I18N[lang];
    document.documentElement.lang = lang;
    document.querySelectorAll("[data-i18n]").forEach((el) => {
      el.textContent = pack[el.dataset.i18n];
    });
    picker.replaceChildren();
    picker.setAttribute("aria-label", pack.scenarios);
    document.querySelectorAll(".scenario").forEach((btn) => {
      const key = btn.dataset.scenario;
      btn.textContent = names[key][Number(lang === "ru")];
      picker.add(new Option(btn.textContent, key));
    });
    picker.value = state.scenario;
    updateTitle();
    const empty = document.querySelector("#alerts .alert.empty");
    if (empty) empty.textContent = pack.emptyAlert;
  }

  const SCENARIOS = {
    idle: {
      cpu: [8, 4],
      mem: [32, 2],
      net: [40, 15],
      score: [0.1, 0.05],
      alert: null,
    },
    cpu: {
      cpu: [88, 6],
      mem: [38, 3],
      net: [55, 20],
      score: [0.91, 0.03],
      pills: { mode: "mode: observe" },
      alert: {
        severity: "high",
        kind: "host",
        title: "HOST ANOMALY · CPU spike / compute",
        body: "Template: high CPU load (cpu≈88%); top: python(pid=4242,cpu=99%). Miner / runaway compute possible.",
        actions: ["Kill PID 4242", "As anomaly", "Ignore"],
      },
    },
    mem: {
      cpu: [22, 5],
      mem: [86, 4],
      net: [48, 18],
      score: [0.84, 0.04],
      alert: {
        severity: "high",
        kind: "host",
        title: "HOST ANOMALY · memory pressure",
        body: "Template: elevated mem≈86% / swap pressure. Leak or heavy alloc possible.",
        actions: ["As anomaly", "Ignore"],
      },
    },
    net: {
      cpu: [28, 6],
      mem: [40, 3],
      net: [4200, 400],
      score: [0.87, 0.04],
      alert: {
        severity: "high",
        kind: "host",
        title: "HOST ANOMALY · network flood",
        body: "Template: packet/byte rates far above baseline. Local flood or exfil-like burst.",
        actions: ["Lockdown", "Send report"],
      },
    },
    brute: {
      cpu: [12, 4],
      mem: [34, 2],
      net: [90, 25],
      score: [0.18, 0.05],
      pills: { mode: "mode: shield" },
      alert: {
        severity: "critical",
        kind: "perimeter",
        title: "PERIMETER · bruteforce_ssh",
        body: "Template: SSH auth failures spike from 203.0.113.50 (12 fails / 60s). Credential stuffing likely.",
        ip: "203.0.113.50",
        actions: ["Ban IP 1h", "Mute 1h", "Recon"],
      },
    },
    scan: {
      cpu: [15, 4],
      mem: [35, 2],
      net: [220, 50],
      score: [0.24, 0.05],
      pills: { mode: "mode: shield" },
      alert: {
        severity: "high",
        kind: "perimeter",
        title: "PERIMETER · port_scan_suspected",
        body:
          "Template: many distinct dest ports from 203.0.113.77 in 60s (guard-core RiskInputs). Per-source scan heuristic.",
        ip: "203.0.113.77",
        actions: ["Ban IP 1h", "Mute 1h", "Recon"],
      },
    },
    flood: {
      cpu: [22, 5],
      mem: [38, 3],
      net: [3800, 350],
      score: [0.31, 0.06],
      pills: { mode: "mode: shield" },
      alert: {
        severity: "critical",
        kind: "perimeter",
        title: "PERIMETER · inbound_flood_suspected",
        body:
          "Template: inbound pps/bps spike from 198.51.100.40 — flood heuristic (not host ML). nft ban6 path.",
        ip: "198.51.100.40",
        actions: ["Ban IP 1h", "Lockdown", "Recon"],
      },
    },
    egress: {
      cpu: [14, 4],
      mem: [35, 2],
      net: [180, 40],
      score: [0.22, 0.05],
      pills: { mode: "mode: shield" },
      alert: {
        severity: "critical",
        kind: "perimeter",
        title: "PERIMETER · egress_denylist_hit",
        body: "Template: outbound to denylisted 198.51.100.66:4444. Possible beacon / C2.",
        ip: "198.51.100.66",
        recon: "PTR: none · ASN: EXAMPLE-NET · country: ZZ · nmap: lab-gated (skipped)",
        actions: ["Ban IP 1h", "Recon", "Ignore"],
      },
    },
    root: {
      cpu: [16, 4],
      mem: [36, 2],
      net: [60, 20],
      score: [0.72, 0.05],
      pills: { root: "root_watch: ALERT", agent: "agent: up · HMAC ok" },
      alert: {
        severity: "critical",
        kind: "agent",
        title: "ROOT · agent_unexpected_root",
        body: "New uid=0 pid=9182 comm=curl exe=/usr/bin/curl (after learn). Cannot revoke uid=0 in-place — Kill ends the process.",
        actions: ["Kill root curl(9182)", "Lockdown", "Ignore proc"],
      },
    },
    ssh: {
      cpu: [11, 3],
      mem: [34, 2],
      net: [75, 22],
      score: [0.28, 0.05],
      pills: { sess: "sessions: ALERT", mode: "mode: shield" },
      alert: {
        severity: "high",
        kind: "session",
        title: "SESSION · unexpected_ssh_session",
        body: "user=deploy tty=pts/3 from=198.51.100.20 — not in learn baseline / allowlist.",
        actions: ["Kick pts/3", "Ban IP", "Ignore"],
      },
    },
    kirk: {
      cpu: [18, 5],
      mem: [37, 3],
      net: [50, 15],
      score: [0.95, 0.02],
      pills: { trust: "kirk: best-effort", agent: "agent: CRITICAL · HMAC" },
      alert: {
        severity: "critical",
        kind: "kirk",
        title: "KIRK · agent_kirk_module_hide",
        body: "Module name in /sys/module but missing from /proc/modules (cross-view). HMAC signed. auto_isolate off (demo).",
        actions: ["Lockdown", "Send report", "Ignore"],
      },
    },
    ebpf: {
      cpu: [20, 5],
      mem: [36, 2],
      net: [55, 18],
      score: [0.68, 0.04],
      pills: { agent: "agent: ebpf · HMAC" },
      alert: {
        severity: "high",
        kind: "agent",
        title: "AGENT · agent_ebpf_openat",
        body: "openat path=/root/.ssh/id_rsa pid=4410 comm=python3 — unusual vs baseline (eBPF probe).",
        actions: ["Kill PID 4410", "As anomaly", "Ignore"],
      },
    },
    train: {
      cpu: [45, 8],
      mem: [55, 4],
      net: [70, 20],
      score: [0.35, 0.08],
      alert: null,
    },
    neverban: {
      cpu: [14, 4],
      mem: [34, 2],
      net: [95, 25],
      score: [0.2, 0.05],
      pills: {
        mode: "mode: shield",
        never: "never-ban: 198.51.100.20/32",
        protect: "protect: active",
      },
      alert: {
        severity: "high",
        kind: "perimeter",
        title: "PERIMETER · bruteforce_ssh (skipped)",
        body:
          "Would ban 198.51.100.20 (your SSH) — skipped by response.never_ban_cidrs. Friend path: Detect my IP in onboarding.",
        ip: "198.51.100.20",
        actions: ["never_ban skip", "Show unlock"],
      },
    },
    protect: {
      cpu: [10, 3],
      mem: [33, 2],
      net: [45, 15],
      score: [0.14, 0.04],
      pills: {
        mode: "mode: shield",
        protect: "protect: systemd --user",
        never: "never-ban: set",
      },
      alert: {
        severity: "medium",
        kind: "system",
        title: "PROTECT · unit active",
        body:
          "sysspectogram-protect.service running (no --dry-run). Closing Control Center keeps the guard. Tip: loginctl enable-linger $USER.",
        actions: ["Status", "Disable"],
      },
    },
    notify: {
      cpu: [11, 3],
      mem: [33, 2],
      net: [70, 20],
      score: [0.16, 0.04],
      pills: {
        mode: "mode: shield",
        notify: "notify: quiet · no noise",
      },
      alert: {
        severity: "medium",
        kind: "system",
        title: "NOTIFY · internet_noise filtered",
        body:
          "Template: /notify defaults hide low-signal internet_noise. Critical perimeter + host fuse still push. Demo: noise dropped, shield alert would pass.",
        actions: ["/notify status", "Mute 1h"],
      },
    },
    onnx: {
      cpu: [18, 5],
      mem: [40, 3],
      net: [65, 18],
      score: [0.42, 0.06],
      runtime: "metrics-only",
      pills: {
        runtime: "runtime: metrics-only",
        mode: "mode: observe",
      },
      alert: {
        severity: "medium",
        kind: "system",
        title: "ML · runtime=metrics-only",
        body:
          "No ONNX/IF artifacts on path — host path stays metrics-only (fuse uses rules + metrics). With cnn.onnx present: runtime=onnx prefer over .pt.",
        actions: ["Show path", "Ignore"],
      },
    },
  };

  const PILL_DEFAULTS = {
    agent: "agent: ebpf · HMAC",
    trust: "kirk: best-effort",
    root: "root_watch: learn",
    sess: "sessions: learn",
    mode: "mode: observe",
    runtime: "runtime: onnx",
    protect: "protect: off",
    never: "never-ban: —",
    notify: "notify: defaults",
  };

  function randn() {
    let u = 0;
    let v = 0;
    while (u === 0) u = Math.random();
    while (v === 0) v = Math.random();
    return Math.sqrt(-2.0 * Math.log(u)) * Math.cos(2.0 * Math.PI * v);
  }

  function sample(meanStd) {
    const [mean, std] = meanStd;
    return Math.max(0, mean + randn() * std);
  }

  function makeSeries(metric) {
    return Array.from({ length: WINDOW }, () => sample(SCENARIOS.idle[metric]));
  }

  const state = {
    scenario: "idle",
    cpu: makeSeries("cpu"),
    mem: makeSeries("mem"),
    net: makeSeries("net"),
    score: 0.12,
    lastAlertKey: null,
    trainTimer: null,
  };

  let charts = { cpu: null, mem: null, net: null };

  function chartOpts(color) {
    return {
      type: "line",
      data: {
        labels: Array.from({ length: WINDOW }, (_, i) => i),
        datasets: [
          {
            data: [],
            borderColor: color,
            backgroundColor: color + "22",
            fill: true,
            tension: 0.25,
            pointRadius: 0,
            borderWidth: 2,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        animation: false,
        plugins: { legend: { display: false } },
        scales: {
          x: { display: false },
          y: {
            beginAtZero: true,
            ticks: { maxTicksLimit: 4, font: { size: 10, family: "monospace" }, color: "#596566" },
            grid: { color: "rgba(20,32,28,0.08)" },
          },
        },
      },
    };
  }

  function initCharts() {
    if (typeof Chart === "undefined") return;
    charts.cpu = new Chart(document.getElementById("chart-cpu"), chartOpts("#158577"));
    charts.mem = new Chart(document.getElementById("chart-mem"), chartOpts("#c17536"));
    charts.net = new Chart(document.getElementById("chart-net"), chartOpts("#5381bd"));
    pushCharts();
  }

  function pushCharts() {
    showValues(state);
    if (!charts.cpu) return;
    charts.cpu.data.datasets[0].data = state.cpu.slice();
    charts.mem.data.datasets[0].data = state.mem.slice();
    charts.net.data.datasets[0].data = state.net.slice();
    const netMax = Math.max(100, ...state.net);
    charts.net.options.scales.y.suggestedMax = netMax * 1.15;
    charts.cpu.update("none");
    charts.mem.update("none");
    charts.net.update("none");
  }

  function showValues(data) {
    for (const key of ["cpu", "mem", "net"]) {
      const value = data[key]?.at(-1);
      const unit = key === "net" ? (lang === "ru" ? " пак/с" : " pkt/s") : "%";
      document.getElementById("now-" + key).textContent = Number.isFinite(value)
        ? value.toFixed(key === "net" ? 0 : 1) + unit : "—";
    }
  }

  function drawHeatmap(data) {
    const canvas = document.getElementById("heatmap");
    const ctx = canvas.getContext("2d");
    const series = [data.cpu || [], data.mem || [], data.net || []];
    const cols = Math.max(...series.map((row) => row.length));
    document.getElementById("samples").textContent =
      lang === "ru" ? "Отсчётов: " + cols : cols + " samples";
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    if (!cols) return;
    const width = canvas.width / cols;
    const height = canvas.height / 12;
    const limits = [100, 100, Math.max(100, ...series[2])];
    // Four intensity bands per metric, oldest sample on the left.
    series.forEach((row, i) => {
      row.forEach((value, j) => {
        if (!Number.isFinite(value)) return;
        const level = Math.min(1, Math.max(0, value / limits[i]));
        for (let band = 0; band < 4; band++) {
          ctx.fillStyle = heatColor(Math.pow(level, 0.6 + band * 0.45));
          ctx.fillRect((cols - row.length + j) * width, (i * 4 + band) * height,
            Math.max(1, width - 1.5), height - (band === 3 ? 5 : 1.5));
        }
      });
    });
  }

  function heatColor(v) {
    const stops = [
      [16, 44, 49], [21, 107, 108], [62, 187, 157], [241, 207, 99], [236, 104, 49],
    ];
    const x = v * (stops.length - 1);
    const i = Math.min(stops.length - 2, Math.floor(x));
    const f = x - i;
    const a = stops[i];
    const b = stops[i + 1];
    const r = Math.round(a[0] + (b[0] - a[0]) * f);
    const g = Math.round(a[1] + (b[1] - a[1]) * f);
    const bl = Math.round(a[2] + (b[2] - a[2]) * f);
    return `rgb(${r},${g},${bl})`;
  }

  function setPills(cfg) {
    const map = { ...PILL_DEFAULTS, ...(cfg.pills || {}) };
    const ids = {
      agent: "pill-agent",
      trust: "pill-trust",
      root: "pill-root",
      sess: "pill-sess",
      mode: "pill-mode",
      runtime: "pill-runtime",
      protect: "pill-protect",
      never: "pill-never",
      notify: "pill-notify",
    };
    Object.keys(ids).forEach((k) => {
      const el = document.getElementById(ids[k]);
      if (!el) return;
      const t = String(map[k]);
      el.textContent = t;
      el.classList.remove("ok", "warn", "crit", "muted");
      const low = t.toLowerCase();
      if (low.includes("alert") || low.includes("critical")) el.classList.add("crit");
      else if (
        low.includes("shield") ||
        low.includes("skip") ||
        low.includes("metrics-only") ||
        low.includes("quiet")
      )
        el.classList.add("warn");
      else if (
        low.includes("learn") ||
        low.includes("observe") ||
        low.includes("off") ||
        low.includes("defaults") ||
        low.includes("—")
      )
        el.classList.add("muted");
      else el.classList.add("ok");
    });
  }

  function setScenario(name) {
    if (!SCENARIOS[name]) return;
    state.scenario = name;
    state.lastAlertKey = null;
    document.querySelectorAll(".scenario").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.scenario === name);
      btn.setAttribute("aria-pressed", String(btn.dataset.scenario === name));
    });
    picker.value = name;
    updateTitle();
    if (name === "idle") {
      for (const key of ["cpu", "mem", "net"]) state[key] = makeSeries(key);
      document.getElementById("alerts").replaceChildren();
      ensureEmptyAlert();
    }
    const rt = document.getElementById("runtime-val");
    if (rt) rt.textContent = SCENARIOS[name].runtime || "onnx";
    setPills(SCENARIOS[name]);

    const trainPanel = document.getElementById("train-panel");
    if (name === "train") {
      trainPanel.hidden = false;
      startFakeTrain();
    } else {
      stopFakeTrain();
      trainPanel.hidden = true;
    }

    tick();
    if (SCENARIOS[name].alert?.kind !== "host") maybeAlert(true);
  }

  function pushPoint(arr, value) {
    arr.push(value);
    if (arr.length > WINDOW) arr.shift();
  }

  function tick() {
    const cfg = SCENARIOS[state.scenario];
    pushPoint(state.cpu, Math.min(100, sample(cfg.cpu)));
    pushPoint(state.mem, Math.min(100, sample(cfg.mem)));
    pushPoint(state.net, sample(cfg.net));
    state.score = Math.min(1, sample(cfg.score));

    document.getElementById("score-val").textContent = state.score.toFixed(2);
    const scoreEl = document.getElementById("score-val");
    scoreEl.style.color = state.score >= THRESHOLD ? "var(--crit)" : "inherit";

    pushCharts();
    drawHeatmap(state);
    if (cfg.alert && cfg.alert.kind === "host") maybeAlert(false);
  }

  function maybeAlert(force) {
    const cfg = SCENARIOS[state.scenario];
    if (!cfg.alert) return;
    const key = state.scenario + ":" + cfg.alert.title;
    if (state.lastAlertKey === key && !force) return;
    if (force) {
      state.lastAlertKey = key;
      pushAlert(cfg.alert);
      return;
    }
    // host alerts only when score crosses threshold once per scenario
    if (cfg.alert.kind === "host" && state.score < THRESHOLD) return;
    if (state.lastAlertKey === key) return;
    state.lastAlertKey = key;
    pushAlert(cfg.alert);
  }

  function pushAlert(alert) {
    const box = document.getElementById("alerts");
    const empty = box.querySelector(".alert.empty");
    if (empty) empty.remove();

    const el = document.createElement("article");
    el.className = `alert ${alert.severity || "medium"}`;
    const sev = (alert.severity || "medium").toUpperCase();
    el.innerHTML = `
      <div class="alert-meta">
        <span>[${HOST}] · ${sev}</span>
        <span>${new Date().toLocaleTimeString()}</span>
      </div>
      <h4 class="alert-title"></h4>
      <p class="alert-body"></p>
    `;
    el.querySelector(".alert-title").textContent = alert.title;
    el.querySelector(".alert-body").textContent = alert.body;
    if (alert.recon) {
      const recon = document.createElement("pre");
      recon.className = "alert-recon";
      recon.textContent = alert.recon;
      el.appendChild(recon);
    }
    if (alert.actions && alert.actions.length) {
      const row = document.createElement("div");
      row.className = "alert-actions";
      alert.actions.forEach((label) => {
        const b = document.createElement("button");
        b.type = "button";
        b.className = "tg-btn";
        b.textContent = label;
        b.addEventListener("click", () => {
          if (label.startsWith("Ignore")) {
            el.remove();
            ensureEmptyAlert();
            return;
          }
          // Keep the simulated response with its alert, never send a command.
          const entry = document.createElement("p");
          entry.className = "response";
          entry.textContent = (lang === "ru" ? "Симуляция · " : "Simulation · ") + label;
          row.before(entry);
          b.disabled = true;
        });
        row.appendChild(b);
      });
      el.appendChild(row);
    }
    box.prepend(el);
    box.scrollTop = 0;
    while (box.children.length > 8) box.removeChild(box.lastChild);
  }

  function ensureEmptyAlert() {
    const box = document.getElementById("alerts");
    if (!box.children.length) {
      const el = document.createElement("div");
      el.className = "alert empty";
      el.textContent = (I18N[lang] || I18N.en).emptyAlert;
      box.appendChild(el);
    }
  }

  function stopFakeTrain() {
    if (state.trainTimer) {
      clearInterval(state.trainTimer);
      state.trainTimer = null;
    }
    document.querySelectorAll("#train-steps li").forEach((li) => {
      li.classList.remove("active", "done");
    });
    document.getElementById("train-bar-fill").style.width = "0%";
    document.getElementById("train-status").textContent = "Idle";
  }

  function startFakeTrain() {
    stopFakeTrain();
    const steps = ["collect", "build", "train", "ready"];
    let i = 0;
    document.getElementById("train-status").textContent = "Starting…";

    state.trainTimer = setInterval(() => {
      if (i >= steps.length) {
        clearInterval(state.trainTimer);
        state.trainTimer = null;
        document.getElementById("train-status").textContent =
          "Simulation complete";
        pushAlert({
          severity: "medium",
          title: "TRAIN · artifacts ready (simulated)",
          body:
            "cnn.onnx · cnn.pt · iforest.joblib · scaler.joblib · meta.json — demo only; runtime prefers ONNX when present.",
        });
        return;
      }
      const step = steps[i];
      document.querySelectorAll("#train-steps li").forEach((li) => {
        const idx = steps.indexOf(li.dataset.step);
        li.classList.toggle("done", idx < i);
        li.classList.toggle("active", li.dataset.step === step);
      });
      const pct = ((i + 1) / steps.length) * 100;
      document.getElementById("train-bar-fill").style.width = pct + "%";
      const labels = {
        collect: "collect → data/normal.csv + anomaly.csv",
        build: "build-dataset → dataset/real windows",
        train: "train → CNN → export cnn.onnx + Isolation Forest",
        ready: "artifacts/real ready (onnx prefer)",
      };
      document.getElementById("train-status").textContent = labels[step];
      i += 1;
    }, 1100);
  }

  function bindUi() {
    document.querySelectorAll(".scenario").forEach((btn) => {
      btn.addEventListener("click", () => setScenario(btn.dataset.scenario));
    });
    document.querySelectorAll(".lang-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        lang = btn.dataset.lang === "ru" ? "ru" : "en";
        document.querySelectorAll(".lang-btn").forEach((b) => {
          b.classList.toggle("active", b.dataset.lang === lang);
        });
        applyI18n();
      });
    });
  }

  function boot() {
    picker.addEventListener("change", () => setScenario(picker.value));
    bindUi();
    applyI18n();
    ensureEmptyAlert();
    initCharts();
    setScenario("idle");
    setInterval(tick, TICK_MS);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }
})();
