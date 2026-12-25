(() => {
  "use strict";

  const tg = window.Telegram && window.Telegram.WebApp ? window.Telegram.WebApp : null;
  let charts = { cpu: null, mem: null, net: null };
  let lastAlertSig = "";
  let pendingAction = null;
  let dryRun = null;
  let lastMetrics = null;
  let needsLogin = false;

  function applyTgChrome(theme) {
    if (!tg) return;
    const bg = theme === "dark" ? "#131b1c" : "#f5f6f4";
    try {
      tg.setHeaderColor(bg);
      tg.setBackgroundColor(bg);
    } catch (_) {}
    try {
      document.documentElement.style.colorScheme = theme;
    } catch (_) {}
  }

  function refreshChartTheme() {
    const tick = chartColor("--ink-soft", "#c5d4cc");
    const grid = chartColor("--chart-grid", "rgba(255,255,255,0.14)");
    Object.values(charts).forEach((chart) => {
      if (!chart) return;
      chart.options.scales.y.ticks.color = tick;
      chart.options.scales.y.grid.color = grid;
      chart.update("none");
    });
  }

  const I18N = {
    en: {
      liveBadge: "Host guard · live metrics",
      noAlerts: "Waiting for host or perimeter events.",
      noProcesses: "Waiting for a process snapshot. Select Refresh to request one.",
      agentTelemetry: "agent telemetry",
      shadowMode: "shadow",
      agentStatus: { disabled: "disabled", awaiting: "waiting", healthy: "healthy", stale: "stale" },
      settings: "Settings",
      actionsTitle: "Actions (SOAR)",
      cpu: "CPU",
      mem: "Memory",
      net: "Network",
      heatTitle: "Spectrogram", diagnostics: "Diagnostics", low: "Low", high: "High", now: "Now",
      alertTitle: "Alert feed",
      procs: "Top processes",
      refresh: "Refresh",
      bans: "Bans / allowlist",
      unlockHint:
        "SOAR actions need /unlock (TG) or this code when control is LOCKED. Stolen bot token alone is not enough.",
      close: "Close",
      unlock: "Unlock",
      save: "Save",
      confirm: "Confirm",
      cancel: "Cancel",
      yes: "Yes",
      authNote: "Auth: enter unlock code in Settings (session cookie) · Telegram Mini App uses initData",
      authRequired:
        "Session required: open Settings and enter the WEB LOGIN CODE from the host console (state/web.login).",
    },
    ru: {
      liveBadge: "Защита хоста · живые метрики",
      noAlerts: "Пока нет событий хоста и периметра.",
      noProcesses: "Список процессов ещё не получен. Нажмите «Обновить».",
      agentTelemetry: "телеметрия агента",
      shadowMode: "shadow",
      agentStatus: { disabled: "выключена", awaiting: "ожидание", healthy: "работает", stale: "устарела" },
      settings: "Настройки",
      actionsTitle: "Действия (SOAR)",
      cpu: "CPU",
      mem: "Память",
      net: "Сеть",
      heatTitle: "Спектрограмма", diagnostics: "Диагностика", low: "Мин.", high: "Макс.", now: "Сейчас",
      alertTitle: "Лента алертов",
      procs: "Топ процессов",
      refresh: "Обновить",
      bans: "Баны / allowlist",
      unlockHint:
        "SOAR нужен /unlock (TG) или код, когда control LOCKED. Одного bot token недостаточно.",
      close: "Закрыть",
      unlock: "Unlock",
      save: "Сохранить",
      confirm: "Подтвердить",
      cancel: "Отмена",
      yes: "Да",
      authNote: "Auth: unlock-код в Settings (сессия) · Mini App — initData",
      authRequired:
        "Нужна сессия: откройте Settings и введите WEB LOGIN CODE с консоли хоста (state/web.login).",
    },
  };
  let lang = localStorage.getItem("ss_lang") === "ru" ? "ru" : "en";
  let streamStarted = false;

  function applyI18n() {
    const pack = I18N[lang] || I18N.en;
    document.documentElement.lang = lang;
    updateThemeLabel();
    if (lastMetrics) {
      showValues(lastMetrics);
      drawHeatmap(lastMetrics);
    }
    document.querySelectorAll("[data-i18n]").forEach((el) => {
      const key = el.getAttribute("data-i18n");
      if (pack[key]) el.textContent = pack[key];
    });
    if (needsLogin) showAuthRequired();
    document.querySelectorAll(".lang-btn").forEach((b) => {
      b.classList.toggle("active", b.dataset.lang === lang);
    });
  }

  function updateThemeLabel() {
    const dark = document.documentElement.dataset.theme === "dark";
    const btn = document.getElementById("theme-toggle");
    btn.textContent = lang === "ru" ? (dark ? "Светлая" : "Тёмная") : (dark ? "Light" : "Dark");
    btn.setAttribute("aria-label", btn.textContent);
  }

  function themeInit() {
    const saved = localStorage.getItem("ss_theme");
    // Telegram WebView → dark; desktop browser → light (matches Pages demo).
    const theme = saved || (tg ? "dark" : "light");
    document.documentElement.setAttribute("data-theme", theme);
    applyTgChrome(theme);
    const btn = document.getElementById("theme-toggle");
    btn.addEventListener("click", () => {
      const next = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark";
      document.documentElement.setAttribute("data-theme", next);
      localStorage.setItem("ss_theme", next);
      updateThemeLabel();
      applyTgChrome(next);
      refreshChartTheme();
    });
    document.querySelectorAll(".lang-btn").forEach((btnLang) => {
      btnLang.addEventListener("click", () => {
        lang = btnLang.dataset.lang === "ru" ? "ru" : "en";
        localStorage.setItem("ss_lang", lang);
        applyI18n();
      });
    });
    applyI18n();
  }

  function chartColor(varName, fallback) {
    return getComputedStyle(document.documentElement).getPropertyValue(varName).trim() || fallback;
  }

  function mkChart(id, color) {
    return new Chart(document.getElementById(id), {
      type: "line",
      data: {
        labels: [],
        datasets: [
          {
            data: [],
            borderColor: color,
            backgroundColor: color + "33",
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
            ticks: { maxTicksLimit: 4, font: { size: 10, family: "monospace" }, color: chartColor("--ink-soft", "#9bb0a4") },
            grid: { color: chartColor("--chart-grid", "rgba(255,255,255,0.08)") },
          },
        },
      },
    });
  }

  function updateCharts(snap) {
    showValues(snap);
    const apply = (chart, series) => {
      chart.data.labels = series.map((_, i) => i);
      chart.data.datasets[0].data = series;
      chart.update("none");
    };
    if (charts.cpu) apply(charts.cpu, snap.cpu || []);
    if (charts.mem) apply(charts.mem, snap.mem || []);
    if (charts.net) {
      const mx = Math.max(50, ...(snap.net || [0]));
      charts.net.options.scales.y.suggestedMax = mx * 1.2;
      apply(charts.net, snap.net || []);
    }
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
    return `rgb(${Math.round(a[0] + (b[0] - a[0]) * f)},${Math.round(a[1] + (b[1] - a[1]) * f)},${Math.round(a[2] + (b[2] - a[2]) * f)})`;
  }

  function setIp(ip) {
    if (!ip) return;
    document.getElementById("actions-wrap").open = true;
    const field = document.getElementById("ip-input");
    field.value = ip;
    field.focus();
  }

  function renderAlerts(alerts) {
    const box = document.getElementById("alerts");
    const sig = JSON.stringify((alerts || []).slice(0, 5).map((a) => [a.ts, a.title]));
    if (sig === lastAlertSig) return;
    lastAlertSig = sig;
    if (!alerts || !alerts.length) {
      box.innerHTML = '<div class="alert empty" data-i18n="noAlerts"></div>';
      box.firstElementChild.textContent = I18N[lang].noAlerts;
      return;
    }
    box.innerHTML = "";
    alerts.slice(0, 8).forEach((a) => {
      const el = document.createElement("article");
      const sev = ["info", "low", "medium", "high", "critical"].includes(a.severity)
        ? a.severity
        : "medium";
      el.className = `alert ${sev}`;
      const t = a.ts ? new Date(a.ts * 1000).toLocaleTimeString() : "";
      const ip = (a.extras && a.extras.ip) || "";
      el.innerHTML = `<div class="alert-meta"><span></span><span></span></div>
        <h4 class="alert-title"></h4><p class="alert-body"></p>
        <div class="alert-actions"></div>`;
      const meta = el.querySelector(".alert-meta");
      meta.children[0].textContent = `${sev.toUpperCase()} · ${a.kind || ""}`;
      meta.children[1].textContent = t;
      el.querySelector(".alert-title").textContent = a.title || a.rule_id || "alert";
      el.querySelector(".alert-body").textContent = a.body || "";
      const actions = el.querySelector(".alert-actions");
      const pid = (a.extras && a.extras.pid) || null;
      const comm = (a.extras && a.extras.comm) || "";
      if (ip && a.kind !== "action") {
        [
          ["Ban 1h", () => askAction("ban", { ip, ttl: 3600 }, `Ban ${ip} for 1h?`)],
          ["Allow", () => askAction("allow", { ip }, `Allowlist ${ip}?`)],
          ["Mute", () => askAction("mute", { ip, ttl: 3600 }, `Mute ${ip} 1h?`)],
          ["Recon", () => askAction("recon", { ip }, `OSINT recon ${ip}?`)],
          ["Use IP", () => setIp(ip)],
        ].forEach(([label, fn]) => {
          const b = document.createElement("button");
          b.type = "button";
          b.textContent = label;
          if (label.startsWith("Ban")) b.classList.add("danger");
          b.addEventListener("click", fn);
          actions.appendChild(b);
        });
      }
      if (pid && Number(pid) > 1 && (a.kind === "agent" || a.kind === "host")) {
        const bKill = document.createElement("button");
        bKill.type = "button";
        bKill.className = "danger";
        bKill.textContent = comm ? `Kill ${comm}(${pid})` : `Kill ${pid}`;
        bKill.addEventListener("click", () =>
          askAction(
            "kill",
            { pid: Number(pid), expect_comm: String(comm || "") },
            `Kill pid ${pid}${comm ? ` (${comm})` : ""}?`
          )
        );
        actions.appendChild(bKill);
      }
      box.appendChild(el);
    });
  }

  function renderProcs(procs) {
    const box = document.getElementById("procs-box");
    if (!box) return;
    if (!procs || !procs.length) {
      box.innerHTML = '<div class="alert empty" data-i18n="noProcesses"></div>';
      box.firstElementChild.textContent = I18N[lang].noProcesses;
      return;
    }
    box.innerHTML = "";
    procs.forEach((p) => {
      const row = document.createElement("div");
      row.className = "proc-row";
      const name = p.name || "?";
      const pid = p.pid || 0;
      const cpu = p.cpu_percent != null ? Number(p.cpu_percent).toFixed(1) : "?";
      const mem = p.memory_percent != null ? Number(p.memory_percent).toFixed(1) : "?";
      row.innerHTML = `<div><strong></strong><div class="meta"></div></div><span class="meta"></span><button type="button">Kill</button>`;
      row.querySelector("strong").textContent = name;
      row.querySelector(".meta").textContent = `pid=${pid}`;
      row.children[1].textContent = `cpu ${cpu}% · mem ${mem}%`;
      row.querySelector("button").addEventListener("click", () => {
        askAction(
          "kill",
          { pid: Number(pid), expect_comm: String(name || "") },
          `Kill pid ${pid} (${name})?`
        );
      });
      box.appendChild(row);
    });
  }

  function renderStatus(snap) {
    const dry = document.getElementById("dry-val");
    if (dry) dry.textContent = snap.dry_run === undefined ? "—" : String(snap.dry_run);
    const box = document.getElementById("bans-box");
    const bans = snap.bans || [];
    const allow = snap.allowlist || [];
    const lines = [
      `control=${snap.control_unlocked === false ? "LOCKED" : "unlocked"} quiet=${snap.quiet ?? "—"} lockdown=${snap.lockdown ?? "—"} dry_run=${snap.dry_run ?? "—"}`,
      `allowlist: ${allow.length ? allow.join(", ") : "(empty)"}`,
      "bans:",
    ];
    if (!bans.length) lines.push("  (none)");
    else
      bans.forEach((b) => {
        if (b.error) lines.push("  error: " + b.error);
        else lines.push(`  ${b.ip} backend=${b.backend} handle=${b.handle} exp=${b.expires || "perm"}`);
      });
    box.textContent = lines.join("\n");
    const chk = document.getElementById("set-dry");
    if (typeof snap.dry_run === "boolean") {
      dryRun = snap.dry_run;
      if (!document.getElementById("settings-dlg").open || chk.disabled) chk.checked = dryRun;
      chk.disabled = false;
      document.getElementById("set-save").disabled = false;
    }
    renderProcs(snap.processes || []);
  }

  function applySnap(snap) {
    document.getElementById("host-id").textContent = snap.host_id || "—";
    document.getElementById("score-val").textContent = Number(snap.score || 0).toFixed(3);
    document.getElementById("thr-val").textContent = Number(snap.threshold || 0).toFixed(3);
    document.getElementById("cnn-val").textContent = Number(snap.cnn || 0).toFixed(3);
    document.getElementById("ifo-val").textContent = Number(snap.iforest || 0).toFixed(3);
    document.getElementById("model-val").textContent = snap.model_loaded ? "yes" : "metrics-only";
    document.getElementById("pattern-label").textContent = `pattern: ${snap.pattern || "—"}`;
    const agentMetricsEl = document.getElementById("agent-metrics-status");
    if (agentMetricsEl) {
      const diagnostics = snap.agent_metrics || {};
      const shadow = diagnostics.shadow || {};
      const status = (I18N[lang] || I18N.en).agentStatus[diagnostics.status] || "unknown";
      const age = Number.isFinite(diagnostics.age_seconds) ? `${diagnostics.age_seconds.toFixed(1)}s` : "—";
      const interval = Number.isFinite(diagnostics.sample_interval_ms) ? `${diagnostics.sample_interval_ms.toFixed(0)}ms` : "—";
      const callback = Number.isFinite(diagnostics.callback_ms) ? `${diagnostics.callback_ms.toFixed(2)}ms` : "—";
      agentMetricsEl.textContent = `${(I18N[lang] || I18N.en).agentTelemetry}: ${status} · age ${age} · samples ${diagnostics.received || 0} · invalid ${diagnostics.invalid || 0} · rate-limited ${diagnostics.rate_limited || 0} · interval ${interval} · callback ${callback} · ${(I18N[lang] || I18N.en).shadowMode} ${diagnostics.shadow_enabled ? "on" : "off"}: ${shadow.matches || 0} matched / ${shadow.incomplete || 0} incomplete / ${shadow.expired || 0} expired / ${shadow.dropped || 0} dropped / ${shadow.pending || 0} pending / ${shadow.restarts || 0} restarts`;
    }
    const lockEl = document.getElementById("lock-val");
    if (lockEl) {
      const locked = snap.control_unlocked === false;
      lockEl.textContent = locked ? "LOCKED" : "unlocked";
      lockEl.style.color = locked ? "var(--crit)" : "inherit";
    }
    const kirkEl = document.getElementById("kirk-badge");
    if (kirkEl) {
      const trust = snap.kirk_trust || "best-effort";
      kirkEl.textContent = trust;
      kirkEl.className = "kirk-badge kirk-" + String(trust).replace(/[^a-z-]/g, "");
      kirkEl.title = (snap.kirk_details || []).join("; ") || trust;
    }
    const isoEl = document.getElementById("kirk-iso");
    if (isoEl) isoEl.textContent = snap.kirk_isolated ? "yes" : "no";
    const anom = !!snap.is_anomaly;
    document.getElementById("score-val").style.color = anom ? "var(--crit)" : "inherit";
    document.getElementById("status-dot").classList.toggle("warn", anom);
    const pillMode = document.getElementById("pill-mode");
    const pillLock = document.getElementById("pill-lock");
    const pillNever = document.getElementById("pill-never");
    const pillProtect = document.getElementById("pill-protect");
    if (pillMode) {
      pillMode.textContent = `mode: ${snap.response_mode || snap.mode || "—"}`;
      pillMode.className = "pill " + (snap.response_mode === "observe" ? "muted" : "ok");
    }
    if (pillLock) {
      const locked = snap.control_unlocked === false;
      pillLock.textContent = locked ? "control: LOCKED" : "control: unlocked";
      pillLock.className = "pill " + (locked ? "crit" : "ok");
    }
    if (pillNever) {
      const n = (snap.allowlist || []).length;
      pillNever.textContent = n ? `allowlist: ${n}` : "never-ban / allow: —";
      pillNever.className = "pill " + (n ? "ok" : "muted");
    }
    if (pillProtect) {
      const ld = !!snap.lockdown;
      pillProtect.textContent = ld ? "lockdown: on" : "lockdown: off";
      pillProtect.className = "pill " + (ld ? "warn" : "muted");
    }
    lastMetrics = snap;
    updateCharts(snap);
    drawHeatmap(snap);
    renderAlerts(snap.alerts || []);
    renderStatus(snap);
  }

  async function postAction(action, payload) {
    const msg = document.getElementById("action-msg");
    msg.textContent = "…";
    try {
      const res = await fetch("/api/action", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-SS-CSRF": "1" },
        credentials: "same-origin",
        body: JSON.stringify({ action, payload }),
      });
      const data = await res.json();
      if (!data.ok) {
        msg.textContent = "error: " + (data.error || res.status);
        return;
      }
      msg.textContent = String(data.result || "ok");
      if (data.status) renderStatus({ ...data.status });
      return true;
    } catch (e) {
      msg.textContent = "error: " + e;
    }
  }

  function askAction(action, payload, text) {
    pendingAction = { action, payload };
    document.getElementById("confirm-text").textContent = text;
    document.getElementById("confirm-dlg").showModal();
  }

  function bindControls() {
    document.querySelectorAll(".controls [data-act]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const act = btn.dataset.act;
        const ip = document.getElementById("ip-input").value.trim();
        const port = document.getElementById("port-input").value;
        const pid = document.getElementById("pid-input").value;
        let payload = {};
        let text = act;
        if (["ban", "unban", "allow", "mute", "recon"].includes(act)) {
          if (!ip) {
            document.getElementById("action-msg").textContent = "IP required";
            return;
          }
          payload = { ip };
          if (btn.dataset.ttl) payload.ttl = btn.dataset.ttl === "perm" ? "perm" : Number(btn.dataset.ttl);
          text = `${act} ${ip}` + (payload.ttl ? ` ttl=${payload.ttl}` : "");
        } else if (act === "quiet") {
          payload = { on: btn.dataset.on === "true" };
          text = `quiet ${payload.on ? "on" : "off"}`;
        } else if (act === "lockdown") {
          text = "LOCKDOWN — drop new inbound SYN?";
        } else if (act === "shield") {
          if (!port) {
            document.getElementById("action-msg").textContent = "port required";
            return;
          }
          payload = { port: Number(port), ttl: 3600 };
          text = `shield :${port}`;
        } else if (act === "kill") {
          if (!pid) {
            document.getElementById("action-msg").textContent = "pid required";
            return;
          }
          payload = { pid: Number(pid) };
          text = `kill pid ${pid}`;
        }
        askAction(act, payload, `Confirm ${text}?`);
      });
    });

    document.getElementById("confirm-ok").addEventListener("click", () => {
      const dlg = document.getElementById("confirm-dlg");
      dlg.close();
      if (pendingAction) postAction(pendingAction.action, pendingAction.payload);
      pendingAction = null;
    });

    document.getElementById("btn-settings").addEventListener("click", () => {
      document.getElementById("settings-msg").textContent = "";
      const chk = document.getElementById("set-dry");
      chk.checked = dryRun === true;
      chk.disabled = dryRun === null;
      document.getElementById("set-save").disabled = chk.disabled;
      document.getElementById("settings-dlg").showModal();
    });
    document.getElementById("set-save").addEventListener("click", async () => {
      const dry = document.getElementById("set-dry").checked;
      if (!await postAction("set_dry_run", { dry_run: dry })) {
        document.getElementById("settings-msg").textContent = document.getElementById("action-msg").textContent;
        return;
      }
      document.getElementById("settings-dlg").close();
    });
    const unlockBtn = document.getElementById("set-unlock-btn");
    if (unlockBtn) {
      unlockBtn.addEventListener("click", async () => {
        const code = (document.getElementById("set-unlock").value || "").trim();
        const msg = document.getElementById("settings-msg");
        try {
          // Prefer dashboard login (session); fall back to control unlock.
          let res = await fetch("/api/login", {
            method: "POST",
            headers: { "Content-Type": "application/json", "X-SS-CSRF": "1" },
            credentials: "same-origin",
            body: JSON.stringify({ code }),
          });
          let data = await res.json();
          if (data.ok) {
            needsLogin = false;
            document.getElementById("action-msg").textContent = "";
            msg.textContent = "dashboard session OK (SOAR still needs unlock if LOCKED)";
            document.getElementById("set-unlock").value = "";
            const note = document.getElementById("auth-note");
            if (note) note.textContent = (I18N[lang] || I18N.en).authNote;
            startStream();
            return;
          }
          res = await fetch("/api/unlock", {
            method: "POST",
            headers: { "Content-Type": "application/json", "X-SS-CSRF": "1" },
            credentials: "same-origin",
            body: JSON.stringify({ code }),
          });
          data = await res.json();
          if (!data.ok) {
            msg.textContent = "login/unlock failed: " + (data.error || res.status);
            return;
          }
          needsLogin = false;
          document.getElementById("action-msg").textContent = "";
          msg.textContent = "control UNLOCKED";
          document.getElementById("set-unlock").value = "";
          if (data.status) renderStatus({ ...data.status, control_unlocked: true });
          const note = document.getElementById("auth-note");
          if (note) note.textContent = (I18N[lang] || I18N.en).authNote;
          startStream();
        } catch (e) {
          msg.textContent = "login/unlock error: " + e;
        }
      });
    }
    const rp = document.getElementById("btn-refresh-procs");
    if (rp) {
      rp.addEventListener("click", () => postAction("refresh_processes", {}));
    }
  }

  async function authTelegram() {
    if (!tg || !tg.initData) return false;
    try {
      tg.ready();
      tg.expand();
      applyTgChrome(document.documentElement.getAttribute("data-theme") || "dark");
      const res = await fetch("/api/auth/telegram", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ initData: tg.initData }),
        credentials: "same-origin",
      });
      const data = await res.json();
      if (data.ok) {
        document.getElementById("auth-note").textContent =
          "Auth: Telegram Mini App OK (only TELEGRAM_CHAT_ID owner)";
        document.getElementById("live-badge").textContent = "LIVE · Telegram Web App";
        return true;
      }
      document.getElementById("auth-note").textContent = "Auth failed: " + (data.error || res.status);
      return false;
    } catch (e) {
      document.getElementById("auth-note").textContent = "Auth error: " + e;
      return false;
    }
  }

  function showAuthRequired() {
    needsLogin = true;
    const pack = I18N[lang] || I18N.en;
    const text = pack.authRequired || pack.authNote;
    const note = document.getElementById("auth-note");
    const msg = document.getElementById("action-msg");
    if (note) note.textContent = text;
    if (msg) msg.textContent = text;
  }

  function startStream() {
    if (streamStarted) return;
    streamStarted = true;
    const es = new EventSource("/api/stream");
    es.onmessage = (ev) => {
      try {
        applySnap(JSON.parse(ev.data));
      } catch (_) {}
    };
    es.onerror = () => {
      es.close();
      streamStarted = false;
      const poll = setInterval(async () => {
        try {
          const r = await fetch("/api/snapshot", { credentials: "same-origin" });
          if (r.status === 401) {
            clearInterval(poll);
            showAuthRequired();
            return;
          }
          if (r.ok) applySnap(await r.json());
        } catch (_) {}
      }, 1000);
    };
  }

  async function probeSession() {
    try {
      const r = await fetch("/api/status", { credentials: "same-origin" });
      if (r.status === 401) {
        showAuthRequired();
        return false;
      }
      if (r.ok) {
        try {
          renderStatus(await r.json());
        } catch (_) {}
        return true;
      }
    } catch (_) {}
    showAuthRequired();
    return false;
  }

  async function applyUnlockFieldLen() {
    const el = document.getElementById("set-unlock");
    if (!el) return;
    try {
      const r = await fetch("/api/health", { credentials: "same-origin" });
      if (!r.ok) return;
      const h = await r.json();
      const n = Number(h.unlock_code_len);
      if (!Number.isFinite(n) || n < 6) return;
      el.maxLength = n;
      if ((el.placeholder || "").length !== n) {
        el.placeholder = "X".repeat(n);
      }
    } catch (_) {}
  }

  async function boot() {
    themeInit();
    bindControls();
    await applyUnlockFieldLen();
    if (typeof Chart !== "undefined") {
      charts.cpu = mkChart("chart-cpu", "#158577");
      charts.mem = mkChart("chart-mem", "#c17536");
      charts.net = mkChart("chart-net", "#5381bd");
    }
    if (tg && tg.initData) {
      const ok = await authTelegram();
      if (!ok) return;
      startStream();
      return;
    }
    const hasSession = await probeSession();
    if (hasSession) startStream();
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", boot);
  else boot();
})();
