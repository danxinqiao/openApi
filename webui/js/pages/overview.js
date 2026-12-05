// Page: 概览 — readiness checklist, metrics, resources and token usage.
import * as store from "../store.js";
import { $, bindTabs, el, emptyRow, formatNumber, timeOnly } from "../ui.js";
import { t, onChange } from "../i18n.js";

function renderChecklist() {
  const config = store.get("config");
  const monitor = store.get("monitor");
  if (!config || !monitor) return;
  const resources = monitor.resources;
  const models = resources.models || {};
  const modelDescription = models.stale
    ? t(
        `目录来自${models.cache_source || "磁盘"}快取，等待后台刷新。`,
        "guide.models.cached",
        models.cache_source || "磁盘",
      )
    : t("上游目录已完成首次刷新且有可暴露模型。", "guide.models.ready");
  const checks = [
    [
      t("配置本地 Key", "guide.step.serverkey"),
      t("客户端使用 Server Key 访问 Gateway。", "guide.step.serverkey.desc"),
      (config.server_keys || []).length > 0,
    ],
    [
      t("选择上游通道", "guide.step.upstream"),
      t("至少有 Zen / Go Key，或启用匿名通道。", "guide.step.upstream.desc"),
      (config.zen_keys || []).length + (config.go_keys || []).length > 0 || config.anonymous,
    ],
    [
      t("检查 Proxy", "guide.step.proxy"),
      t("至少一个代理节点健康，或 WARP / mihomo 隧道正在承载免费流量。", "guide.step.proxy.desc"),
      (resources.warp?.active || 0) > 0 ||
        (resources.mihomo?.request_pool || 0) > 0 ||
        (resources.proxies || []).some((proxy) => proxy.healthy),
    ],
    [
      t("等待模型目录", "guide.step.models"),
      modelDescription,
      models.exposed > 0 && !!models.updated_at,
    ],
  ];
  const card = $("#overview-checklist");
  const ready = checks.every(([, , done]) => done);
  card.classList.toggle("hidden", ready);
  if (ready) return;
  const host = $("#guide-steps");
  host.replaceChildren();
  checks.forEach(([title, description, done]) => {
    host.append(
      el("article", { class: "guide-step" }, [
        el("h3", { text: title }),
        el("p", { text: description }),
        el("div", {
          class: `step-state ${done ? "ok" : "warn"}`,
          text: done ? t("✓ 已就绪", "guide.done") : t("○ 待处理", "guide.todo"),
        }),
      ]),
    );
  });
}

// WARP exits. Rendered before the summary panels because while the pool is
// rebuilding it is the only view that answers "is there a route right now?".
function renderTunnels(mihomo) {
  const warpSection = $("#warp-egress-section");
  if (warpSection) warpSection.classList.toggle("hidden", !mihomo);
  const warp = $("#warp-egress-table");
  const summary = $("#warp-pool-summary");
  if (!warp) return;
  warp.replaceChildren();
  if (!mihomo) {
    if (summary) summary.textContent = "";
    return;
  }
  // The pool is 3x the tunnel setting: one request slot per tunnel plus two
  // standby slots holding a warm device for it. Listing only the request slots
  // made the table look like the whole pool and hid the warm devices that make a
  // rate-limited slot recover in about a second, so both roles are shown.
  const pool = (mihomo.pool && mihomo.pool.length ? mihomo.pool : mihomo.egress) || [];
  const index = (provider) => {
    const match = /(\d+)$/.exec(provider || "");
    return match ? Number(match[1]) : 0;
  };
  const usable = (tunnel) =>
    tunnel.status ? tunnel.status === "ready" : !!tunnel.ip && !tunnel.error && !tunnel.blocked;
  const sorted = pool.slice().sort((a, b) => {
    if (!!a.standby !== !!b.standby) return a.standby ? 1 : -1;
    if (usable(a) !== usable(b)) return usable(a) ? -1 : 1;
    return index(a.provider) - index(b.provider);
  });
  const statusWord = (tunnel) => {
    switch (tunnel.status) {
      case "ready":
        return { cls: "ok", text: t("可用", "overview.warp.live") };
      case "rate_limited":
        return { cls: "bad", text: t("限流中", "overview.warp.limited") };
      case "dead":
        return { cls: "bad", text: t("不可用", "overview.warp.unavailable") };
      case "probing":
        return { cls: "warn", text: t("探测中", "overview.warp.probing") };
      case "creating":
        return { cls: "warn", text: t("创建中", "overview.warp.creating") };
      default:
        return null;
    }
  };
  const request = sorted.filter((tunnel) => !tunnel.standby);
  const standby = sorted.filter((tunnel) => tunnel.standby);
  const want = Number(mihomo.request_want) || 0;
  const missing = Math.max(0, want - request.length);
  if (summary) {
    const base = t(
      `请求池 ${request.filter(usable).length}/${want || request.length} 可用 · 备用池 ${standby.filter(usable).length}/${standby.length} 就绪`,
      "overview.warp.summary",
      request.filter(usable).length,
      want || request.length,
      standby.filter(usable).length,
      standby.length,
    );
    summary.textContent = missing
      ? `${base} · ${t(`缺位 ${missing}（等备用池）`, "overview.warp.starved", missing)}`
      : base;
  }
  // The 429 verdict table, next to the pool it explains: a pool that keeps
  // rebuilding is usually the upstream limiting addresses, and the counts are
  // what tells the two apart.
  const exits = $("#warp-exit-summary");
  if (exits) {
    const verdicts = mihomo.exit_pool || {};
    const limit = Number(verdicts.limit) || 5;
    exits.textContent = t(
      `出口 IP 池：${verdicts.addresses || 0} 个地址（可用 ${verdicts.active || 0} · 已限流 ${verdicts.retired || 0}）· /64 段 ${verdicts.prefixes || 0}（已封锁 ${verdicts.condemned || 0}）· 每段需 ${limit} 个不同 IP 命中 429 才封锁，累计打击 ${verdicts.strikes || 0} 次`,
      "overview.warp.exitPool",
      verdicts.addresses || 0,
      verdicts.active || 0,
      verdicts.retired || 0,
      verdicts.prefixes || 0,
      verdicts.condemned || 0,
      limit,
      verdicts.strikes || 0,
    );
    exits.classList.toggle("hidden", !verdicts.addresses && !verdicts.prefixes);
  }
  sorted.forEach((tunnel) => {
    const address = tunnel.ip || t("等待探测", "state.pending");
    const word = statusWord(tunnel);
    const verdict =
      word ||
      (tunnel.blocked
        ? {
            cls: "bad",
            text: t("限流中", "overview.warp.limited"),
            title: `${t("已淘汰", "overview.warp.retired")} · ${tunnel.blocked}`,
          }
        : tunnel.error
          ? { cls: "bad", text: t("不可用", "overview.warp.unavailable"), title: tunnel.error }
          : tunnel.ip
            ? { cls: "ok", text: t("可用", "overview.warp.live") }
            : { cls: "warn", text: t("创建中", "overview.warp.creating") });
    const note = tunnel.rebuilding
      ? t("销毁中", "overview.warp.tearing")
      : tunnel.blocked
        ? tunnel.limit_strikes
          ? t(`已命中${tunnel.limit_strikes}次429`, "overview.warp.strike", tunnel.limit_strikes)
          : t("已命中2次429", "overview.warp.struck")
        : tunnel.standby && usable(tunnel)
          ? t("备用待命", "overview.warp.standbyWarm")
          : "";
    const state = el("td", { class: `status ${verdict.cls}`, title: verdict.title || "" }, [
      el("div", { text: verdict.text }),
      note ? el("div", { class: "muted", text: note }) : null,
    ]);
    const role = tunnel.standby
      ? t("备用池", "overview.warp.poolStandby")
      : t("请求池", "overview.warp.poolRequest");
    warp.append(
      el("tr", {}, [
        el("td", {}, [
          el("div", { text: `${tunnel.provider} → ${tunnel.listener}` }),
          el("div", { class: "muted", text: role }),
        ]),
        el("td", { class: tunnel.front ? "mono" : "", text: tunnel.front || "-" }),
        el("td", { class: `status ${tunnel.ip ? "ok" : "warn"}` }, [
          el("div", { class: "mono", text: address }),
        ]),
        el("td", { text: tunnel.colo || "-" }),
        el("td", { text: tunnel.latency_ms ? `${tunnel.latency_ms} ms` : "-" }),
        state,
      ]),
    );
  });
  for (let i = 0; i < missing; i++) {
    warp.append(
      el("tr", {}, [
        el("td", { class: "muted", text: t("缺位", "overview.warp.slotMissing") }),
        el("td", { text: "-" }),
        el("td", { text: "-" }),
        el("td", { text: "-" }),
        el("td", { text: "-" }),
        el("td", { class: "status warn", text: t("等备用池补位", "overview.warp.slotWaiting") }),
      ]),
    );
  }
  if (!warp.children.length) emptyRow(warp, 6);
}

function renderResources(resources) {
  const mihomoMode =
    !!resources.mihomo &&
    ((resources.mihomo.request_want || 0) > 0 || (resources.mihomo.egress || []).length > 0);
  const title = $("#overview-proxy-title");
  const caption = $("#overview-proxy-caption");
  if (mihomoMode) {
    title.textContent = t("mihomo 隧道节点", "overview.mihomo.title");
    caption.textContent = t(
      "这些 socks5h 地址是 mihomo 的本地监听器；配置里的 Proxy 列表在 mihomo 模式下不生效。",
      "overview.mihomo.caption",
    );
  } else {
    title.textContent = t("Proxy 节点", "overview.proxy.title");
    caption.textContent = t("这些是配置的代理节点。", "overview.proxy.caption");
  }
  const proxies = $("#proxy-table");
  proxies.replaceChildren();
  (resources.proxies || []).forEach((proxy) => {
    proxies.append(
      el("tr", {}, [
        el("td", { text: proxy.address }),
        el("td", {
          class: `status ${proxy.healthy ? "ok" : "bad"}`,
          text: proxy.healthy ? t("正常", "state.healthy") : t("不可用", "state.unavailable"),
        }),
        el("td", {
          text: `Z ${proxy.zen_keys} · G ${proxy.go_keys} · A ${
            proxy.anonymous ? t("开", "common.on") : t("关", "common.off")
          }`,
        }),
      ]),
    );
  });
  const warp = resources.warp;
  if (warp?.enabled) {
    // WARP is not a proxy: show it beside them so the egress that carries
    // free-model traffic is visible without pretending it is a bound node.
    proxies.append(
      el("tr", {}, [
        el("td", { text: `WARP · ${warp.stack}` }),
        el("td", {
          class: `status ${warp.active > 0 ? "ok" : "bad"}`,
          text: warp.active > 0 ? t("正常", "state.healthy") : t("不可用", "state.unavailable"),
        }),
        el("td", {
          text: `${warp.active}/${warp.size} · ${(warp.egress || []).join(", ") || "-"}`,
        }),
      ]),
    );
  }
  if (!proxies.children.length) emptyRow(proxies, 3);
  const keys = $("#key-table");
  keys.replaceChildren();
  if (resources.anonymous) {
    keys.append(
      el("tr", {}, [
        el("td", { text: "anonymous" }),
        el("td", { text: "zen" }),
        el("td", { class: "status ok", text: t("已启用", "state.enabled") }),
      ]),
    );
  }
  (resources.keys || []).forEach((key) => {
    keys.append(
      el("tr", {}, [
        el("td", { text: key.id }),
        el("td", { text: key.tier }),
        el("td", {
          class: `status ${key.cooldown_until ? "warn" : "ok"}`,
          text: key.cooldown_until ? t("冷却中", "state.cooling") : t("可用", "state.available"),
        }),
      ]),
    );
  });
  if (!keys.children.length) emptyRow(keys, 3);
}

function renderBreakdowns(metrics) {
  const host = $("#breakdowns");
  host.replaceChildren();
  [
    [t("端点", "breakdown.endpoint"), metrics.endpoints],
    [t("状态码", "breakdown.status"), metrics.statuses],
    [t("模型", "breakdown.model"), metrics.models],
    ["Tier", metrics.tiers],
  ].forEach(([title, data]) => {
    const body = el("tbody");
    Object.entries(data || {})
      .sort((a, b) => b[1] - a[1])
      .slice(0, 10)
      .forEach(([key, value]) => {
        body.append(el("tr", {}, [el("td", { text: key }), el("td", { class: "num", text: value })]));
      });
    if (!body.children.length) emptyRow(body, 2, t("暂无请求", "breakdown.empty"));
    host.append(
      el("div", { class: "breakdown" }, [
        el("h3", { text: title }),
        el("div", { class: "table-wrap" }, [el("table", { class: "table" }, [body])]),
      ]),
    );
  });
}

function renderSummary(monitor) {
  const metrics = monitor.metrics;
  $("#m-total").textContent = formatNumber(metrics.last_hour.total);
  $("#m-rate").textContent = `${((metrics.last_hour.success_rate || 0) * 100).toFixed(1)}%`;
  $("#m-p95").textContent = `${metrics.last_hour.p95_ms || 0} ms`;
  $("#m-active").textContent = `${metrics.active_requests || 0} / ${metrics.active_streams || 0}`;
  renderResources(monitor.resources);
  renderBreakdowns(metrics);
}

function renderTrend(metrics) {
  const trend = $("#usage-trend");
  const series = metrics?.series || [];
  const maximum = Math.max(1, ...series.map((point) => point.total_tokens || 0));
  trend.replaceChildren();
  series.forEach((point) => {
    const bar = el("div", { class: "trend-bar" });
    bar.style.height = `${Math.max(2, Math.round(((point.total_tokens || 0) / maximum) * 100))}%`;
    bar.title = `${timeOnly(point.minute)} · input ${formatNumber(point.input_tokens)} · output ${formatNumber(point.output_tokens)} · total ${formatNumber(point.total_tokens)}`;
    trend.append(bar);
  });
  $("#usage-trend-meta").textContent = series.length
    ? t(
        `峰值 ${formatNumber(maximum)} tokens / 分钟 · 近 ${series.length} 分钟`,
        "usage.trend.peak",
        formatNumber(maximum),
        series.length,
      )
    : t("尚无趋势数据", "usage.trend.empty");
}

function renderUsageModels(usage) {
  const host = $("#usage-models");
  host.replaceChildren();
  Object.entries(usage.models || {})
    .sort((a, b) => (b[1].total_tokens || 0) - (a[1].total_tokens || 0))
    .slice(0, 15)
    .forEach(([model, value]) => {
      host.append(
        el("tr", {}, [
          el("td", { class: "mono", text: model }),
          el("td", { class: "num", text: formatNumber(value.input_tokens) }),
          el("td", { class: "num", text: formatNumber(value.output_tokens) }),
          el("td", { class: "num", text: formatNumber(value.total_tokens) }),
        ]),
      );
    });
  if (!host.children.length) emptyRow(host, 4, t("尚无 Token 用量", "usage.empty.models"));
}

function renderTiers(usage) {
  const host = $("#usage-tiers");
  const entries = Object.entries(usage.tiers || {}).sort(
    (a, b) => (b[1].total_tokens || 0) - (a[1].total_tokens || 0),
  );
  const total = Math.max(1, ...entries.map(([, value]) => value.total_tokens || 0));
  host.replaceChildren();
  entries.forEach(([tier, value]) => {
    const fill = el("div", { class: "tier-fill" });
    fill.style.width = `${Math.round(((value.total_tokens || 0) / total) * 100)}%`;
    host.append(
      el("div", { class: "tier-row" }, [
        el("strong", { text: tier }),
        el("div", { class: "tier-track" }, [fill]),
        el("span", { class: "tier-value", text: formatNumber(value.total_tokens) }),
      ]),
    );
  });
  if (!entries.length) host.append(el("div", { class: "empty", text: t("尚无 Tier 用量", "usage.empty.tiers") }));
}

function renderUsage(monitor) {
  const usage = monitor.usage?.last_hour || {};
  const tokens = usage.tokens || {};
  $("#u-coverage").textContent = `${((usage.coverage || 0) * 100).toFixed(1)}%`;
  $("#u-total").textContent = formatNumber(tokens.total_tokens);
  $("#u-cached").textContent = formatNumber(tokens.cached_tokens);
  $("#u-reasoning").textContent = formatNumber(tokens.reasoning_tokens);
  renderTrend(monitor.metrics);
  renderUsageModels(usage);
  renderTiers(usage);
}

function render() {
  const monitor = store.get("monitor");
  // Tunnels first, and from whatever the latest payload holds: a half-populated
  // monitor still has a usable pool table, and that table is what an operator
  // opens this page for while the gateway is struggling.
  renderTunnels(monitor && monitor.resources ? monitor.resources.mihomo : undefined);
  renderChecklist();
  if (!monitor) return;
  renderSummary(monitor);
  renderUsage(monitor);
}

export default {
  id: "overview",
  title: "概览",
  sub: "运行指标、Token 用量与资源状态。",
  init() {
    bindTabs($("#page-overview"));
    store.on("monitor", render);
    store.on("config", renderChecklist);
    onChange(render);
  },
  show: render,
};
