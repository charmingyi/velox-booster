const state = {
  status: null,
  nodes: [],
  profiles: [],
  settings: null,
  updateInfo: null,
  activeTab: "dashboard",
  flowTimer: null,
};

const TAB_META = {
  dashboard: ["加速总控台", "基于 WinTUN + sing-box 的低开销四层混合分流游戏加速引擎"],
  nodes: ["自备节点管理", "支持 VLESS / VMess / Trojan / Shadowsocks / Hysteria2 / TUIC / SOCKS5 导入"],
  lab: ["NAT 与全链路测速实验室", "RFC 3489/5780 STUN UDP NAT 类型检测 + 本地→节点→游戏服全链路延迟拆解"],
  splittunnel: ["游戏分流工作室", "四层混合分流架构 · Netch/SSTap 规则导入 · 实时分流命中模拟器"],
  flows: ["实时连接流监控", "实时查看每个游戏与系统进程命中的分流规则与出口流向"],
  settings: ["内核与网络设置", "WinTUN MTU、Full-Cone NAT、分流 DNS 与 STUN 服务器配置"],
};

const SPLIT_MODE_LABELS = {
  hybrid: "混合智能模式",
  process: "纯进程模式",
  cidr: "IP 段规则模式",
  global: "全局 TUN 模式",
};

async function api(path, opts = {}) {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    ...opts,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `HTTP ${res.status}`);
  }
  return data;
}

function toast(msg, type = "ok") {
  const el = document.createElement("div");
  el.className = `toast ${type === "err" ? "toast-err" : "toast-ok"}`;
  el.textContent = msg;
  document.getElementById("toastContainer").appendChild(el);
  setTimeout(() => el.remove(), 4200);
}

function esc(s) {
  return String(s ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function fmtBytes(b) {
  const n = Number(b || 0);
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(2)} MB`;
}

function fmtUptime(sec) {
  const s = Number(sec || 0);
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const r = s % 60;
  return `${String(h).padStart(2, "0")}:${String(m).padStart(2, "0")}:${String(r).padStart(2, "0")}`;
}

function switchTab(tab) {
  state.activeTab = tab;
  document.querySelectorAll(".nav-item").forEach((b) => {
    b.classList.toggle("active", b.dataset.tab === tab);
  });
  document.querySelectorAll(".tab-panel").forEach((p) => {
    p.classList.toggle("active", p.id === `tab-${tab}`);
  });
  const [title, sub] = TAB_META[tab] || ["Velox", ""];
  document.getElementById("pageTitle").textContent = title;
  document.getElementById("pageSubtitle").textContent = sub;

  if (tab === "flows") {
    refreshFlows();
  }
}

async function loadAll() {
  try {
    const [status, nodesRes, profilesRes, settings, logsRes] = await Promise.all([
      api("/api/status"),
      api("/api/nodes"),
      api("/api/profiles"),
      api("/api/settings"),
      api("/api/core/logs"),
    ]);
    state.status = status;
    state.nodes = nodesRes.nodes || [];
    state.profiles = profilesRes.profiles || [];
    state.settings = settings;

    renderStatus();
    renderSelects();
    renderNodesTable();
    renderProfileEditor();
    renderSettings();
    renderLogs(logsRes.logs || []);
  } catch (e) {
    toast("加载状态失败: " + e.message, "err");
  }
}

function renderStatus() {
  const st = state.status;
  if (!st) return;

  const chip = document.getElementById("topStatusChip");
  const chipText = document.getElementById("topStatusText");
  const orb = document.getElementById("btnToggleBoost");

  if (st.running) {
    chip.innerHTML = `<span class="dot dot-ok"></span><span>加速中 · ${esc(st.active_profile_name)}</span>`;
    orb.classList.add("active");
    document.getElementById("boostOrbIcon").textContent = "■";
    document.getElementById("boostOrbLabel").textContent = "停止加速";
    document.getElementById("boostOrbSub").textContent = `${st.active_node_name}`;
    document.getElementById("kpiUptime").textContent = fmtUptime(st.uptime_sec);
  } else {
    chip.innerHTML = `<span class="dot dot-muted"></span><span>未加速</span>`;
    if (chipText) chipText.textContent = "未加速";
    orb.classList.remove("active");
    document.getElementById("boostOrbIcon").textContent = "▶";
    document.getElementById("boostOrbLabel").textContent = "启动加速";
    document.getElementById("boostOrbSub").textContent = "WinTUN 混合分流";
    document.getElementById("kpiUptime").textContent = "待机";
  }

  document.getElementById("kpiCoreVer").textContent = st.core_installed
    ? st.core_version || "sing-box 已安装"
    : "未安装 sing-box 内核";

  if (st.app_version) {
    document.getElementById("sidebarVersionText").textContent = `WinTUN · 自备节点加速器 ${st.app_version}`;
    const curVerEl = document.getElementById("curAppVerLabel");
    if (curVerEl) curVerEl.textContent = st.app_version;
  }

  // Sidebar pills
  const corePill = document.getElementById("sidebarCorePill");
  corePill.innerHTML = st.core_installed
    ? `<span class="dot dot-ok"></span><span>sing-box 已就绪</span>`
    : `<span class="dot dot-warn"></span><span>缺少 sing-box 核心</span>`;

  const adminPill = document.getElementById("sidebarAdminPill");
  adminPill.innerHTML = st.is_admin
    ? `<span class="dot dot-ok"></span><span>管理员权限 (${esc(st.os)})</span>`
    : `<span class="dot dot-warn"></span><span>普通权限 (${esc(st.os)})</span>`;

  document.getElementById("coreMissingBanner").classList.toggle("hidden", st.core_installed);
  document.getElementById("adminWarnBanner").classList.toggle("hidden", st.is_admin || st.os !== "windows");
  document.getElementById("navNodeCount").textContent = state.nodes.length;
}

function renderSelects() {
  const selProfile = state.settings?.selected_profile_id || state.profiles[0]?.id || "";
  const selNode = state.settings?.selected_node_id || state.nodes[0]?.id || "";

  const profileOpts = state.profiles
    .map((p) => `<option value="${esc(p.id)}">${esc(p.icon || "🎮")} ${esc(p.name)} [${SPLIT_MODE_LABELS[p.split_mode] || p.split_mode}]</option>`)
    .join("");

  ["dashProfileSelect", "labProfileSelect", "stProfileSelect"].forEach((id) => {
    const el = document.getElementById(id);
    const prev = el.value || selProfile;
    el.innerHTML = profileOpts;
    if (state.profiles.some((p) => p.id === prev)) el.value = prev;
  });

  const nodeOpts =
    state.nodes.length === 0
      ? `<option value="">尚未导入自备节点 (请先在「自备节点」导入)</option>`
      : state.nodes
          .map(
            (n) =>
              `<option value="${esc(n.id)}">[${esc(n.protocol.toUpperCase())}] ${esc(n.name)} (${esc(n.server)}:${n.port})</option>`
          )
          .join("");

  const labNodeOpts =
    `<option value="">仅测试本地直连 (不使用节点)</option>` +
    state.nodes
      .map(
        (n) =>
          `<option value="${esc(n.id)}">[${esc(n.protocol.toUpperCase())}] ${esc(n.name)} (${esc(n.server)}:${n.port})</option>`
      )
      .join("");

  const dashNode = document.getElementById("dashNodeSelect");
  const prevDashNode = dashNode.value || selNode;
  dashNode.innerHTML = nodeOpts;
  if (state.nodes.some((n) => n.id === prevDashNode)) dashNode.value = prevDashNode;

  const labNode = document.getElementById("labNodeSelect");
  const prevLabNode = labNode.value || selNode;
  labNode.innerHTML = labNodeOpts;
  if (state.nodes.some((n) => n.id === prevLabNode)) labNode.value = prevLabNode;

  updateDashboardSelectionSummary();
}

function updateDashboardSelectionSummary() {
  const pid = document.getElementById("dashProfileSelect").value;
  const nid = document.getElementById("dashNodeSelect").value;
  const profile = state.profiles.find((p) => p.id === pid);
  const node = state.nodes.find((n) => n.id === nid);

  if (profile) {
    document.getElementById("kpiSplitMode").textContent = SPLIT_MODE_LABELS[profile.split_mode] || profile.split_mode;
    document.getElementById("kpiSplitDetail").textContent = `${(profile.process_names || []).length} 进程 · ${(profile.game_cidrs || []).length} CIDR · ${profile.bypass_download_cdn ? "防下载偷跑开" : "CDN代理"}`;
    document.getElementById("dashProfileMeta").innerHTML =
      `<strong>${esc(profile.name)}</strong>：${esc(profile.notes || "自定义游戏分流配置")} ` +
      `<span class="tag tag-cyan" style="margin-left:6px">${SPLIT_MODE_LABELS[profile.split_mode] || profile.split_mode}</span>`;
  }

  if (node) {
    document.getElementById("kpiNodeLatency").textContent = node.last_latency_ms ? `${node.last_latency_ms} ms` : "-- ms";
    document.getElementById("kpiNodeProto").textContent = `${node.protocol.toUpperCase()} · ${node.server}:${node.port}`;
    document.getElementById("kpiNodeNAT").textContent = node.last_nat_type || "未检测";
  } else {
    document.getElementById("kpiNodeLatency").textContent = "-- ms";
    document.getElementById("kpiNodeProto").textContent = "未选择节点";
    document.getElementById("kpiNodeNAT").textContent = "未检测";
  }
}

function renderNodesTable() {
  const tbody = document.getElementById("nodesTableBody");
  document.getElementById("nodesTotalLabel").textContent = state.nodes.length;
  if (state.nodes.length === 0) {
    tbody.innerHTML = `<tr><td colspan="6" class="empty-cell">暂无节点，请在上方粘贴自备节点 URI 或手动添加</td></tr>`;
    return;
  }

  tbody.innerHTML = state.nodes
    .map((n) => {
      const natClass = n.last_nat_type?.includes("NAT1") || n.last_nat_type?.includes("Open")
        ? "tag-emerald"
        : n.last_nat_type?.includes("Symmetric") || n.last_nat_type?.includes("Blocked")
        ? "tag-rose"
        : "";
      const relayNode = n.detour_node_id ? state.nodes.find((x) => x.id === n.detour_node_id) : null;
      const extraBadges = [
        n.udp_over_tcp ? `<span class="tag tag-emerald" style="margin-left:4px">UoT v${n.udp_over_tcp_version === 1 ? 1 : 2}</span>` : "",
        n.udp_fragment ? `<span class="tag" style="margin-left:4px">UDP分片</span>` : "",
        relayNode ? `<span class="tag tag-amber" style="margin-left:4px">前置中转: ${esc(relayNode.name)}</span>` : "",
      ].join("");
      return `
        <tr>
          <td><strong>${esc(n.name)}</strong>${extraBadges}<div class="muted-label">${esc(n.group || "默认分组")}</div></td>
          <td><span class="tag tag-cyan">${esc(n.protocol.toUpperCase())}</span></td>
          <td class="mono">${esc(n.server)}:${n.port}</td>
          <td class="mono">${n.last_latency_ms ? `${n.last_latency_ms} ms` : "--"}</td>
          <td>${n.last_nat_type ? `<span class="tag ${natClass}">${esc(n.last_nat_type)}</span>` : '<span class="muted-label">未测</span>'}</td>
          <td>
            <div class="mini-btns">
              <button class="btn btn-ghost btn-xs" onclick="openNodeUDPOptions('${esc(n.id)}')">TCP转UDP / 中转</button>
              <button class="btn btn-secondary btn-xs" onclick="quickProbeNode('${esc(n.id)}')">测 NAT & 延迟</button>
              <button class="btn btn-ghost btn-xs" onclick="selectNodeForDash('${esc(n.id)}')">选用</button>
              <button class="btn btn-danger-ghost btn-xs" onclick="deleteNode('${esc(n.id)}')">删除</button>
            </div>
          </td>
        </tr>
      `;
    })
    .join("");
}

window.selectNodeForDash = (id) => {
  document.getElementById("dashNodeSelect").value = id;
  document.getElementById("labNodeSelect").value = id;
  updateDashboardSelectionSummary();
  switchTab("dashboard");
  toast("已切换为当前加速节点");
};

window.quickProbeNode = (id) => {
  document.getElementById("labNodeSelect").value = id;
  switchTab("lab");
  runNATTest("proxy");
};

window.deleteNode = async (id) => {
  try {
    await api(`/api/nodes/${id}`, { method: "DELETE" });
    toast("节点已删除");
    await loadAll();
  } catch (e) {
    toast(e.message, "err");
  }
};

window.openNodeUDPOptions = (id) => {
  const n = state.nodes.find((x) => x.id === id);
  if (!n) {
    toast("请先选择一个节点", "err");
    return;
  }
  const otherNodes = state.nodes.filter((x) => x.id !== id);
  const relayOpts =
    `<option value="">不使用前置中转（直连该节点）</option>` +
    otherNodes
      .map(
        (x) =>
          `<option value="${esc(x.id)}" ${n.detour_node_id === x.id ? "selected" : ""}>[${esc(x.protocol.toUpperCase())}] ${esc(x.name)} (${esc(x.server)}:${x.port})</option>`
      )
      .join("");

  const isSS = n.protocol === "shadowsocks";
  openModal(
    `TCP 转 UDP 与链式中转设置 · ${n.name}`,
    `
      <div class="hero-meta" style="margin-top:0;margin-bottom:14px">
        <strong>如何用低延迟 TCP 节点跑出 Full-Cone UDP？</strong><br/>
        • <strong>方案 1（Shadowsocks UoT）</strong>：若本节点服务端运行 sing-box / 支持 UoT，开启下方 <code>UDP over TCP</code> 即可直接通过 TCP 隧道封装 UDP（零额外中转跳数）。<br/>
        • <strong>方案 2（通用链式中转，100% 兼容）</strong>：给一个<strong>支持 UDP 的落地节点</strong>（推荐 <code>VLESS</code> / <code>Trojan</code> / <code>VMess</code>）选择你的<strong>低延迟节点（如 HKT LQV6）作为「前置中转」</strong>——本机到前置全程走 TCP，落地负责发出原生 Full-Cone UDP，彻底绕开本地 UDP 丢包！
      </div>

      ${isSS ? `
      <div class="field">
        <label class="checkbox-inline">
          <input type="checkbox" id="optUoT" ${n.udp_over_tcp ? "checked" : ""} />
          <strong>启用 Shadowsocks UDP over TCP (UoT)</strong>（将 UDP 封装进 TCP 隧道，需服务端支持）
        </label>
      </div>
      <div class="field">
        <label>UoT 协议版本</label>
        <select id="optUoTVer">
          <option value="2" ${n.udp_over_tcp_version !== 1 ? "selected" : ""}>Version 2（推荐，完整 Full-Cone / sing-box 默认）</option>
          <option value="1" ${n.udp_over_tcp_version === 1 ? "selected" : ""}>Version 1（兼容旧版 UoT 服务端）</option>
        </select>
      </div>` : ""}

      <div class="field">
        <label class="checkbox-inline">
          <input type="checkbox" id="optUDPFrag" ${n.udp_fragment ? "checked" : ""} />
          启用出站 UDP 分片 (<code>udp_fragment</code>，部分特殊网卡/MTU 环境可尝试开启)
        </label>
      </div>

      <div class="field" style="margin-top:12px">
        <label>前置中转节点 (<code>detour</code> · 链式加速)</label>
        <select id="optDetour">${relayOpts}</select>
        <div class="muted-label" style="margin-top:4px">提示：要“用 A 的低延迟 TCP 转发 B 的 UDP”，请编辑 <strong>B（落地节点，如 VLESS/Trojan/VMess）</strong>，并在这里把前置中转设为 <strong>A（如 HKT LQV6）</strong>！</div>
      </div>

      <div class="card-footer-actions">
        <button class="btn btn-primary" id="btnSaveNodeOpts">保存并立即测 NAT</button>
        <button class="btn btn-ghost" id="btnSaveNodeOptsOnly">仅保存</button>
      </div>
    `
  );

  const saveOpts = async (andProbe) => {
    const payload = {
      udp_fragment: document.getElementById("optUDPFrag").checked,
      detour_node_id: document.getElementById("optDetour").value,
    };
    if (isSS) {
      payload.udp_over_tcp = document.getElementById("optUoT").checked;
      payload.udp_over_tcp_version = parseInt(document.getElementById("optUoTVer").value, 10) || 2;
    }
    try {
      await api(`/api/nodes/${id}`, { method: "PUT", body: JSON.stringify(payload) });
      toast("节点 TCP转UDP / 链式中转设置已保存");
      closeModal();
      await loadAll();
      if (andProbe) {
        document.getElementById("labNodeSelect").value = id;
        switchTab("lab");
        runNATTest("proxy");
      }
    } catch (e) {
      toast("保存失败: " + e.message, "err");
    }
  };
  document.getElementById("btnSaveNodeOpts").onclick = () => saveOpts(true);
  document.getElementById("btnSaveNodeOptsOnly").onclick = () => saveOpts(false);
};

function renderLogs(logs) {
  const box = document.getElementById("coreLogsBox");
  box.textContent = logs.length ? logs.join("\n") : "等待启动游戏加速引擎...";
  box.scrollTop = box.scrollHeight;
}

// --- NAT TYPE TESTER ---
async function runNATTest(mode) {
  const nodeId = document.getElementById("labNodeSelect").value;
  const stun = document.getElementById("labStunInput").value.trim();
  if (mode === "proxy" && !nodeId) {
    toast("请先选择一个已导入的自备节点", "err");
    return;
  }

  const cardId = mode === "proxy" ? "natProxyCard" : "natDirectCard";
  const card = document.getElementById(cardId);
  card.innerHTML = `
    <div class="nat-card-head">
      <span class="tag ${mode === "proxy" ? "tag-cyan" : ""}">${mode === "proxy" ? "经自备节点代理 (Proxy UDP)" : "本地宽带直连 (Direct)"}</span>
      <span class="nat-grade grade-none">...</span>
    </div>
    <div class="nat-title">正在执行 RFC 3489 STUN 四步探测...</div>
    <div class="nat-meta">正在发送 Binding Request / Change-IP / Change-Port 数据包，预计 2~6 秒</div>
  `;

  try {
    const res = await api("/api/probe/nat", {
      method: "POST",
      body: JSON.stringify({ mode, node_id: nodeId, stun_server: stun }),
    });
    renderNATCard(card, res);
    if (mode === "proxy") {
      await loadAll();
    }
  } catch (e) {
    card.innerHTML = `
      <div class="nat-card-head">
        <span class="tag tag-rose">测试失败</span>
        <span class="nat-grade grade-F">!</span>
      </div>
      <div class="nat-title">${esc(e.message)}</div>
    `;
    toast("NAT 测试失败: " + e.message, "err");
  }
}

function renderNATCard(card, r) {
  const grade = r.nat_grade || "B";
  const stepsHtml = (r.steps || [])
    .map(
      (s) =>
        `<div class="${s.success ? "stun-step-ok" : "stun-step-fail"}">${s.success ? "✓" : "✕"} ${esc(s.step)} [${esc(s.target)}] ${s.latency_ms ? s.latency_ms + "ms " : ""}- ${esc(s.detail)}</div>`
    )
    .join("");

  const coreLogsHtml = (r.core_logs || []).length
    ? `<details style="margin-top:10px"><summary class="muted-label" style="cursor:pointer">查看底层 sing-box 探测日志 (${r.core_logs.length} 条)</summary><pre class="console-box" style="margin-top:6px;max-height:150px">${esc(r.core_logs.join("\n"))}</pre></details>`
    : "";

  card.innerHTML = `
    <div class="nat-card-head">
      <span class="tag ${r.mode === "proxy" ? "tag-cyan" : ""}">${r.mode === "proxy" ? `节点: ${esc(r.node_name)}` : "本地宽带直连 (Direct)"}</span>
      <span class="nat-grade grade-${esc(grade)}">${esc(grade)}</span>
    </div>
    <div class="nat-title">${esc(r.nat_type)}</div>
    <div class="nat-meta">${esc(r.gaming_verdict || "")} · 耗时 ${r.duration_ms} ms</div>
    <div class="nat-kv">
      <div class="k">STUN 服务器</div><div class="mono">${esc(r.stun_server || "--")}</div>
      <div class="k">公网出口映射</div><div class="mono">${esc(r.external_addr || "--")}</div>
      <div class="k">映射行为</div><div>${esc(r.mapping_behavior || "--")}</div>
      <div class="k">过滤行为</div><div>${esc(r.filtering_behavior || "--")}</div>
    </div>
    ${r.advice ? `<div class="nat-advice">💡 ${esc(r.advice)}</div>` : ""}
    ${stepsHtml ? `<div class="stun-trace">${stepsHtml}</div>` : ""}
    ${coreLogsHtml}
  `;
}

// --- E2E GAME SERVER LATENCY ---
async function runE2ELatency(customEndpoint = null) {
  const nodeId = document.getElementById("labNodeSelect").value;
  const profileId = document.getElementById("labProfileSelect").value;
  const samples = parseInt(document.getElementById("labSamples").value, 10) || 4;
  const tbody = document.getElementById("latencyTableBody");

  tbody.innerHTML = `<tr><td colspan="5" class="empty-cell">正在并发探测直连基准与「本地 → 节点 → 游戏服」全链路延迟，请稍候...</td></tr>`;

  try {
    const data = await api("/api/probe/latency", {
      method: "POST",
      body: JSON.stringify({
        node_id: nodeId,
        profile_id: profileId,
        custom_endpoint: customEndpoint,
        samples,
      }),
    });
    renderLatencyResults(data.results || []);
    if (nodeId) {
      await loadAll();
    }
  } catch (e) {
    tbody.innerHTML = `<tr><td colspan="5" class="empty-cell" style="color:#fda4af">测速失败: ${esc(e.message)}</td></tr>`;
    toast("全链路测速失败: " + e.message, "err");
  }
}

function renderLatencyResults(results) {
  const tbody = document.getElementById("latencyTableBody");
  if (!results.length) {
    tbody.innerHTML = `<tr><td colspan="5" class="empty-cell">无测试端点</td></tr>`;
    return;
  }

  tbody.innerHTML = results
    .map((r) => {
      const ep = r.endpoint;
      const d = r.direct;
      const h1 = r.first_hop_local_to_node;
      const e2e = r.end_to_end_proxy;

      const directHtml = d.available
        ? `<div class="mono"><strong>${d.avg_ms} ms</strong></div><div class="muted-label">抖动 ${d.jitter_ms}ms · 丢包 ${d.loss_pct}%</div>`
        : `<span class="tag tag-rose">直连超时 (${d.loss_pct}% 丢包)</span>`;

      let chainHtml = `<span class="muted-label">未选节点 (仅直连)</span>`;
      let e2eHtml = `<span class="muted-label">--</span>`;
      if (r.node_id) {
        if (e2e.available) {
          const hop1 = h1.available ? h1.avg_ms : 0;
          const hop2 = r.est_second_hop_ms || 0;
          const total = Math.max(hop1 + hop2, 1);
          const p1 = Math.min(100, Math.round((hop1 / total) * 100));
          const p2 = 100 - p1;
          chainHtml = `
            <div class="mono" style="font-size:12px">
              <span style="color:#22d3ee">① ${hop1}ms</span> + <span style="color:#34d399">② ~${hop2}ms</span>
            </div>
            <div class="hop-bar"><div class="hop-seg-1" style="width:${p1}%"></div><div class="hop-seg-2" style="width:${p2}%"></div></div>
          `;
          e2eHtml = `<div class="mono"><strong style="color:#34d399">${e2e.avg_ms} ms</strong></div><div class="muted-label">抖动 ${e2e.jitter_ms}ms · 丢包 ${e2e.loss_pct}%</div>`;
        } else {
          chainHtml = h1.available
            ? `<div class="mono">① 本地→节点 ${h1.avg_ms}ms</div><div class="muted-label">② 节点→游戏服不通</div>`
            : `<span class="tag tag-rose">节点不可达</span>`;
          e2eHtml = `<span class="tag tag-rose">全链路失败</span>`;
        }
      }

      let gainTag = `<span class="tag">${esc(r.verdict)}</span>`;
      if (r.node_id && e2e.available && (!d.available || r.gain_ms > 10)) {
        gainTag = `<span class="tag tag-emerald">${esc(r.verdict)}</span>`;
      } else if (r.node_id && (!e2e.available || r.gain_ms < -15)) {
        gainTag = `<span class="tag tag-rose">${esc(r.verdict)}</span>`;
      } else if (r.node_id && e2e.available) {
        gainTag = `<span class="tag tag-cyan">${esc(r.verdict)}</span>`;
      }

      return `
        <tr>
          <td>
            <strong>${esc(ep.region)}</strong>
            <div class="muted-label mono">${esc(ep.protocol.toUpperCase())} · ${esc(ep.host)}:${ep.port}</div>
          </td>
          <td>${directHtml}</td>
          <td>${chainHtml}</td>
          <td>${e2eHtml}</td>
          <td>${gainTag}</td>
        </tr>
      `;
    })
    .join("");
}

// --- SPLIT-TUNNEL STUDIO ---
function renderProfileEditor() {
  const pid = document.getElementById("stProfileSelect").value;
  const p = state.profiles.find((x) => x.id === pid);
  if (!p) return;

  document.getElementById("pName").value = p.name || "";
  document.getElementById("pSplitMode").value = p.split_mode || "hybrid";
  document.getElementById("pBypassCDN").checked = !!p.bypass_download_cdn;
  document.getElementById("pBypassDomestic").checked = !!p.bypass_domestic;
  document.getElementById("pProcs").value = (p.process_names || []).join("\n");
  document.getElementById("pPathRegex").value = (p.process_path_regex || []).join("\n");
  document.getElementById("pCIDRs").value = (p.game_cidrs || []).join("\n");
  document.getElementById("pDomains").value = (p.game_domains || []).join("\n");
  document.getElementById("pExcludeProcs").value = (p.exclude_processes || []).join("\n");
  document.getElementById("btnDeleteProfile").disabled = !!p.built_in;
}

function linesToArray(id) {
  return document
    .getElementById(id)
    .value.split("\n")
    .map((s) => s.trim())
    .filter(Boolean);
}

async function saveCurrentProfile() {
  const pid = document.getElementById("stProfileSelect").value;
  const orig = state.profiles.find((x) => x.id === pid) || { test_servers: [] };
  const payload = {
    ...orig,
    name: document.getElementById("pName").value.trim(),
    split_mode: document.getElementById("pSplitMode").value,
    bypass_download_cdn: document.getElementById("pBypassCDN").checked,
    bypass_domestic: document.getElementById("pBypassDomestic").checked,
    process_names: linesToArray("pProcs"),
    process_path_regex: linesToArray("pPathRegex"),
    game_cidrs: linesToArray("pCIDRs"),
    game_domains: linesToArray("pDomains"),
    exclude_processes: linesToArray("pExcludeProcs"),
  };
  try {
    await api("/api/profiles", { method: "POST", body: JSON.stringify(payload) });
    toast("游戏分流规则已保存");
    await loadAll();
  } catch (e) {
    toast("保存失败: " + e.message, "err");
  }
}

async function runSplitSimulation() {
  const profileId = document.getElementById("stProfileSelect").value;
  const req = {
    profile_id: profileId,
    process_name: document.getElementById("simProc").value.trim(),
    process_path: document.getElementById("simPath").value.trim(),
    dest_ip: document.getElementById("simIP").value.trim(),
    dest_domain: document.getElementById("simDomain").value.trim(),
    dest_port: parseInt(document.getElementById("simPort").value, 10) || 0,
    protocol: "udp",
  };
  try {
    const r = await api("/api/splittunnel/simulate", {
      method: "POST",
      body: JSON.stringify(req),
    });
    const isProxy = r.action === "PROXY";
    document.getElementById("simResultBox").innerHTML = `
      <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:8px">
        <span class="tag ${isProxy ? "tag-emerald" : "tag-cyan"}" style="font-size:13px;padding:4px 10px">
          ${isProxy ? "🚀 PROXY · 进入加速节点" : "🏠 DIRECT · 本地宽带直连"}
        </span>
        <span class="mono" style="font-size:12px;color:#94a3b8">${esc(r.matched_rule)}</span>
      </div>
      <div style="font-weight:700;margin-bottom:4px">${esc(r.matched_layer)}</div>
      <div style="font-size:12.5px;color:#cbd5e1;margin-bottom:10px">${esc(r.reason)}</div>
      <div class="stun-trace">
        ${(r.evaluated_log || []).map((l) => `<div>› ${esc(l)}</div>`).join("")}
      </div>
    `;
  } catch (e) {
    toast(e.message, "err");
  }
}

async function previewCompiledConfig(nodeId, profileId) {
  try {
    const data = await api("/api/core/preview-config", {
      method: "POST",
      body: JSON.stringify({ node_id: nodeId, profile_id: profileId }),
    });
    openModal(
      "sing-box 编译配置预览 (WinTUN + 混合分流 + Full-Cone + Split-DNS)",
      `<div style="margin-bottom:10px;display:flex;justify-content:flex-end">
        <button class="btn btn-secondary btn-xs" id="btnCopyCfg">复制 JSON</button>
       </div>
       <pre class="console-box" style="max-height:62vh">${esc(data.config_json)}</pre>`
    );
    document.getElementById("btnCopyCfg").onclick = () => {
      navigator.clipboard?.writeText(data.config_json);
      toast("配置 JSON 已复制到剪贴板");
    };
  } catch (e) {
    toast(e.message, "err");
  }
}

// --- LIVE FLOWS ---
async function refreshFlows() {
  try {
    const data = await api("/api/core/connections");
    document.getElementById("flowTotals").textContent =
      `↑ ${fmtBytes(data.uploadTotal)} / ↓ ${fmtBytes(data.downloadTotal)}`;
    const conns = data.connections || [];
    const tbody = document.getElementById("flowsTableBody");
    if (!conns.length) {
      tbody.innerHTML = `<tr><td colspan="6" class="empty-cell">${state.status?.running ? "暂无活跃连接" : "加速引擎未启动，启动加速后此处将实时显示连接分流走向"}</td></tr>`;
      return;
    }
    tbody.innerHTML = conns
      .slice(0, 80)
      .map((c) => {
        const m = c.metadata || {};
        const dest = m.host ? `${m.host}:${m.destinationPort}` : `${m.destinationIP}:${m.destinationPort}`;
        const chain = (c.chains || []).join(" → ") || "--";
        const isProxy = chain.toLowerCase().includes("proxy");
        return `
          <tr>
            <td class="mono">${esc((m.network || "").toUpperCase())}</td>
            <td class="mono">${esc(m.processPath || m.process || "--")}</td>
            <td class="mono">${esc(dest)}</td>
            <td class="muted-label">${esc(c.rule || "--")} ${esc(c.rulePayload || "")}</td>
            <td><span class="tag ${isProxy ? "tag-emerald" : "tag-cyan"}">${esc(chain)}</span></td>
            <td class="mono">${fmtBytes(c.upload)} / ${fmtBytes(c.download)}</td>
          </tr>
        `;
      })
      .join("");
  } catch {
    // ignore when not running
  }
}

// --- SETTINGS ---
function renderSettings() {
  const s = state.settings;
  if (!s) return;
  document.getElementById("setSingBoxPath").value = s.sing_box_path || "";
  document.getElementById("setTunName").value = s.tun_interface_name || "VeloxTun";
  document.getElementById("setTunAddr").value = s.tun_address || "172.19.0.1/30";
  document.getElementById("setTunMTU").value = s.tun_mtu || 1400;
  document.getElementById("setTunStack").value = s.tun_stack || "mixed";
  document.getElementById("setSocksPort").value = s.local_socks_port || 17898;
  document.getElementById("setDirectDNS").value = s.direct_dns || "223.5.5.5";
  document.getElementById("setRemoteDNS").value = s.remote_dns || "https://1.1.1.1/dns-query";
  document.getElementById("setStunServers").value = (s.stun_servers || []).join("\n");
  document.getElementById("setFullCone").checked = !!s.enable_full_cone_udp;
  document.getElementById("setStrictRoute").checked = !!s.strict_route;
}

// --- IN-APP SELF-UPDATE ---
async function checkForUpdate(silent = false) {
  const topBtn = document.getElementById("btnTopCheckUpdate");
  const setBtn = document.getElementById("btnCheckUpdateSettings");
  if (!silent) {
    topBtn.disabled = true;
    setBtn.disabled = true;
    setBtn.textContent = "检查中...";
  }
  try {
    const info = await api("/api/update/check");
    state.updateInfo = info;
    renderUpdateInfo(info);
    if (!silent) {
      if (info.has_update) {
        toast(`发现新版本 ${info.latest_version}！`);
        openUpdateModal(info);
      } else {
        toast(`当前 ${info.current_version} 已是最新版本`);
      }
    }
  } catch (e) {
    if (!silent) {
      toast("检查更新失败: " + e.message, "err");
      document.getElementById("updateStatusBox").innerHTML =
        `当前版本：<strong class="mono">${esc(state.status?.app_version || "--")}</strong> · <span style="color:#fda4af">检查更新失败：${esc(e.message)}（开启加速后会自动走代理通道重试）</span>`;
    }
  } finally {
    topBtn.disabled = false;
    setBtn.disabled = false;
    setBtn.textContent = "检查更新";
  }
}

function renderUpdateInfo(info) {
  const topBtn = document.getElementById("btnTopCheckUpdate");
  const applyBtn = document.getElementById("btnApplyUpdateSettings");
  const box = document.getElementById("updateStatusBox");

  if (info.has_update) {
    topBtn.className = "btn btn-primary btn-sm";
    topBtn.textContent = `⬆ 发现新版本 ${info.latest_version}`;
    applyBtn.classList.remove("hidden");
    const sizeMB = info.asset_size ? ` (${(info.asset_size / 1024 / 1024).toFixed(2)} MB)` : "";
    box.innerHTML = `
      <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:6px">
        <span>当前版本：<strong class="mono">${esc(info.current_version)}</strong></span>
        <span>→</span>
        <span class="tag tag-emerald">最新版本 ${esc(info.latest_version)}${esc(sizeMB)}</span>
        ${info.used_proxy ? '<span class="tag tag-cyan">经代理通道获取</span>' : ""}
      </div>
      <div style="white-space:pre-wrap;font-size:12px;color:#cbd5e1;max-height:140px;overflow-y:auto">${esc(info.release_notes || info.release_name)}</div>
    `;
  } else {
    topBtn.className = "btn btn-ghost btn-sm";
    topBtn.textContent = "检查更新";
    applyBtn.classList.add("hidden");
    box.innerHTML = `当前版本：<strong class="mono">${esc(info.current_version)}</strong> · <span class="tag tag-emerald">已是最新 (${esc(info.latest_version)})</span>`;
  }
}

function openUpdateModal(info) {
  const sizeMB = info.asset_size ? `${(info.asset_size / 1024 / 1024).toFixed(2)} MB` : "";
  openModal(
    `发现新版本 ${info.latest_version}`,
    `
      <div style="display:flex;align-items:center;gap:10px;margin-bottom:12px">
        <span class="tag">${esc(info.current_version)}</span>
        <span>→</span>
        <span class="tag tag-emerald">${esc(info.latest_version)}</span>
        ${sizeMB ? `<span class="muted-label">增量升级包 ${esc(sizeMB)}（保留本地节点与 sing-box 内核）</span>` : ""}
      </div>
      <pre class="console-box" style="max-height:42vh;margin-bottom:14px">${esc(info.release_notes || info.release_name)}</pre>
      <div id="modalUpdateProgress" class="muted-label" style="margin-bottom:10px"></div>
      <div style="display:flex;justify-content:flex-end;gap:10px">
        <a class="btn btn-ghost btn-sm" href="${esc(info.release_url)}" target="_blank" rel="noopener">前往 GitHub 查看</a>
        <button class="btn btn-primary btn-sm" id="btnModalApplyUpdate">立即下载并升级重启</button>
      </div>
    `
  );
  document.getElementById("btnModalApplyUpdate").onclick = (e) => applySelfUpdate(e.target);
}

async function applySelfUpdate(triggerBtn) {
  const oldText = triggerBtn?.textContent || "";
  if (triggerBtn) {
    triggerBtn.disabled = true;
    triggerBtn.textContent = "正在下载并校验 SHA256...";
  }
  const prog = document.getElementById("modalUpdateProgress");
  if (prog) prog.textContent = "正在下载升级包并校验 SHA256，请勿关闭窗口...";

  try {
    const res = await api("/api/update/apply", { method: "POST" });
    if (!res.restarting) {
      toast(res.message || "已是最新版本");
      if (triggerBtn) {
        triggerBtn.disabled = false;
        triggerBtn.textContent = oldText;
      }
      return;
    }

    const msg = `${res.message}${res.sha256_verified ? " (SHA256 校验通过)" : ""}，页面将在新版本就绪后自动刷新...`;
    toast(msg);
    if (prog) prog.textContent = msg;
    document.getElementById("updateStatusBox").textContent = msg;

    // Poll /api/status until the restarted upgraded executable comes back online
    const targetVer = res.new_version;
    const poll = setInterval(async () => {
      try {
        const st = await api("/api/status");
        if (st && st.app_version) {
          clearInterval(poll);
          toast(`升级成功！当前已运行 ${st.app_version || targetVer}`);
          setTimeout(() => window.location.reload(), 600);
        }
      } catch {
        // Expected while old process exits and new exe starts up
      }
    }, 1200);
  } catch (e) {
    toast("升级失败: " + e.message, "err");
    if (prog) prog.textContent = "升级失败: " + e.message;
    if (triggerBtn) {
      triggerBtn.disabled = false;
      triggerBtn.textContent = oldText;
    }
  }
}

// --- MODAL HELPERS ---
function openModal(title, html) {
  document.getElementById("modalTitle").textContent = title;
  document.getElementById("modalBody").innerHTML = html;
  document.getElementById("modalBackdrop").classList.remove("hidden");
}
function closeModal() {
  document.getElementById("modalBackdrop").classList.add("hidden");
}

// --- EVENT WIRING ---
function bindEvents() {
  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });
  document.querySelectorAll("[data-goto]").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.goto));
  });
  document.getElementById("btnRefreshAll").onclick = loadAll;
  document.getElementById("btnTopCheckUpdate").onclick = () => {
    if (state.updateInfo?.has_update) {
      openUpdateModal(state.updateInfo);
    } else {
      checkForUpdate(false);
    }
  };
  document.getElementById("btnCheckUpdateSettings").onclick = () => checkForUpdate(false);
  document.getElementById("btnApplyUpdateSettings").onclick = (e) => applySelfUpdate(e.target);
  document.getElementById("btnCloseModal").onclick = closeModal;
  document.getElementById("modalBackdrop").onclick = (e) => {
    if (e.target.id === "modalBackdrop") closeModal();
  };

  document.getElementById("dashProfileSelect").onchange = updateDashboardSelectionSummary;
  document.getElementById("dashNodeSelect").onchange = updateDashboardSelectionSummary;
  document.getElementById("stProfileSelect").onchange = renderProfileEditor;

  // Toggle Boost
  document.getElementById("btnToggleBoost").onclick = async () => {
    try {
      if (state.status?.running) {
        await api("/api/core/stop", { method: "POST" });
        toast("已停止加速");
      } else {
        const nodeId = document.getElementById("dashNodeSelect").value;
        const profileId = document.getElementById("dashProfileSelect").value;
        if (!nodeId) {
          toast("请先在「自备节点」页面导入节点", "err");
          switchTab("nodes");
          return;
        }
        await api("/api/core/start", {
          method: "POST",
          body: JSON.stringify({ node_id: nodeId, profile_id: profileId }),
        });
        toast("游戏加速引擎已启动！");
      }
      await loadAll();
    } catch (e) {
      toast(e.message, "err");
    }
  };

  // Core download buttons
  const doDownloadCore = async (btn) => {
    const old = btn.textContent;
    btn.disabled = true;
    btn.textContent = "正在从 GitHub 下载 sing-box...";
    try {
      const r = await api("/api/core/download", { method: "POST" });
      toast(`sing-box ${r.version} 安装成功！`);
      await loadAll();
    } catch (e) {
      toast("下载内核失败: " + e.message, "err");
    } finally {
      btn.disabled = false;
      btn.textContent = old;
    }
  };
  document.getElementById("btnDownloadCoreHero").onclick = (e) => doDownloadCore(e.target);
  document.getElementById("btnDownloadCoreSettings").onclick = (e) => doDownloadCore(e.target);

  document.getElementById("btnRefreshLogs").onclick = async () => {
    const r = await api("/api/core/logs");
    renderLogs(r.logs || []);
  };

  // Preview Config
  document.getElementById("btnPreviewConfigDash").onclick = () =>
    previewCompiledConfig(
      document.getElementById("dashNodeSelect").value,
      document.getElementById("dashProfileSelect").value
    );
  document.getElementById("btnPreviewConfigST").onclick = () =>
    previewCompiledConfig(
      document.getElementById("dashNodeSelect").value,
      document.getElementById("stProfileSelect").value
    );

  // Import Nodes
  document.getElementById("btnImportNodes").onclick = async () => {
    const raw = document.getElementById("importRawInput").value.trim();
    const sub_url = document.getElementById("importSubUrl").value.trim();
    const group = document.getElementById("importGroup").value.trim();
    if (!raw && !sub_url) {
      toast("请输入节点链接或订阅地址", "err");
      return;
    }
    try {
      const r = await api("/api/nodes/import", {
        method: "POST",
        body: JSON.stringify({ raw, sub_url, group }),
      });
      toast(`成功导入 ${r.added.length} 个自备节点`);
      document.getElementById("importRawInput").value = "";
      document.getElementById("importSubUrl").value = "";
      await loadAll();
    } catch (e) {
      toast(e.message, "err");
    }
  };

  // Add Manual Node
  document.getElementById("btnAddManualNode").onclick = async () => {
    const payload = {
      name: document.getElementById("mName").value.trim(),
      protocol: document.getElementById("mProto").value,
      server: document.getElementById("mServer").value.trim(),
      port: parseInt(document.getElementById("mPort").value, 10) || 443,
      uuid: document.getElementById("mUUID").value.trim(),
      username: document.getElementById("mUUID").value.trim(),
      password: document.getElementById("mPass").value.trim(),
      method: document.getElementById("mMethod").value.trim(),
      sni: document.getElementById("mSNI").value.trim(),
      tls: document.getElementById("mTLS").checked,
      allow_insecure: document.getElementById("mInsecure").checked,
      group: "手动添加",
    };
    try {
      await api("/api/nodes/manual", { method: "POST", body: JSON.stringify(payload) });
      toast("手动节点已添加");
      await loadAll();
    } catch (e) {
      toast(e.message, "err");
    }
  };

  // NAT & E2E Lab
  document.getElementById("btnLabNodeOptions").onclick = () => {
    const nid = document.getElementById("labNodeSelect").value;
    if (!nid) {
      toast("请先在左侧下拉框选择一个自备节点", "err");
      return;
    }
    openNodeUDPOptions(nid);
  };
  document.getElementById("btnTestNatDirect").onclick = () => runNATTest("direct");
  document.getElementById("btnTestNatProxy").onclick = () => runNATTest("proxy");
  document.getElementById("btnRunE2E").onclick = () => runE2ELatency(null);
  document.getElementById("btnRunCustomE2E").onclick = () => {
    const host = document.getElementById("customHost").value.trim();
    const port = parseInt(document.getElementById("customPort").value, 10);
    if (!host || !port) {
      toast("请填写自定义目标 IP/域名 与端口", "err");
      return;
    }
    runE2ELatency({
      region: "自定义端点",
      name: `${host}:${port}`,
      host,
      port,
      protocol: document.getElementById("customProto").value,
      probe: document.getElementById("customProbeKind").value,
    });
  };

  // Split-Tunnel Studio
  document.getElementById("btnSaveProfile").onclick = saveCurrentProfile;
  document.getElementById("btnNewProfile").onclick = async () => {
    try {
      const r = await api("/api/profiles", {
        method: "POST",
        body: JSON.stringify({
          name: "我的自定义游戏",
          category: "Custom",
          icon: "🕹️",
          split_mode: "hybrid",
          process_names: [],
          process_path_regex: [],
          game_cidrs: [],
          game_domains: [],
          bypass_download_cdn: true,
          bypass_domestic: true,
          test_servers: [
            { id: "c1", region: "东京", name: "Tokyo", host: "ec2.ap-northeast-1.amazonaws.com", port: 443, protocol: "tcp", probe: "tcp" },
            { id: "c2", region: "新加坡", name: "Singapore", host: "ec2.ap-southeast-1.amazonaws.com", port: 443, protocol: "tcp", probe: "tcp" },
          ],
        }),
      });
      await loadAll();
      document.getElementById("stProfileSelect").value = r.profile.id;
      renderProfileEditor();
      toast("已新建自定义游戏配置");
    } catch (e) {
      toast(e.message, "err");
    }
  };
  document.getElementById("btnDeleteProfile").onclick = async () => {
    const pid = document.getElementById("stProfileSelect").value;
    try {
      await api(`/api/profiles/${pid}`, { method: "DELETE" });
      toast("已删除游戏配置");
      await loadAll();
    } catch (e) {
      toast(e.message, "err");
    }
  };

  // Netch / SSTap rule import modal
  document.getElementById("btnOpenRuleImport").onclick = () => {
    openModal(
      "导入 Netch (.txt) / SSTap (.rules) IP 段规则",
      `<div class="field">
        <label>粘贴 Netch 或 SSTap 规则文件内容（自动去重、跳过注释、规范化单 IP 为 /32）</label>
        <textarea id="netchRuleText" rows="10" class="mono-input" placeholder="#Apex Legends,Apex日服,0,0,1,0,1,0,By-Rule&#10;13.112.0.0/14&#10;52.192.0.0/11"></textarea>
      </div>
      <div class="card-footer-actions">
        <button class="btn btn-primary" id="btnDoImportMerge">合并到当前游戏 CIDR</button>
        <button class="btn btn-secondary" id="btnDoImportReplace">替换当前游戏 CIDR</button>
      </div>`
    );
    const submitImport = async (mode) => {
      const content = document.getElementById("netchRuleText").value;
      const profile_id = document.getElementById("stProfileSelect").value;
      try {
        const r = await api("/api/profiles/import-rules", {
          method: "POST",
          body: JSON.stringify({ content, profile_id, mode }),
        });
        toast(`成功导入 ${r.parsed.cidrs.length} 条有效 CIDR 规则`);
        closeModal();
        await loadAll();
      } catch (e) {
        toast(e.message, "err");
      }
    };
    document.getElementById("btnDoImportMerge").onclick = () => submitImport("merge");
    document.getElementById("btnDoImportReplace").onclick = () => submitImport("replace");
  };

  // Scan Running Processes
  document.getElementById("btnScanProcs").onclick = async () => {
    try {
      const r = await api("/api/system/processes");
      const list = r.processes || [];
      openModal(
        `本机运行中进程 (${list.length}) · 点击添加到当前游戏`,
        `<div class="table-wrap"><table class="data-table"><thead><tr><th>进程名</th><th>路径</th><th>操作</th></tr></thead><tbody>
          ${list
            .slice(0, 120)
            .map(
              (p) =>
                `<tr><td class="mono"><strong>${esc(p.name)}</strong></td><td class="muted-label mono">${esc(p.path || "--")}</td><td><button class="btn btn-secondary btn-xs" onclick="appendProcessToEditor('${esc(p.name)}')">+ 添加</button></td></tr>`
            )
            .join("")}
        </tbody></table></div>`
      );
    } catch (e) {
      toast(e.message, "err");
    }
  };

  // Scan Installed Games
  document.getElementById("btnScanGames").onclick = async () => {
    try {
      const r = await api("/api/system/games");
      const games = r.games || [];
      if (!games.length) {
        openModal(
          "已安装游戏目录扫描",
          `<p style="color:#94a3b8">未在常见 Steam / Riot / Epic / EA / Battle.net 目录中发现游戏。在 Windows 上运行时会自动扫描 C:~G: 盘游戏库。</p>`
        );
        return;
      }
      openModal(
        `发现 ${games.length} 个本地游戏安装目录`,
        games
          .map(
            (g) => `
            <div style="padding:10px;border:1px solid var(--border);border-radius:8px;margin-bottom:8px;display:flex;justify-content:space-between;align-items:center;gap:12px">
              <div>
                <strong>${esc(g.name)}</strong> <span class="tag tag-cyan">${esc(g.platform)}</span>
                <div class="muted-label mono">${esc(g.install_dir)}</div>
                <div class="muted-label mono">可执行文件: ${esc((g.exe_names || []).join(", "))}</div>
              </div>
              <button class="btn btn-primary btn-xs" onclick='applyDiscoveredGame(${JSON.stringify(g).replaceAll("'", "&#39;")})'>一键填入规则</button>
            </div>`
          )
          .join("")
      );
    } catch (e) {
      toast(e.message, "err");
    }
  };

  // Simulator Presets
  document.querySelectorAll("[data-sim]").forEach((btn) => {
    btn.onclick = () => {
      const k = btn.dataset.sim;
      if (k === "game-proc") {
        document.getElementById("simProc").value = linesToArray("pProcs")[0] || "r5apex.exe";
        document.getElementById("simIP").value = "45.60.10.10";
        document.getElementById("simDomain").value = "";
        document.getElementById("simPort").value = "37015";
      } else if (k === "udp-race") {
        document.getElementById("simProc").value = "";
        document.getElementById("simPath").value = "";
        document.getElementById("simIP").value = (linesToArray("pCIDRs")[0] || "13.112.0.0/14").split("/")[0].replace(/\.0$/, ".15");
        document.getElementById("simDomain").value = "";
        document.getElementById("simPort").value = "37015";
      } else if (k === "steam-cdn") {
        document.getElementById("simProc").value = "steam.exe";
        document.getElementById("simIP").value = "23.52.10.20";
        document.getElementById("simDomain").value = "cache1-hkg1.steamcontent.com";
        document.getElementById("simPort").value = "443";
      } else if (k === "wechat") {
        document.getElementById("simProc").value = "WeChat.exe";
        document.getElementById("simIP").value = "183.3.226.35";
        document.getElementById("simDomain").value = "wx.qq.com";
        document.getElementById("simPort").value = "443";
      } else if (k === "lan") {
        document.getElementById("simProc").value = "r5apex.exe";
        document.getElementById("simIP").value = "192.168.1.1";
        document.getElementById("simDomain").value = "";
        document.getElementById("simPort").value = "80";
      }
      runSplitSimulation();
    };
  });
  document.getElementById("btnRunSim").onclick = runSplitSimulation;

  // Flows
  document.getElementById("btnRefreshFlows").onclick = refreshFlows;

  // Settings
  document.getElementById("btnSaveSettings").onclick = async () => {
    const payload = {
      ...state.settings,
      sing_box_path: document.getElementById("setSingBoxPath").value.trim(),
      tun_interface_name: document.getElementById("setTunName").value.trim(),
      tun_address: document.getElementById("setTunAddr").value.trim(),
      tun_mtu: parseInt(document.getElementById("setTunMTU").value, 10) || 1400,
      tun_stack: document.getElementById("setTunStack").value,
      local_socks_port: parseInt(document.getElementById("setSocksPort").value, 10) || 10808,
      direct_dns: document.getElementById("setDirectDNS").value.trim(),
      remote_dns: document.getElementById("setRemoteDNS").value.trim(),
      stun_servers: linesToArray("setStunServers"),
      enable_full_cone_udp: document.getElementById("setFullCone").checked,
      strict_route: document.getElementById("setStrictRoute").checked,
    };
    try {
      await api("/api/settings", { method: "PUT", body: JSON.stringify(payload) });
      toast("系统设置已保存");
      await loadAll();
    } catch (e) {
      toast(e.message, "err");
    }
  };
}

window.appendProcessToEditor = (name) => {
  const cur = linesToArray("pProcs");
  if (!cur.includes(name)) {
    cur.push(name);
    document.getElementById("pProcs").value = cur.join("\n");
  }
  toast(`已添加进程 ${name}（请记得点击保存）`);
};

window.applyDiscoveredGame = (g) => {
  const cur = new Set(linesToArray("pProcs"));
  (g.exe_names || []).forEach((e) => cur.add(e));
  document.getElementById("pProcs").value = [...cur].join("\n");
  const escapedDir = g.install_dir.replaceAll("\\", "\\\\");
  const regexList = new Set(linesToArray("pPathRegex"));
  regexList.add(`(?i)${escapedDir}\\\\.*\\.exe$`);
  document.getElementById("pPathRegex").value = [...regexList].join("\n");
  closeModal();
  toast(`已填入 ${g.name} 的进程与目录正则（点击保存生效）`);
};

// Boot
bindEvents();
loadAll().then(() => {
  // Quietly check GitHub Releases for newer versions on launch
  setTimeout(() => checkForUpdate(true), 1200);
});
setInterval(() => {
  if (state.status?.running) {
    api("/api/status").then((st) => {
      state.status = st;
      renderStatus();
    });
    if (state.activeTab === "flows") refreshFlows();
  }
}, 4000);
