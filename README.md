# Velox Booster (Windows 自备节点游戏加速器 · v1)

参考 **Netch**、**SSTap**、**win2socks** 与现代 **sing-box + WinTUN** 架构打造的轻量级 Windows 自备节点游戏加速器初版。

单文件 Go 可执行程序（内置桌面 Web UI，Windows 下自动以 Edge `--app` 独立桌面窗口启动，游戏运行时内存开销极低）。

---

## 核心特性 (v1)

### 1. 自备节点多协议导入
- 支持分享链接单条/批量导入、Base64 订阅导入、订阅 URL 拉取与手动表单配置：
  - `VLESS`（支持 `xtls-rprx-vision` + `Reality` + **`packet_encoding: xudp`** 保障 Full-Cone UDP）
  - `Hysteria2`（QUIC 高抗丢包，支持 Salamander 混淆）
  - `TUIC v5`（`udp_relay_mode: native` 原生 UDP 数据报）
  - `Shadowsocks`（SIP002 / Legacy / AEAD-2022，支持 UDP）
  - `Trojan` / `VMess` / `SOCKS5`（支持认证与 RFC 1928 UDP Associate）
- 内置官方 `sing-box` 一键下载器（支持自动下载 Windows/Linux 对应架构内核至 `bin/`）。

### 2. UDP NAT 类型检测 + 到游戏服务器全链路延迟测试
- **RFC 3489 / RFC 5780 STUN NAT 深度探测**：
  - 同时支持 **本地宽带直连** 与 **经所选代理节点（SOCKS5 UDP Associate）** 真实四步 STUN 握手（Test I → Test II 换 IP+端口 → Test I' 备用 IP 映射比对 → Test III 换端口）。
  - 精准识别 `Open Internet (NAT0)` / `Full Cone (NAT1)` / `Restricted Cone (NAT2)` / `Port Restricted (NAT3)` / `Symmetric NAT (NAT4)` / `UDP Blocked`，并输出逐包探测追踪与优化建议。
  - **无需开启全局 TUN** 即可通过独立临时单节点 SOCKS5 通道提前测试任意导入节点！
- **到游戏服务器全链路延迟 / 抖动 / 丢包对比**：
  - 内置 Apex / Valorant / CS2 / PUBG / Overwatch 2 / 怪猎等区服端点，同时支持任意自定义 `IP:Port`（TCP Connect / UDP DNS / UDP STUN / Valve A2S_INFO）。
  - 同屏对比 **直连基准** vs **第一跳（本地 → 节点）** vs **第二跳估算（节点 → 游戏服）** vs **全链路 E2E（本地 → 节点 → 游戏服）**，自动计算加速收益（`Δ ms` 与丢包改善）。

### 3. 如何解决 Windows 游戏分流问题（四层混合智能分流架构）

传统方案痛点对比：
- **纯 SSTap / Netch 规则模式（仅 IP-CIDR）**：游戏服换云厂商/多 CDN 时容易漏 IP，维护规则成本高；
- **纯 Netch 进程模式 / 钩子驱动（Redirector.sys / WinDivert）**：
  1. 未签名驱动或进程注入极易触发 **Vanguard / EAC / BattlEye / ACE** 反作弊拦截；
  2. 短生命周期 UDP Socket 在用户态查进程表（`GetExtendedUdpTable`）时存在竞态漏匹配；
  3. 代理整个 `steam.exe` 会导致下载 100GB 游戏更新时瞬间榨干自建 VPS 流量。

**Velox v1 的四层混合分流解决方案**：
1. **Layer 0 · WinTUN + 防环路保护**：使用 WireGuard 官方 WHQL 签名的 **WinTUN** 虚拟网卡（`endpoint_independent_nat: true` 保证 NAT1 不退化，MTU=1400 减少隧道 UDP 分片），不向游戏进程注入任何 DLL；强制直连私有局域网与代理节点自身 IP/域名。
2. **Layer 1 · 游戏下载 CDN 与排除进程保护**：启用 SNI 嗅探 + 排除进程（如 `steam.exe`、`EADesktop.exe`），自动将 `steamcontent.com`、`epicgames-download`、`blzddist`、`eaassets` 等大体积补丁 CDN 流量分流到本地宽带直连。
3. **Layer 2 · 进程名 + 安装目录树正则匹配**：同时配置 `process_name` 与 `process_path_regex`（如 `(?i)\\Apex Legends\\.*\.exe$`），一次覆盖主程序、子进程、语音组件与反作弊启动器；内置「扫描本机进程 / 已安装游戏目录」一键生成规则。
4. **Layer 3 · Netch/SSTap CIDR 兜底 + Split-DNS**：叠加游戏服 IP-CIDR（原生兼容直接导入 **Netch `.txt`** 和 **SSTap `.rules`** 规则文件），当瞬态 UDP Socket 没来得及反查进程名时仍由 CIDR 规则精准兜底；同时游戏域名走远程 DNS 防污染，国内常见域名走本地 `223.5.5.5` 直连防绕路。
5. **可视化验证**：内置「分流命中模拟器」（无需启动加速即可模拟任意进程/IP/域名/端口看命中哪一层）+「实时连接流监控」（对接 sing-box Clash API 实时展示每条 TCP/UDP 流命中的规则与出口）。

---

## Windows 快速使用

1. 将编译产物目录中的 `velox-booster-windows-amd64.exe` 与 `run-as-admin.bat` 放到同一文件夹（例如 `C:\VeloxBooster\`）。
2. 双击 **`run-as-admin.bat`**（以管理员身份运行，WinTUN 创建虚拟网卡需要管理员权限），程序会自动弹出桌面窗口（默认 `http://127.0.0.1:17890`）。
3. 若尚未安装核心，点击顶部横幅的 **「一键下载官方 sing-box 内核」**（或手动将 `sing-box.exe` 放入同级 `bin\` 目录）。
4. 在 **「自备节点」** 页面粘贴你的自备节点链接并导入。
5. 在 **「NAT 与全链路测速」** 验证节点 UDP NAT 类型（优先选 NAT1 Full Cone）及目标游戏区服全链路延迟。
6. 回到 **「加速总控台」** 选择游戏与节点，点击 **启动加速**！

---

## 本地构建

```bash
./scripts/build.sh
```

输出文件位于 `dist/`:
- `dist/velox-booster-windows-amd64.exe`（Windows 64 位原生可执行程序）
- `dist/run-as-admin.bat`（Windows 管理员提权启动脚本）
- `dist/velox-booster-linux-amd64`（Linux 本地调试与自动化测试版本）
