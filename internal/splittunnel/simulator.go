package splittunnel

import (
	"fmt"
	"net"
	"regexp"
	"strings"

	"velox-booster/internal/model"
)

// Simulate evaluates a synthetic packet/connection against the exact 4-layer split-tunnel logic
// so users can verify why a specific game/app/IP/domain routes to PROXY or DIRECT.
func Simulate(req model.RuleSimRequest, profile model.GameProfile, proxyServer string) model.RuleSimResult {
	var logs []string
	proc := strings.TrimSpace(req.ProcessName)
	procPath := strings.TrimSpace(req.ProcessPath)
	destIP := strings.TrimSpace(req.DestIP)
	destDomain := strings.ToLower(strings.TrimSpace(req.DestDomain))

	// Layer 0: Private / Loopback / Anti-Loop Check
	if ip := net.ParseIP(destIP); ip != nil {
		if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
			logs = append(logs, "Layer 0 HIT: 私有局域网/回环 IP")
			return model.RuleSimResult{
				Action:       "DIRECT",
				MatchedLayer: "Layer 0 · 局域网与防环路保护",
				MatchedRule:  "ip_is_private",
				Reason:       "内网/回环地址强制直连，防止局域网联机与本机通信中断。",
				EvaluatedLog: logs,
			}
		}
		if proxyServer != "" && destIP == proxyServer {
			logs = append(logs, "Layer 0 HIT: 代理节点服务器自身 IP")
			return model.RuleSimResult{
				Action:       "DIRECT",
				MatchedLayer: "Layer 0 · 局域网与防环路保护",
				MatchedRule:  "proxy_server=" + proxyServer,
				Reason:       "代理服务器自身地址必须直连，防止 TUN 虚拟网卡死循环。",
				EvaluatedLog: logs,
			}
		}
	}
	if proxyServer != "" && destDomain != "" && strings.EqualFold(destDomain, proxyServer) {
		logs = append(logs, "Layer 0 HIT: 代理节点服务器自身域名")
		return model.RuleSimResult{
			Action:       "DIRECT",
			MatchedLayer: "Layer 0 · 局域网与防环路保护",
			MatchedRule:  "proxy_server=" + proxyServer,
			Reason:       "代理节点域名强制直连，防止自环路。",
			EvaluatedLog: logs,
		}
	}
	logs = append(logs, "Layer 0 PASS: 非局域网/非节点自身地址")

	// Layer 1: CDN Download & Excluded Process Protection
	if profile.BypassDownloadCDN && destDomain != "" {
		for _, cdn := range DownloadCDNDomains {
			if matchDomainSuffix(destDomain, cdn) {
				logs = append(logs, "Layer 1 HIT: 下载 CDN 域名 "+cdn)
				return model.RuleSimResult{
					Action:       "DIRECT",
					MatchedLayer: "Layer 1 · 游戏下载 CDN 防偷跑保护",
					MatchedRule:  "domain_suffix=" + cdn,
					Reason:       "已开启「游戏下载 CDN 直连」，大体积更新包走本地宽带不消耗自建节点流量。",
					EvaluatedLog: logs,
				}
			}
		}
	}
	if proc != "" {
		for _, ex := range profile.ExcludeProcesses {
			if strings.EqualFold(proc, ex) {
				logs = append(logs, "Layer 1 HIT: 排除进程 "+ex)
				return model.RuleSimResult{
					Action:       "DIRECT",
					MatchedLayer: "Layer 1 · 排除进程白名单",
					MatchedRule:  "exclude_process=" + ex,
					Reason:       fmt.Sprintf("进程 %s 在排除列表中（通常为下载器/平台主进程），强制直连。", ex),
					EvaluatedLog: logs,
				}
			}
		}
	}
	logs = append(logs, "Layer 1 PASS: 未命中下载 CDN 或排除进程")

	// Layer 2: Mode-specific routing
	switch profile.SplitMode {
	case model.SplitModeProcess, model.SplitModeHybrid:
		// 2a. Process Name
		if proc != "" {
			for _, p := range profile.ProcessNames {
				if strings.EqualFold(proc, p) {
					logs = append(logs, "Layer 2 HIT: 进程名匹配 "+p)
					return model.RuleSimResult{
						Action:       "PROXY",
						MatchedLayer: "Layer 2 · 进程精准分流",
						MatchedRule:  "process_name=" + p,
						Reason:       fmt.Sprintf("命中游戏进程 %s，全部 TCP/UDP 流量进入加速节点。", p),
						EvaluatedLog: logs,
					}
				}
			}
		}
		// 2b. Process Path Regex
		if procPath != "" {
			for _, expr := range profile.ProcessPathRegex {
				re, err := regexp.Compile(expr)
				if err == nil && re.MatchString(procPath) {
					logs = append(logs, "Layer 2 HIT: 游戏目录正则匹配 "+expr)
					return model.RuleSimResult{
						Action:       "PROXY",
						MatchedLayer: "Layer 2 · 游戏安装目录/子进程树分流",
						MatchedRule:  "process_path_regex=" + expr,
						Reason:       "命中游戏安装目录正则，自动覆盖子进程、反作弊辅助与语音模块。",
						EvaluatedLog: logs,
					}
				}
			}
		}
		if profile.SplitMode == model.SplitModeProcess {
			logs = append(logs, "Layer 2 MISS: 纯进程模式未命中目标进程")
			return model.RuleSimResult{
				Action:       "DIRECT",
				MatchedLayer: "Default · 纯进程模式默认直连",
				MatchedRule:  "final=direct",
				Reason:       "未命中游戏进程或目录，非游戏流量走本地直连。",
				EvaluatedLog: logs,
			}
		}
		fallthrough // Hybrid continues to Layer 3 CIDR / Domain / Port fallback!

	case model.SplitModeCIDR:
		if ip := net.ParseIP(destIP); ip != nil {
			for _, cidr := range profile.GameCIDRs {
				_, ipNet, err := net.ParseCIDR(cidr)
				if err == nil && ipNet.Contains(ip) {
					logs = append(logs, "Layer 3 HIT: 游戏服 CIDR 命中 "+cidr)
					return model.RuleSimResult{
						Action:       "PROXY",
						MatchedLayer: "Layer 3 · 游戏服务器 IP-CIDR 兜底分流",
						MatchedRule:  "ip_cidr=" + cidr,
						Reason:       "即使短生命周期 UDP Socket 未及时查到进程名，仍由游戏服 IP 段规则精准兜底加速！",
						EvaluatedLog: logs,
					}
				}
			}
		}
		if destDomain != "" {
			for _, dom := range profile.GameDomains {
				if matchDomainSuffix(destDomain, dom) {
					logs = append(logs, "Layer 3 HIT: 游戏域名命中 "+dom)
					return model.RuleSimResult{
						Action:       "PROXY",
						MatchedLayer: "Layer 3 · 游戏域名/大厅分流",
						MatchedRule:  "domain_suffix=" + dom,
						Reason:       fmt.Sprintf("命中游戏登录/匹配域名 %s，通过代理与远程 DNS 防污染解析。", dom),
						EvaluatedLog: logs,
					}
				}
			}
		}
		if profile.SplitMode == model.SplitModeHybrid && req.DestPort > 0 {
			for _, port := range profile.GamePorts {
				if req.DestPort == port {
					logs = append(logs, fmt.Sprintf("Layer 3 HIT: 游戏端口命中 %d", port))
					return model.RuleSimResult{
						Action:       "PROXY",
						MatchedLayer: "Layer 3 · 游戏特征端口兜底",
						MatchedRule:  fmt.Sprintf("port=%d", port),
						Reason:       fmt.Sprintf("命中游戏专用端口 %d，进入加速节点。", port),
						EvaluatedLog: logs,
					}
				}
			}
		}
		logs = append(logs, "Default: 未命中游戏规则 -> 本地直连")
		return model.RuleSimResult{
			Action:       "DIRECT",
			MatchedLayer: "Default · 默认国内/日常直连",
			MatchedRule:  "final=direct",
			Reason:       "非游戏流量，保留本地直连，零额外延迟、不消耗节点流量。",
			EvaluatedLog: logs,
		}

	case model.SplitModeGlobal:
		if profile.BypassDomestic && destDomain != "" {
			for _, cn := range DomesticCommonDomains {
				if matchDomainSuffix(destDomain, cn) {
					logs = append(logs, "Layer 2 HIT: 国内常见域名直连 "+cn)
					return model.RuleSimResult{
						Action:       "DIRECT",
						MatchedLayer: "Layer 2 · 全局模式国内直连绕过",
						MatchedRule:  "domestic_domain=" + cn,
						Reason:       "全局模式下已启用国内分流绕过，国内网站/音视频不绕道海外节点。",
						EvaluatedLog: logs,
					}
				}
			}
		}
		logs = append(logs, "Global Final HIT: 其余流量全部加速")
		return model.RuleSimResult{
			Action:       "PROXY",
			MatchedLayer: "Global TUN · 全局虚拟网卡转发",
			MatchedRule:  "final=proxy",
			Reason:       "全局 TUN 模式：所有非内网、非国内流量均经加速节点转发。",
			EvaluatedLog: logs,
		}
	}

	return model.RuleSimResult{
		Action:       "DIRECT",
		MatchedLayer: "Default",
		MatchedRule:  "final=direct",
		Reason:       "默认直连",
		EvaluatedLog: logs,
	}
}

func matchDomainSuffix(host, suffix string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	suffix = strings.TrimSuffix(strings.ToLower(suffix), ".")
	if host == suffix {
		return true
	}
	return strings.HasSuffix(host, "."+suffix)
}
