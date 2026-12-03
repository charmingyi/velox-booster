package splittunnel

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"velox-booster/internal/model"
)

// DownloadCDNDomains are high-bandwidth game patch/download CDNs that should stay direct
// when BypassDownloadCDN is enabled so 100GB updates do not drain self-hosted proxy bandwidth.
var DownloadCDNDomains = []string{
	"steamcontent.com",
	"lancache.steamcontent.com",
	"dl.steam.clngaa.com",
	"dl.steam.ksyna.com",
	"st.dl.bscstorage.net",
	"st.dl.eccdnx.com",
	"epicgames-download1.akamaized.net",
	"fastly-download.epicgames.com",
	"blzddist1-a.akamaihd.net",
	"level3.blizzard.com",
	"origin-a.akamaihd.net",
	"eaassets-a.akamaihd.net",
	"riotgamespatcher-a.akamaihd.net",
	"xboxlive.com",
}

// DomesticCommonDomains are core Chinese domains kept direct to avoid unnecessary proxy detour.
var DomesticCommonDomains = []string{
	"cn",
	"qq.com",
	"weixin.qq.com",
	"wechat.com",
	"bilibili.com",
	"hdslb.com",
	"baidu.com",
	"taobao.com",
	"tmall.com",
	"jd.com",
	"douyin.com",
	"bytedance.com",
	"163.com",
	"126.com",
	"aliyuncs.com",
	"aliyun.com",
	"mi.com",
	"zhihu.com",
	"weibo.com",
	"dingtalk.com",
	"feishu.cn",
}

// CompileSingBoxConfig compiles a full Windows WinTUN + Hybrid Split-Tunnel sing-box 1.11+ config.
// Optional relayNode enables chained multi-hop acceleration (e.g., fast TCP front-end relay -> UDP-capable landing node).
func CompileSingBoxConfig(node model.ProxyNode, profile model.GameProfile, settings model.AppSettings, relayNode ...*model.ProxyNode) (map[string]any, error) {
	var relay *model.ProxyNode
	if len(relayNode) > 0 && relayNode[0] != nil && relayNode[0].ID != node.ID {
		relay = relayNode[0]
	}

	proxyOutbound, err := buildOutbound(node, "proxy")
	if err != nil {
		return nil, err
	}

	var outbounds []map[string]any
	if relay != nil {
		relayOutbound, err := buildOutbound(*relay, "relay")
		if err != nil {
			return nil, fmt.Errorf("compile relay node: %w", err)
		}
		proxyOutbound["detour"] = "relay"
		outbounds = []map[string]any{
			proxyOutbound,
			relayOutbound,
			{"type": "direct", "tag": "direct"},
		}
	} else {
		outbounds = []map[string]any{
			proxyOutbound,
			{"type": "direct", "tag": "direct"},
		}
	}

	// Build Split-DNS configuration
	dnsRules := []map[string]any{}
	var bypassDomains []string
	if net.ParseIP(node.Server) == nil && node.Server != "" {
		bypassDomains = append(bypassDomains, node.Server)
	}
	if relay != nil && net.ParseIP(relay.Server) == nil && relay.Server != "" && relay.Server != node.Server {
		bypassDomains = append(bypassDomains, relay.Server)
	}
	if len(bypassDomains) > 0 {
		// Critical: always resolve proxy/relay node domains via direct DNS to prevent DNS bootstrap deadlock.
		dnsRules = append(dnsRules, map[string]any{
			"domain": bypassDomains,
			"server": "dns-direct",
		})
	}
	if profile.BypassDownloadCDN {
		dnsRules = append(dnsRules, map[string]any{
			"domain_suffix": DownloadCDNDomains,
			"server":        "dns-direct",
		})
	}
	if profile.BypassDomestic {
		dnsRules = append(dnsRules, map[string]any{
			"domain_suffix": DomesticCommonDomains,
			"server":        "dns-direct",
		})
	}
	if len(profile.GameDomains) > 0 {
		dnsRules = append(dnsRules, map[string]any{
			"domain_suffix": profile.GameDomains,
			"server":        "dns-remote",
		})
	}

	dnsFinal := "dns-direct"
	if profile.SplitMode == model.SplitModeGlobal {
		dnsFinal = "dns-remote"
	}

	dnsServers := []map[string]any{
		buildDNSServer("dns-direct", settings.DirectDNS, "223.5.5.5", "", ""),
		buildDNSServer("dns-remote", settings.RemoteDNS, "https://1.1.1.1/dns-query", "proxy", "dns-direct"),
	}

	// Build 4-Layer Split-Tunnel Routing Rules
	routeRules := []map[string]any{
		{"action": "sniff"},
		{"protocol": "dns", "action": "hijack-dns"},
		// Layer 0: Anti-Loop & Private LAN Bypass
		{"ip_is_private": true, "outbound": "direct"},
		{
			"process_name": []string{"velox-booster.exe", "velox-booster", "sing-box.exe", "sing-box"},
			"outbound":     "direct",
		},
	}

	// Explicit proxy & relay server bypass (prevents TUN loop)
	for _, srv := range []string{node.Server, func() string {
		if relay != nil {
			return relay.Server
		}
		return ""
	}()} {
		if srv == "" {
			continue
		}
		if ip := net.ParseIP(srv); ip != nil {
			cidr := ip.String() + "/32"
			if ip.To4() == nil {
				cidr = ip.String() + "/128"
			}
			routeRules = append(routeRules, map[string]any{
				"ip_cidr":  []string{cidr},
				"outbound": "direct",
			})
		} else {
			routeRules = append(routeRules, map[string]any{
				"domain":   []string{srv},
				"outbound": "direct",
			})
		}
	}

	// Layer 1: CDN Download & Excluded Process Protection
	if profile.BypassDownloadCDN {
		routeRules = append(routeRules, map[string]any{
			"domain_suffix": DownloadCDNDomains,
			"outbound":      "direct",
		})
	}
	if len(profile.ExcludeProcesses) > 0 {
		routeRules = append(routeRules, map[string]any{
			"process_name": profile.ExcludeProcesses,
			"outbound":     "direct",
		})
	}

	// Layer 2: Game Split-Tunnel Rules according to selected mode
	finalOutbound := "direct"
	switch profile.SplitMode {
	case model.SplitModeProcess:
		if len(profile.ProcessNames) > 0 {
			routeRules = append(routeRules, map[string]any{
				"process_name": profile.ProcessNames,
				"outbound":     "proxy",
			})
		}
		if len(profile.ProcessPathRegex) > 0 {
			routeRules = append(routeRules, map[string]any{
				"process_path_regex": profile.ProcessPathRegex,
				"outbound":           "proxy",
			})
		}
	case model.SplitModeCIDR:
		if len(profile.GameCIDRs) > 0 {
			routeRules = append(routeRules, map[string]any{
				"ip_cidr":  profile.GameCIDRs,
				"outbound": "proxy",
			})
		}
		if len(profile.GameDomains) > 0 {
			routeRules = append(routeRules, map[string]any{
				"domain_suffix": profile.GameDomains,
				"outbound":      "proxy",
			})
		}
	case model.SplitModeGlobal:
		if profile.BypassDomestic {
			routeRules = append(routeRules, map[string]any{
				"domain_suffix": DomesticCommonDomains,
				"outbound":      "direct",
			})
		}
		finalOutbound = "proxy"
	default: // SplitModeHybrid (Recommended)
		// 1. Exact process names
		if len(profile.ProcessNames) > 0 {
			routeRules = append(routeRules, map[string]any{
				"process_name": profile.ProcessNames,
				"outbound":     "proxy",
			})
		}
		// 2. Game install directory regex (catches child processes, EAC/BE helpers, voice modules)
		if len(profile.ProcessPathRegex) > 0 {
			routeRules = append(routeRules, map[string]any{
				"process_path_regex": profile.ProcessPathRegex,
				"outbound":           "proxy",
			})
		}
		// 3. Game server CIDR fallback (solves UDP short-lived socket process-lookup race!)
		if len(profile.GameCIDRs) > 0 {
			routeRules = append(routeRules, map[string]any{
				"ip_cidr":  profile.GameCIDRs,
				"outbound": "proxy",
			})
		}
		// 4. Game domains (matchmaking, lobby, auth)
		if len(profile.GameDomains) > 0 {
			routeRules = append(routeRules, map[string]any{
				"domain_suffix": profile.GameDomains,
				"outbound":      "proxy",
			})
		}
		// 5. Optional specific game UDP/TCP ports
		if len(profile.GamePorts) > 0 {
			routeRules = append(routeRules, map[string]any{
				"port":     profile.GamePorts,
				"outbound": "proxy",
			})
		}
	}

	// Explicit local SOCKS5 inbound traffic always goes to proxy (used by our diagnostic probes & manual tools)
	routeRules = append([]map[string]any{
		{"inbound": []string{"socks-in"}, "outbound": "proxy"},
	}, routeRules...)

	inbounds := []map[string]any{
		{
			"type":                     "tun",
			"tag":                      "tun-in",
			"interface_name":           defaultIfEmpty(settings.TunInterfaceName, "VeloxTun"),
			"address":                  []string{defaultIfEmpty(settings.TunAddress, "172.19.0.1/30")},
			"mtu":                      defaultInt(settings.TunMTU, 1400),
			"auto_route":               true,
			"strict_route":             settings.StrictRoute,
			"stack":                    defaultIfEmpty(settings.TunStack, "mixed"),
			"endpoint_independent_nat": settings.EnableFullConeUDP,
		},
		{
			"type":        "socks",
			"tag":         "socks-in",
			"listen":      "127.0.0.1",
			"listen_port": defaultInt(settings.LocalSocksPort, 17898),
		},
	}

	cfg := map[string]any{
		"log": map[string]any{
			"level":     "info",
			"timestamp": true,
		},
		"dns": map[string]any{
			"servers":  dnsServers,
			"rules":    dnsRules,
			"final":    dnsFinal,
			"strategy": "prefer_ipv4",
		},
		"inbounds": inbounds,
		"outbounds": outbounds,
		"route": map[string]any{
			"rules":                   routeRules,
			"final":                   finalOutbound,
			"auto_detect_interface":   true,
			"default_domain_resolver": "dns-direct",
		},
		"experimental": map[string]any{
			"clash_api": map[string]any{
				"external_controller": fmt.Sprintf("127.0.0.1:%d", defaultInt(settings.ClashAPIPort, 19090)),
			},
		},
	}
	return cfg, nil
}

// CompileEphemeralProbeConfig builds a lightweight zero-TUN sing-box config that exposes
// a single local SOCKS5 inbound routed directly to the target node (optionally via a relay detour node).
// Includes dns-direct + default_domain_resolver so domain-based nodes resolve cleanly in sing-box 1.12–1.14+.
func CompileEphemeralProbeConfig(node model.ProxyNode, listenPort int, relayNode ...*model.ProxyNode) (map[string]any, error) {
	var relay *model.ProxyNode
	if len(relayNode) > 0 && relayNode[0] != nil && relayNode[0].ID != node.ID {
		relay = relayNode[0]
	}
	proxyOutbound, err := buildOutbound(node, "proxy")
	if err != nil {
		return nil, err
	}
	var outbounds []map[string]any
	if relay != nil {
		relayOutbound, err := buildOutbound(*relay, "relay")
		if err != nil {
			return nil, err
		}
		proxyOutbound["detour"] = "relay"
		outbounds = []map[string]any{
			proxyOutbound,
			relayOutbound,
			{"type": "direct", "tag": "direct"},
		}
	} else {
		outbounds = []map[string]any{
			proxyOutbound,
			{"type": "direct", "tag": "direct"},
		}
	}
	return map[string]any{
		"log": map[string]any{
			"level": "debug",
		},
		"dns": map[string]any{
			"servers": []map[string]any{
				buildDNSServer("dns-direct", "223.5.5.5", "223.5.5.5", "", ""),
			},
			"final":    "dns-direct",
			"strategy": "prefer_ipv4",
		},
		"inbounds": []map[string]any{
			{
				"type":        "socks",
				"tag":         "probe-socks",
				"listen":      "127.0.0.1",
				"listen_port": listenPort,
			},
		},
		"outbounds": outbounds,
		"route": map[string]any{
			"final":                   "proxy",
			"default_domain_resolver": "dns-direct",
		},
	}, nil
}

// CompileSingBoxJSON renders the compiled configuration as pretty-printed JSON.
func CompileSingBoxJSON(node model.ProxyNode, profile model.GameProfile, settings model.AppSettings, relayNode ...*model.ProxyNode) (string, error) {
	cfg, err := CompileSingBoxConfig(node, profile, settings, relayNode...)
	if err != nil {
		return "", err
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func buildOutbound(node model.ProxyNode, tag string) (map[string]any, error) {
	if node.Server == "" || node.Port <= 0 {
		return nil, fmt.Errorf("invalid node server/port")
	}
	if tag == "" {
		tag = "proxy"
	}

	var out map[string]any
	switch node.Protocol {
	case model.ProtoVLESS:
		out = map[string]any{
			"type":            "vless",
			"tag":             tag,
			"server":          node.Server,
			"server_port":     node.Port,
			"uuid":            node.UUID,
			"packet_encoding": "xudp", // Critical for Full-Cone UDP gaming over VLESS!
		}
		if node.Flow != "" {
			out["flow"] = node.Flow
		}
		attachTLSAndTransport(out, node)

	case model.ProtoVMess:
		out = map[string]any{
			"type":            "vmess",
			"tag":             tag,
			"server":          node.Server,
			"server_port":     node.Port,
			"uuid":            node.UUID,
			"security":        defaultIfEmpty(node.Security, "auto"),
			"alter_id":        node.AlterID,
			"packet_encoding": "xudp",
		}
		attachTLSAndTransport(out, node)

	case model.ProtoTrojan:
		out = map[string]any{
			"type":        "trojan",
			"tag":         tag,
			"server":      node.Server,
			"server_port": node.Port,
			"password":    node.Password,
		}
		attachTLSAndTransport(out, node)

	case model.ProtoShadowsocks:
		out = map[string]any{
			"type":        "shadowsocks",
			"tag":         tag,
			"server":      node.Server,
			"server_port": node.Port,
			"method":      node.Method,
			"password":    node.Password,
		}
		if node.UDPOverTCP {
			ver := node.UDPOverTCPVersion
			if ver != 1 && ver != 2 {
				ver = 2
			}
			out["udp_over_tcp"] = map[string]any{
				"enabled": true,
				"version": ver,
			}
		}

	case model.ProtoHysteria2:
		out = map[string]any{
			"type":        "hysteria2",
			"tag":         tag,
			"server":      node.Server,
			"server_port": node.Port,
			"password":    node.Password,
			"tls": map[string]any{
				"enabled":     true,
				"server_name": defaultIfEmpty(node.SNI, node.Server),
				"insecure":    node.AllowInsecure,
			},
		}
		if node.UpMbps > 0 {
			out["up_mbps"] = node.UpMbps
		}
		if node.DownMbps > 0 {
			out["down_mbps"] = node.DownMbps
		}
		if node.ObfsType != "" {
			out["obfs"] = map[string]any{
				"type":     node.ObfsType,
				"password": node.ObfsPassword,
			}
		}

	case model.ProtoTUIC:
		out = map[string]any{
			"type":               "tuic",
			"tag":                tag,
			"server":             node.Server,
			"server_port":        node.Port,
			"uuid":               node.UUID,
			"password":           node.Password,
			"congestion_control": defaultIfEmpty(node.Congestion, "bbr"),
			"udp_relay_mode":     "native", // Native QUIC datagrams for lowest game latency
			"tls": map[string]any{
				"enabled":     true,
				"server_name": defaultIfEmpty(node.SNI, node.Server),
				"insecure":    node.AllowInsecure,
				"alpn":        defaultSlice(node.ALPN, []string{"h3"}),
			},
		}

	case model.ProtoSOCKS5:
		out = map[string]any{
			"type":        "socks",
			"tag":         tag,
			"server":      node.Server,
			"server_port": node.Port,
			"version":     "5",
		}
		if node.Username != "" {
			out["username"] = node.Username
			out["password"] = node.Password
		}

	default:
		return nil, fmt.Errorf("unsupported protocol %q", node.Protocol)
	}
	if node.UDPFragment {
		out["udp_fragment"] = true
	}
	return out, nil
}

func attachTLSAndTransport(out map[string]any, node model.ProxyNode) {
	if node.TLS || node.Reality {
		tlsCfg := map[string]any{
			"enabled":     true,
			"server_name": defaultIfEmpty(node.SNI, node.Server),
			"insecure":    node.AllowInsecure,
		}
		if len(node.ALPN) > 0 {
			tlsCfg["alpn"] = node.ALPN
		}
		if node.Fingerprint != "" || node.Reality {
			tlsCfg["utls"] = map[string]any{
				"enabled":     true,
				"fingerprint": defaultIfEmpty(node.Fingerprint, "chrome"),
			}
		}
		if node.Reality {
			tlsCfg["reality"] = map[string]any{
				"enabled":    true,
				"public_key": node.RealityPubKey,
				"short_id":   node.RealityShortID,
			}
		}
		out["tls"] = tlsCfg
	}

	switch strings.ToLower(node.Network) {
	case "ws":
		tr := map[string]any{
			"type": "ws",
			"path": defaultIfEmpty(node.Path, "/"),
		}
		if node.Host != "" {
			tr["headers"] = map[string]string{"Host": node.Host}
		}
		out["transport"] = tr
	case "grpc":
		out["transport"] = map[string]any{
			"type":         "grpc",
			"service_name": node.Path,
		}
	case "http", "h2":
		tr := map[string]any{
			"type": "http",
			"path": defaultIfEmpty(node.Path, "/"),
		}
		if node.Host != "" {
			tr["host"] = []string{node.Host}
		}
		out["transport"] = tr
	case "httpupgrade":
		tr := map[string]any{
			"type": "httpupgrade",
			"path": defaultIfEmpty(node.Path, "/"),
		}
		if node.Host != "" {
			tr["host"] = node.Host
		}
		out["transport"] = tr
	}
}

// buildDNSServer constructs a modern sing-box 1.12–1.14+ typed DNS server object.
func buildDNSServer(tag, raw, fallback, detour, domainResolver string) map[string]any {
	s := strings.TrimSpace(raw)
	if s == "" {
		s = fallback
	}
	srv := map[string]any{
		"tag": tag,
	}

	if strings.HasPrefix(s, "https://") {
		u, err := url.Parse(s)
		if err == nil && u.Hostname() != "" {
			srv["type"] = "https"
			srv["server"] = u.Hostname()
			port := 443
			if u.Port() != "" {
				if p, err := strconv.Atoi(u.Port()); err == nil {
					port = p
				}
			}
			srv["server_port"] = port
			if u.Path != "" && u.Path != "/" {
				srv["path"] = u.Path
			}
		}
	} else if strings.HasPrefix(s, "tls://") {
		u, err := url.Parse(s)
		if err == nil && u.Hostname() != "" {
			srv["type"] = "tls"
			srv["server"] = u.Hostname()
			port := 853
			if u.Port() != "" {
				if p, err := strconv.Atoi(u.Port()); err == nil {
					port = p
				}
			}
			srv["server_port"] = port
		}
	}

	if _, ok := srv["type"]; !ok {
		clean := strings.TrimPrefix(s, "udp://")
		host, portStr, err := net.SplitHostPort(clean)
		port := 53
		if err != nil {
			host = clean
		} else if p, pErr := strconv.Atoi(portStr); pErr == nil {
			port = p
		}
		srv["type"] = "udp"
		srv["server"] = host
		srv["server_port"] = port
	}

	if detour != "" {
		srv["detour"] = detour
	}
	if host, _ := srv["server"].(string); host != "" && net.ParseIP(host) == nil && domainResolver != "" {
		srv["domain_resolver"] = domainResolver
	}
	return srv
}

func defaultIfEmpty(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return strings.TrimSpace(v)
}

func defaultInt(v, def int) int {
	if v <= 0 {
		return def
	}
	return v
}

func defaultSlice(v, def []string) []string {
	if len(v) == 0 {
		return def
	}
	return v
}
