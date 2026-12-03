package store

import "velox-booster/internal/model"

// DefaultSettings returns sane Windows-first defaults for Velox Booster.
func DefaultSettings() model.AppSettings {
	return model.AppSettings{
		SingBoxPath:       "",
		TunInterfaceName:  "VeloxTun",
		TunAddress:        "172.19.0.1/30",
		TunMTU:            1400, // Optimal MTU to prevent UDP fragmentation over encrypted tunnels
		TunStack:          "mixed",
		StrictRoute:       false, // Keep false so local split-tunnel bypass works cleanly on Windows
		LocalSocksPort:    17898, // Avoid colliding with v2rayN (10808) or Clash (7890)
		ClashAPIPort:      19090,
		DirectDNS:         "223.5.5.5",
		RemoteDNS:         "https://1.1.1.1/dns-query",
		STUNServers: []string{
			"stun.miwifi.com:3478",
			"stun.qq.com:3478",
			"stun.hot-chilli.net:3478",
			"stun.sipgate.net:3478",
			"stun.nextcloud.com:3478",
		},
		SelectedProfileID: "apex-legends",
		EnableFakeIP:      false,
		EnableFullConeUDP: true,
	}
}

// DefaultGameProfiles provides built-in game split-tunnel profiles and regional test servers.
func DefaultGameProfiles() []model.GameProfile {
	return []model.GameProfile{
		{
			ID:        "apex-legends",
			Name:      "Apex Legends",
			Category:  "Battle Royale",
			Icon:      "🎯",
			BuiltIn:   true,
			SplitMode: model.SplitModeHybrid,
			ProcessNames: []string{
				"r5apex.exe",
				"r5apex_dx12.exe",
				"EasyAntiCheat_launcher.exe",
				"EACLaunch.exe",
			},
			ProcessPathRegex: []string{
				`(?i)\\Apex Legends\\.*\.exe$`,
			},
			GameCIDRs: []string{
				// Multiplay / AWS / Google Cloud common Apex APAC & Global ranges (supplemented by Netch rule import)
				"13.112.0.0/14",
				"52.192.0.0/11",
				"54.248.0.0/15",
				"3.0.0.0/15",
				"18.136.0.0/14",
				"35.184.0.0/13",
			},
			GameDomains: []string{
				"ea.com",
				"respawn.com",
				"r5prod.stryder.respawn.com",
				"multiplay.co.uk",
			},
			GamePorts:         []int{37015, 37016, 37017, 37018, 37019, 37020},
			BypassDownloadCDN: true,
			BypassDomestic:    true,
			ExcludeProcesses:  []string{"EADesktop.exe", "EABackgroundService.exe"},
			Notes:             "混合模式：匹配 r5apex 进程 + Apex 安装目录 + 游戏服 CIDR 兜底，自动绕过 EA/Steam 下载 CDN。",
			TestServers: []model.GameEndpoint{
				{ID: "apex-tyo", Region: "东京 Tokyo", Name: "AWS ap-northeast-1 (Tokyo)", Host: "ec2.ap-northeast-1.amazonaws.com", Port: 443, Protocol: "tcp", Probe: "tcp"},
				{ID: "apex-sgp", Region: "新加坡 Singapore", Name: "AWS ap-southeast-1 (Singapore)", Host: "ec2.ap-southeast-1.amazonaws.com", Port: 443, Protocol: "tcp", Probe: "tcp"},
				{ID: "apex-hkg", Region: "香港 Hong Kong", Name: "AWS ap-east-1 (Hong Kong)", Host: "ec2.ap-east-1.amazonaws.com", Port: 443, Protocol: "tcp", Probe: "tcp"},
				{ID: "apex-sjc", Region: "美西 Oregon", Name: "AWS us-west-2 (Oregon)", Host: "ec2.us-west-2.amazonaws.com", Port: 443, Protocol: "tcp", Probe: "tcp"},
				{ID: "apex-udp-dns", Region: "新加坡 UDP", Name: "APAC UDP Path (1.1.1.1:53)", Host: "1.1.1.1", Port: 53, Protocol: "udp", Probe: "dns"},
			},
		},
		{
			ID:        "valorant",
			Name:      "Valorant (国际服)",
			Category:  "FPS",
			Icon:      "⚡",
			BuiltIn:   true,
			SplitMode: model.SplitModeHybrid,
			ProcessNames: []string{
				"VALORANT-Win64-Shipping.exe",
				"VALORANT.exe",
				"RiotClientServices.exe",
				"RiotClientUx.exe",
			},
			ProcessPathRegex: []string{
				`(?i)\\Riot Games\\VALORANT\\.*\.exe$`,
			},
			GameCIDRs: []string{
				// Riot Direct APAC / HK / Tokyo / Singapore / Seoul
				"75.2.66.166/32",
				"162.249.72.0/21",
				"192.207.0.0/20",
				"43.229.65.0/24",
				"103.240.226.0/23",
			},
			GameDomains: []string{
				"riotgames.com",
				"playvalorant.com",
				"riotcdn.net",
				"pvp.net",
			},
			BypassDownloadCDN: true,
			BypassDomestic:    true,
			Notes:             "仅通过 WinTUN 路由，不注入进程，兼容 Vanguard 反作弊；Riot 客户端登录和游戏对局自动分流。",
			TestServers: []model.GameEndpoint{
				{ID: "val-hk", Region: "香港 Hong Kong", Name: "Riot Direct HK / APAC", Host: "ap.api.riotgames.com", Port: 443, Protocol: "tcp", Probe: "tcp"},
				{ID: "val-tyo", Region: "东京 Tokyo", Name: "Tokyo Relay (AWS TYO)", Host: "ec2.ap-northeast-1.amazonaws.com", Port: 443, Protocol: "tcp", Probe: "tcp"},
				{ID: "val-sg", Region: "新加坡 Singapore", Name: "Singapore Relay (AWS SGP)", Host: "ec2.ap-southeast-1.amazonaws.com", Port: 443, Protocol: "tcp", Probe: "tcp"},
				{ID: "val-kr", Region: "首尔 Seoul", Name: "Seoul Relay (AWS ICN)", Host: "ec2.ap-northeast-2.amazonaws.com", Port: 443, Protocol: "tcp", Probe: "tcp"},
				{ID: "val-udp", Region: "UDP 链路检测", Name: "Cloudflare Edge UDP (1.0.0.1:53)", Host: "1.0.0.1", Port: 53, Protocol: "udp", Probe: "dns"},
			},
		},
		{
			ID:        "cs2-steam",
			Name:      "CS2 / Steam 国际服",
			Category:  "FPS",
			Icon:      "🔫",
			BuiltIn:   true,
			SplitMode: model.SplitModeHybrid,
			ProcessNames: []string{
				"cs2.exe",
				"dota2.exe",
				"steamwebhelper.exe",
			},
			ProcessPathRegex: []string{
				`(?i)\\steamapps\\common\\Counter-Strike Global Offensive\\.*\.exe$`,
			},
			GameCIDRs: []string{
				// Valve SDR (Steam Datagram Relay) core prefixes
				"155.133.224.0/19",
				"162.254.192.0/21",
				"185.25.180.0/22",
				"103.10.124.0/23",
				"103.28.54.0/23",
				"45.121.184.0/22",
			},
			GameDomains: []string{
				"steampowered.com",
				"steamcommunity.com",
				"steamgames.com",
			},
			BypassDownloadCDN: true,
			BypassDomestic:    true,
			ExcludeProcesses:  []string{"steam.exe"},
			Notes:             "精准匹配 cs2.exe 与 Valve SDR IP 段；默认排除 steam.exe 主进程下载流量，防止百 G 更新耗尽节点流量。",
			TestServers: []model.GameEndpoint{
				{ID: "cs2-hk", Region: "香港 Valve SDR", Name: "Steam Community / HK", Host: "api.steampowered.com", Port: 443, Protocol: "tcp", Probe: "tcp"},
				{ID: "cs2-tyo", Region: "东京 Tokyo", Name: "Tokyo Edge (AWS)", Host: "ec2.ap-northeast-1.amazonaws.com", Port: 443, Protocol: "tcp", Probe: "tcp"},
				{ID: "cs2-sgp", Region: "新加坡 Singapore", Name: "Singapore Edge (AWS)", Host: "ec2.ap-southeast-1.amazonaws.com", Port: 443, Protocol: "tcp", Probe: "tcp"},
				{ID: "cs2-fra", Region: "法兰克福 EU", Name: "Frankfurt Edge (AWS)", Host: "ec2.eu-central-1.amazonaws.com", Port: 443, Protocol: "tcp", Probe: "tcp"},
				{ID: "cs2-udp", Region: "UDP 链路", Name: "Google DNS UDP (8.8.8.8:53)", Host: "8.8.8.8", Port: 53, Protocol: "udp", Probe: "dns"},
			},
		},
		{
			ID:        "pubg",
			Name:      "PUBG: Battlegrounds",
			Category:  "Battle Royale",
			Icon:      "🪂",
			BuiltIn:   true,
			SplitMode: model.SplitModeHybrid,
			ProcessNames: []string{
				"TslGame.exe",
				"TslGame_BE.exe",
				"ExecPubg.exe",
				"BEService.exe",
			},
			ProcessPathRegex: []string{
				`(?i)\\PUBG\\TslGame\\Binaries\\.*\.exe$`,
			},
			GameCIDRs: []string{
				"13.124.0.0/15",
				"15.164.0.0/15",
				"52.78.0.0/15",
				"54.180.0.0/15",
				"13.228.0.0/15",
			},
			GameDomains: []string{
				"pubg.com",
				"krafton.com",
				"playbattlegrounds.com",
			},
			BypassDownloadCDN: true,
			BypassDomestic:    true,
			Notes:             "覆盖 TslGame.exe 与 BattlEye 服务进程，搭配日韩/亚服 AWS CIDR 兜底 UDP 对局包。",
			TestServers: []model.GameEndpoint{
				{ID: "pubg-kr", Region: "韩国/亚服 Seoul", Name: "AWS ap-northeast-2 (Seoul)", Host: "ec2.ap-northeast-2.amazonaws.com", Port: 443, Protocol: "tcp", Probe: "tcp"},
				{ID: "pubg-jp", Region: "日本 Tokyo", Name: "AWS ap-northeast-1 (Tokyo)", Host: "ec2.ap-northeast-1.amazonaws.com", Port: 443, Protocol: "tcp", Probe: "tcp"},
				{ID: "pubg-sea", Region: "东南亚 Singapore", Name: "AWS ap-southeast-1 (Singapore)", Host: "ec2.ap-southeast-1.amazonaws.com", Port: 443, Protocol: "tcp", Probe: "tcp"},
				{ID: "pubg-udp", Region: "UDP 链路", Name: "Quad9 UDP (9.9.9.9:53)", Host: "9.9.9.9", Port: 53, Protocol: "udp", Probe: "dns"},
			},
		},
		{
			ID:        "diablo4",
			Name:      "Diablo IV (暗黑破坏神4)",
			Category:  "ARPG",
			Icon:      "🔥",
			BuiltIn:   true,
			SplitMode: model.SplitModeHybrid,
			ProcessNames: []string{
				"Diablo IV.exe",
				"Battle.net.exe",
			},
			ProcessPathRegex: []string{
				`(?i)\\Diablo IV\\.*\.exe$`,
			},
			GameCIDRs: []string{
				"24.105.0.0/18",
				"137.221.64.0/18",
				"185.60.112.0/22",
				"34.80.0.0/15",
				"35.194.128.0/17",
				"35.201.64.0/18",
			},
			GameDomains: []string{
				"battle.net",
				"blizzard.com",
				"blz-contentstack.com",
			},
			GamePorts:         []int{1119, 3724, 6112, 6113},
			BypassDownloadCDN: true,
			BypassDomestic:    true,
			Notes:             "暗黑4 核心联机以 TCP (443/6112) 为主，精准匹配 Steam/战网版 Diablo IV.exe 与亚服/美服暴雪及 GCP 游戏段，绕过补丁下载 CDN。",
			TestServers: []model.GameEndpoint{
				{ID: "d4-tw", Region: "台湾/亚服 GCP", Name: "GCP Asia-East1 / Blizzard TW", Host: "us.api.blizzard.com", Port: 443, Protocol: "tcp", Probe: "https"},
				{ID: "d4-hk", Region: "香港 Hong Kong", Name: "AWS Hong Kong", Host: "ec2.ap-east-1.amazonaws.com", Port: 443, Protocol: "tcp", Probe: "https"},
				{ID: "d4-jp", Region: "东京 Tokyo", Name: "AWS Tokyo", Host: "ec2.ap-northeast-1.amazonaws.com", Port: 443, Protocol: "tcp", Probe: "https"},
				{ID: "d4-us", Region: "美西 US-West", Name: "AWS US-West", Host: "ec2.us-west-1.amazonaws.com", Port: 443, Protocol: "tcp", Probe: "https"},
			},
		},
		{
			ID:        "overwatch2",
			Name:      "Overwatch 2 (国际服)",
			Category:  "FPS",
			Icon:      "🛡️",
			BuiltIn:   true,
			SplitMode: model.SplitModeHybrid,
			ProcessNames: []string{
				"Overwatch.exe",
				"Battle.net.exe",
			},
			ProcessPathRegex: []string{
				`(?i)\\Overwatch\\_retail_\\.*\.exe$`,
			},
			GameCIDRs: []string{
				"24.105.0.0/18",
				"137.221.64.0/18",
				"185.60.112.0/22",
				"117.52.35.0/24",
				"210.242.235.0/24",
			},
			GameDomains: []string{
				"battle.net",
				"blizzard.com",
			},
			BypassDownloadCDN: true,
			BypassDomestic:    true,
			Notes:             "暴雪亚服/美服/欧服全链路加速，下载补丁时自动放行 CDN 直连。",
			TestServers: []model.GameEndpoint{
				{ID: "ow-kr", Region: "韩服 ICN1", Name: "Seoul AWS / KR Backbone", Host: "ec2.ap-northeast-2.amazonaws.com", Port: 443, Protocol: "tcp", Probe: "tcp"},
				{ID: "ow-tyo", Region: "日服 GTK1", Name: "Tokyo AWS / JP Backbone", Host: "ec2.ap-northeast-1.amazonaws.com", Port: 443, Protocol: "tcp", Probe: "tcp"},
				{ID: "ow-usw", Region: "美西 LAX1", Name: "US-West AWS", Host: "ec2.us-west-1.amazonaws.com", Port: 443, Protocol: "tcp", Probe: "tcp"},
			},
		},
		{
			ID:        "monster-hunter",
			Name:      "Monster Hunter / P2P 联机",
			Category:  "Action / P2P",
			Icon:      "🐉",
			BuiltIn:   true,
			SplitMode: model.SplitModeHybrid,
			ProcessNames: []string{
				"MonsterHunterWilds.exe",
				"MonsterHunterWorld.exe",
				"MonsterHunterRise.exe",
				"eldenring.exe",
				"GTA5.exe",
			},
			ProcessPathRegex: []string{
				`(?i)\\MonsterHunter.*\\.*\.exe$`,
			},
			GameCIDRs: []string{
				"155.133.224.0/19",
				"162.254.192.0/21",
			},
			GameDomains: []string{
				"capcom.com",
				"steampowered.com",
			},
			BypassDownloadCDN: true,
			BypassDomestic:    true,
			Notes:             "P2P 联机游戏极度依赖 Full-Cone NAT (NAT1)！启动前请先用「NAT 与全链路诊断」确认节点支持 NAT1。",
			TestServers: []model.GameEndpoint{
				{ID: "mh-jp", Region: "日本 Tokyo", Name: "Tokyo Relay", Host: "ec2.ap-northeast-1.amazonaws.com", Port: 443, Protocol: "tcp", Probe: "tcp"},
				{ID: "mh-hk", Region: "香港 HK", Name: "Hong Kong Relay", Host: "ec2.ap-east-1.amazonaws.com", Port: 443, Protocol: "tcp", Probe: "tcp"},
				{ID: "mh-stun", Region: "P2P UDP 穿透", Name: "STUN UDP Echo", Host: "1.1.1.1", Port: 53, Protocol: "udp", Probe: "dns"},
			},
		},
		{
			ID:                "global-tun",
			Name:              "通用全局加速 (绕过国内与局域网)",
			Category:          "General",
			Icon:              "🌐",
			BuiltIn:           true,
			SplitMode:         model.SplitModeGlobal,
			ProcessNames:      []string{},
			ProcessPathRegex:  []string{},
			GameCIDRs:         []string{},
			GameDomains:       []string{},
			BypassDownloadCDN: true,
			BypassDomestic:    true,
			Notes:             "适合小众外服游戏、主机共享或未收录进程的游戏：全部海外 TCP/UDP 走节点，国内与局域网直连。",
			TestServers: []model.GameEndpoint{
				{ID: "glb-hk", Region: "香港 Hong Kong", Name: "AWS Hong Kong", Host: "ec2.ap-east-1.amazonaws.com", Port: 443, Protocol: "tcp", Probe: "tcp"},
				{ID: "glb-jp", Region: "东京 Tokyo", Name: "AWS Tokyo", Host: "ec2.ap-northeast-1.amazonaws.com", Port: 443, Protocol: "tcp", Probe: "tcp"},
				{ID: "glb-sg", Region: "新加坡 Singapore", Name: "AWS Singapore", Host: "ec2.ap-southeast-1.amazonaws.com", Port: 443, Protocol: "tcp", Probe: "tcp"},
				{ID: "glb-us", Region: "美西 San Jose", Name: "AWS US-West", Host: "ec2.us-west-1.amazonaws.com", Port: 443, Protocol: "tcp", Probe: "tcp"},
				{ID: "glb-udp", Region: "UDP 基准", Name: "Cloudflare UDP (1.1.1.1:53)", Host: "1.1.1.1", Port: 53, Protocol: "udp", Probe: "dns"},
			},
		},
	}
}
