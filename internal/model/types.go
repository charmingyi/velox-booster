package model

import "time"

// Protocol identifies a supported self-hosted proxy node protocol.
type Protocol string

const (
	ProtoVLESS       Protocol = "vless"
	ProtoVMess       Protocol = "vmess"
	ProtoTrojan      Protocol = "trojan"
	ProtoShadowsocks Protocol = "shadowsocks"
	ProtoHysteria2   Protocol = "hysteria2"
	ProtoTUIC        Protocol = "tuic"
	ProtoSOCKS5      Protocol = "socks5"
	ProtoWireGuard   Protocol = "wireguard"
)

// ProxyNode represents an imported self-hosted proxy node.
type ProxyNode struct {
	ID         string            `json:"id"`
	Name       string            `json:"name"`
	Protocol   Protocol          `json:"protocol"`
	Server     string            `json:"server"`
	Port       int               `json:"port"`
	UDP        bool              `json:"udp"`
	RawURI     string            `json:"raw_uri,omitempty"`
	Group      string            `json:"group,omitempty"`
	CreatedAt  time.Time         `json:"created_at"`

	// Auth / credentials
	UUID              string `json:"uuid,omitempty"`
	Password          string `json:"password,omitempty"`
	Username          string `json:"username,omitempty"`
	Method            string `json:"method,omitempty"`               // Shadowsocks cipher
	UDPOverTCP        bool   `json:"udp_over_tcp,omitempty"`         // Shadowsocks UoT (sing-box UDP over TCP)
	UDPOverTCPVersion int    `json:"udp_over_tcp_version,omitempty"` // 0/2 = v2 (default), 1 = v1
	UDPFragment       bool   `json:"udp_fragment,omitempty"`         // Enable UDP fragmentation on outbound dialer
	DetourNodeID      string `json:"detour_node_id,omitempty"`       // Optional front-end relay node ID (chained TCP->UDP)
	Flow              string `json:"flow,omitempty"`                 // VLESS xtls-rprx-vision
	AlterID  int    `json:"alter_id,omitempty"`
	Security string `json:"security,omitempty"` // vmess cipher

	// Transport
	Network     string            `json:"network,omitempty"`      // tcp, ws, grpc, h2, httpupgrade
	Path        string            `json:"path,omitempty"`         // ws/h2 path or grpc serviceName
	Host        string            `json:"host,omitempty"`         // ws/h2 Host header
	Headers     map[string]string `json:"headers,omitempty"`

	// TLS / Reality
	TLS             bool     `json:"tls,omitempty"`
	SNI             string   `json:"sni,omitempty"`
	Fingerprint     string   `json:"fingerprint,omitempty"`
	ALPN            []string `json:"alpn,omitempty"`
	AllowInsecure   bool     `json:"allow_insecure,omitempty"`
	Reality         bool     `json:"reality,omitempty"`
	RealityPubKey   string   `json:"reality_public_key,omitempty"`
	RealityShortID  string   `json:"reality_short_id,omitempty"`

	// Hysteria2 / TUIC specific
	ObfsType     string `json:"obfs_type,omitempty"`
	ObfsPassword string `json:"obfs_password,omitempty"`
	UpMbps       int    `json:"up_mbps,omitempty"`
	DownMbps     int    `json:"down_mbps,omitempty"`
	Congestion   string `json:"congestion,omitempty"`

	// Cached last probe summary
	LastLatencyMs int    `json:"last_latency_ms,omitempty"`
	LastNATType   string `json:"last_nat_type,omitempty"`
}

// SplitMode defines how game traffic is separated from non-game traffic.
type SplitMode string

const (
	SplitModeHybrid  SplitMode = "hybrid"  // Recommended: Process + Game Directory + Game CIDR fallback + Domestic/CDN Bypass
	SplitModeProcess SplitMode = "process" // Process & directory matching only (like Netch Process mode)
	SplitModeCIDR    SplitMode = "cidr"    // IP-CIDR routing only (like SSTap / Netch Rule mode)
	SplitModeGlobal  SplitMode = "global"  // Full TUN proxy (excludes LAN & proxy server, optional CN bypass)
)

// GameProfile defines split-tunnel rules and test endpoints for a specific game.
type GameProfile struct {
	ID                 string         `json:"id"`
	Name               string         `json:"name"`
	Category           string         `json:"category"` // FPS, MOBA, Battle Royale, Action, Sandbox, Custom
	Icon               string         `json:"icon"`
	BuiltIn            bool           `json:"built_in"`
	SplitMode          SplitMode      `json:"split_mode"`
	ProcessNames       []string       `json:"process_names"`
	ProcessPathRegex   []string       `json:"process_path_regex"`
	GameCIDRs          []string       `json:"game_cidrs"`
	GameDomains        []string       `json:"game_domains"`
	GamePorts          []int          `json:"game_ports,omitempty"`
	BypassDownloadCDN  bool           `json:"bypass_download_cdn"`
	BypassDomestic     bool           `json:"bypass_domestic"`
	ExcludeProcesses   []string       `json:"exclude_processes,omitempty"`
	TestServers        []GameEndpoint `json:"test_servers"`
	Notes              string         `json:"notes,omitempty"`
}

// GameEndpoint represents a real game region endpoint for E2E latency testing.
type GameEndpoint struct {
	ID       string `json:"id"`
	Region   string `json:"region"`
	Name     string `json:"name"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Protocol string `json:"protocol"` // "tcp" or "udp"
	Probe    string `json:"probe"`    // "tcp", "dns", "stun", "a2s"
}

// AppSettings stores user-configurable runtime settings.
type AppSettings struct {
	SingBoxPath        string   `json:"sing_box_path"`
	TunInterfaceName   string   `json:"tun_interface_name"`
	TunAddress         string   `json:"tun_address"`
	TunMTU             int      `json:"tun_mtu"`
	TunStack           string   `json:"tun_stack"` // "system", "gvisor", "mixed"
	StrictRoute        bool     `json:"strict_route"`
	LocalSocksPort     int      `json:"local_socks_port"`
	ClashAPIPort       int      `json:"clash_api_port"`
	DirectDNS          string   `json:"direct_dns"`
	RemoteDNS          string   `json:"remote_dns"`
	STUNServers        []string `json:"stun_servers"`
	SelectedNodeID     string   `json:"selected_node_id"`
	SelectedProfileID  string   `json:"selected_profile_id"`
	EnableFakeIP       bool     `json:"enable_fake_ip"`
	EnableFullConeUDP  bool     `json:"enable_full_cone_udp"`
}

// NATType classifies RFC 3489 / RFC 5780 UDP NAT behavior.
type NATType string

const (
	NATOpenInternet       NATType = "Open Internet (NAT0)"
	NATFullCone           NATType = "Full Cone (NAT1)"
	NATRestrictedCone     NATType = "Restricted Cone (NAT2)"
	NATPortRestrictedCone NATType = "Port Restricted Cone (NAT3)"
	NATSymmetric          NATType = "Symmetric NAT (NAT4)"
	NATSymmetricFirewall  NATType = "Symmetric UDP Firewall"
	NATUDPBlocked         NATType = "UDP Blocked"
	NATUnknown            NATType = "Unknown"
)

// STUNStepTrace records each RFC 3489 probe step for transparency.
type STUNStepTrace struct {
	Step       string `json:"step"`
	Target     string `json:"target"`
	Success    bool   `json:"success"`
	MappedAddr string `json:"mapped_addr,omitempty"`
	LatencyMs  int64  `json:"latency_ms"`
	Detail     string `json:"detail"`
}

// NATTestResult holds the full diagnostic result of a UDP NAT test.
type NATTestResult struct {
	Mode              string          `json:"mode"` // "direct" or "proxy"
	NodeID            string          `json:"node_id,omitempty"`
	NodeName          string          `json:"node_name,omitempty"`
	STUNServer        string          `json:"stun_server"`
	NATType           NATType         `json:"nat_type"`
	NATGrade          string          `json:"nat_grade"` // "S", "A", "B", "D", "F"
	MappingBehavior   string          `json:"mapping_behavior"`
	FilteringBehavior string          `json:"filtering_behavior"`
	LocalAddr         string          `json:"local_addr"`
	ExternalAddr      string          `json:"external_addr"`
	ChangedServer     string          `json:"changed_server,omitempty"`
	UDPSupported      bool            `json:"udp_supported"`
	GamingVerdict     string          `json:"gaming_verdict"`
	Advice            string          `json:"advice"`
	DurationMs        int64           `json:"duration_ms"`
	Steps             []STUNStepTrace `json:"steps"`
	CoreLogs          []string        `json:"core_logs,omitempty"`
	TestedAt          time.Time       `json:"tested_at"`
	Error             string          `json:"error,omitempty"`
}

// SegmentStats holds latency/jitter/loss statistics for a single path.
type SegmentStats struct {
	Available  bool    `json:"available"`
	Sent       int     `json:"sent"`
	Received   int     `json:"received"`
	LossPct    float64 `json:"loss_pct"`
	MinMs      float64 `json:"min_ms"`
	AvgMs      float64 `json:"avg_ms"`
	MaxMs      float64 `json:"max_ms"`
	JitterMs   float64 `json:"jitter_ms"`
	SamplesMs  []float64 `json:"samples_ms"`
	Error      string  `json:"error,omitempty"`
}

// E2ELatencyResult holds the full-chain game server latency comparison.
type E2ELatencyResult struct {
	Endpoint           GameEndpoint `json:"endpoint"`
	NodeID             string       `json:"node_id,omitempty"`
	NodeName           string       `json:"node_name,omitempty"`
	Direct             SegmentStats `json:"direct"`
	FirstHopLocalToNode SegmentStats `json:"first_hop_local_to_node"`
	EndToEndProxy      SegmentStats `json:"end_to_end_proxy"`
	EstSecondHopMs     float64      `json:"est_second_hop_ms"`
	GainMs             float64      `json:"gain_ms"` // positive means faster via proxy
	LossDeltaPct       float64      `json:"loss_delta_pct"` // positive means less packet loss via proxy
	Verdict            string       `json:"verdict"`
	TestedAt           time.Time    `json:"tested_at"`
}

// RuleSimRequest simulates a packet/connection against the active split-tunnel profile.
type RuleSimRequest struct {
	ProfileID   string `json:"profile_id"`
	ProcessName string `json:"process_name"`
	ProcessPath string `json:"process_path"`
	DestIP      string `json:"dest_ip"`
	DestDomain  string `json:"dest_domain"`
	DestPort    int    `json:"dest_port"`
	Protocol    string `json:"protocol"` // tcp or udp
}

// RuleSimResult explains exactly which split-tunnel layer matched and why.
type RuleSimResult struct {
	Action       string   `json:"action"` // "PROXY", "DIRECT", "BLOCK"
	MatchedLayer string   `json:"matched_layer"`
	MatchedRule  string   `json:"matched_rule"`
	Reason       string   `json:"reason"`
	EvaluatedLog []string `json:"evaluated_log"`
}

// CoreStatus describes the live accelerator daemon state.
type CoreStatus struct {
	AppVersion        string     `json:"app_version"`
	Running           bool       `json:"running"`
	CoreInstalled     bool       `json:"core_installed"`
	CoreVersion       string     `json:"core_version,omitempty"`
	CorePath          string     `json:"core_path"`
	IsAdmin           bool       `json:"is_admin"`
	OS                string     `json:"os"`
	ActiveNodeID      string     `json:"active_node_id,omitempty"`
	ActiveNodeName    string     `json:"active_node_name,omitempty"`
	ActiveProfileID   string     `json:"active_profile_id,omitempty"`
	ActiveProfileName string     `json:"active_profile_name,omitempty"`
	ActiveSplitMode   SplitMode  `json:"active_split_mode,omitempty"`
	StartedAt         *time.Time `json:"started_at,omitempty"`
	UptimeSec         int64      `json:"uptime_sec"`
	LastError         string     `json:"last_error,omitempty"`
	ConfigPath        string     `json:"config_path,omitempty"`
}

// ProcessInfo represents a discovered running OS process.
type ProcessInfo struct {
	PID  int    `json:"pid"`
	Name string `json:"name"`
	Path string `json:"path"`
}

// DiscoveredGame represents a game installation found on disk.
type DiscoveredGame struct {
	Name      string   `json:"name"`
	Platform  string   `json:"platform"` // Steam, Riot, Epic, Battle.net, EA, Xbox
	InstallDir string  `json:"install_dir"`
	ExeNames  []string `json:"exe_names"`
}
