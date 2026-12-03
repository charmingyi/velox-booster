package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"velox-booster/internal/core"
	"velox-booster/internal/model"
	"velox-booster/internal/parser"
	"velox-booster/internal/probe"
	"velox-booster/internal/splittunnel"
	"velox-booster/internal/store"
	"velox-booster/internal/updater"
)

type Server struct {
	store     *store.Store
	manager   *core.Manager
	staticFS  fs.FS
	mux       *http.ServeMux
}

func NewServer(st *store.Store, mgr *core.Manager, staticFS fs.FS) *Server {
	s := &Server{
		store:    st,
		manager:  mgr,
		staticFS: staticFS,
		mux:      http.NewServeMux(),
	}
	s.registerRoutes()
	return s
}

func (s *Server) Handler() http.Handler {
	return withCORS(s.mux)
}

func (s *Server) registerRoutes() {
	// Status & Core lifecycle
	s.mux.HandleFunc("GET /api/status", s.handleStatus)
	s.mux.HandleFunc("POST /api/core/start", s.handleCoreStart)
	s.mux.HandleFunc("POST /api/core/stop", s.handleCoreStop)
	s.mux.HandleFunc("POST /api/core/download", s.handleCoreDownload)
	s.mux.HandleFunc("GET /api/core/logs", s.handleCoreLogs)
	s.mux.HandleFunc("GET /api/core/connections", s.handleCoreConnections)
	s.mux.HandleFunc("POST /api/core/preview-config", s.handlePreviewConfig)

	// Nodes
	s.mux.HandleFunc("GET /api/nodes", s.handleListNodes)
	s.mux.HandleFunc("POST /api/nodes/import", s.handleImportNodes)
	s.mux.HandleFunc("POST /api/nodes/manual", s.handleManualNode)
	s.mux.HandleFunc("PUT /api/nodes/{id}", s.handleUpdateNode)
	s.mux.HandleFunc("DELETE /api/nodes/{id}", s.handleDeleteNode)

	// Game Profiles & Split-Tunneling
	s.mux.HandleFunc("GET /api/profiles", s.handleListProfiles)
	s.mux.HandleFunc("POST /api/profiles", s.handleSaveProfile)
	s.mux.HandleFunc("DELETE /api/profiles/{id}", s.handleDeleteProfile)
	s.mux.HandleFunc("POST /api/profiles/import-rules", s.handleImportRules)
	s.mux.HandleFunc("POST /api/splittunnel/simulate", s.handleSimulateSplit)

	// OS discovery
	s.mux.HandleFunc("GET /api/system/processes", s.handleListProcesses)
	s.mux.HandleFunc("GET /api/system/games", s.handleDiscoverGames)

	// Diagnostics: UDP NAT Type & E2E Game Server Latency
	s.mux.HandleFunc("POST /api/probe/nat", s.handleProbeNAT)
	s.mux.HandleFunc("POST /api/probe/latency", s.handleProbeLatency)

	// Settings
	s.mux.HandleFunc("GET /api/settings", s.handleGetSettings)
	s.mux.HandleFunc("PUT /api/settings", s.handleSaveSettings)

	// In-App Self-Update
	s.mux.HandleFunc("GET /api/update/check", s.handleUpdateCheck)
	s.mux.HandleFunc("POST /api/update/apply", s.handleUpdateApply)

	// Embedded Web UI
	if s.staticFS != nil {
		fileServer := http.FileServer(http.FS(s.staticFS))
		s.mux.Handle("/", fileServer)
	}
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.manager.Status())
}

func (s *Server) handleCoreStart(w http.ResponseWriter, r *http.Request) {
	var req struct {
		NodeID    string `json:"node_id"`
		ProfileID string `json:"profile_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json: "+err.Error())
		return
	}
	if err := s.manager.Start(req.NodeID, req.ProfileID); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"status": s.manager.Status(),
	})
}

func (s *Server) handleCoreStop(w http.ResponseWriter, r *http.Request) {
	_ = s.manager.Stop()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"status": s.manager.Status(),
	})
}

func (s *Server) handleCoreDownload(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 120*time.Second)
	defer cancel()
	path, ver, err := s.manager.DownloadSingBox(ctx)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"path":    path,
		"version": ver,
		"status":  s.manager.Status(),
	})
}

func (s *Server) handleCoreLogs(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"logs": s.manager.Logs(),
	})
}

func (s *Server) handleCoreConnections(w http.ResponseWriter, r *http.Request) {
	data, err := s.manager.FetchClashConnections()
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "无法读取实时连接流: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, data)
}

func (s *Server) handlePreviewConfig(w http.ResponseWriter, r *http.Request) {
	var req struct {
		NodeID    string `json:"node_id"`
		ProfileID string `json:"profile_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	profile, ok := s.store.GetProfile(req.ProfileID)
	if !ok {
		writeErr(w, http.StatusNotFound, "未找到游戏配置")
		return
	}
	node, ok := s.store.GetNode(req.NodeID)
	if !ok {
		// Provide a placeholder preview node so users can inspect split-tunnel rules even before importing a node.
		node = model.ProxyNode{
			ID:       "preview",
			Name:     "示例节点 (请导入您的自备节点)",
			Protocol: model.ProtoVLESS,
			Server:   "your-vps.example.com",
			Port:     443,
			UUID:     "00000000-0000-0000-0000-000000000000",
			TLS:      true,
			Reality:  true,
		}
	}
	var relayPtr *model.ProxyNode
	if node.DetourNodeID != "" && node.DetourNodeID != node.ID {
		if rn, ok := s.store.GetNode(node.DetourNodeID); ok {
			relayPtr = &rn
		}
	}
	cfgJSON, err := splittunnel.CompileSingBoxJSON(node, profile, s.store.GetSettings(), relayPtr)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"config_json": cfgJSON,
	})
}

func (s *Server) handleListNodes(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"nodes": s.store.ListNodes(),
	})
}

func (s *Server) handleImportNodes(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Raw    string `json:"raw"`
		Group  string `json:"group"`
		SubURL string `json:"sub_url"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	raw := strings.TrimSpace(req.Raw)
	if raw == "" && strings.TrimSpace(req.SubURL) != "" {
		client := &http.Client{Timeout: 15 * time.Second}
		resp, err := client.Get(strings.TrimSpace(req.SubURL))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "拉取订阅失败: "+err.Error())
			return
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "读取订阅内容失败: "+err.Error())
			return
		}
		raw = string(b)
		if req.Group == "" {
			req.Group = "订阅导入"
		}
	}

	nodes, parseErrs := parser.ParseBatch(raw, req.Group)
	if len(nodes) == 0 {
		msg := "未解析出有效节点"
		if len(parseErrs) > 0 {
			msg += ": " + strings.Join(parseErrs, "; ")
		}
		writeErr(w, http.StatusBadRequest, msg)
		return
	}

	added, err := s.store.AddNodes(nodes)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"added":  added,
		"errors": parseErrs,
		"nodes":  s.store.ListNodes(),
	})
}

func (s *Server) handleManualNode(w http.ResponseWriter, r *http.Request) {
	var node model.ProxyNode
	if err := json.NewDecoder(r.Body).Decode(&node); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if node.Server == "" || node.Port <= 0 || node.Protocol == "" {
		writeErr(w, http.StatusBadRequest, "请填写协议、服务器地址与端口")
		return
	}
	if node.Name == "" {
		node.Name = fmt.Sprintf("%s-%s:%d", strings.ToUpper(string(node.Protocol)), node.Server, node.Port)
	}
	added, err := s.store.AddNodes([]model.ProxyNode{node})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"node":  added[0],
		"nodes": s.store.ListNodes(),
	})
}

func (s *Server) handleUpdateNode(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	orig, ok := s.store.GetNode(id)
	if !ok {
		writeErr(w, http.StatusNotFound, "节点不存在")
		return
	}
	var patch struct {
		Name              *string `json:"name"`
		UDPOverTCP        *bool   `json:"udp_over_tcp"`
		UDPOverTCPVersion *int    `json:"udp_over_tcp_version"`
		UDPFragment       *bool   `json:"udp_fragment"`
		DetourNodeID      *string `json:"detour_node_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if patch.Name != nil && strings.TrimSpace(*patch.Name) != "" {
		orig.Name = strings.TrimSpace(*patch.Name)
	}
	if patch.UDPOverTCP != nil {
		orig.UDPOverTCP = *patch.UDPOverTCP
	}
	if patch.UDPOverTCPVersion != nil {
		orig.UDPOverTCPVersion = *patch.UDPOverTCPVersion
	}
	if patch.UDPFragment != nil {
		orig.UDPFragment = *patch.UDPFragment
	}
	if patch.DetourNodeID != nil {
		if *patch.DetourNodeID == id {
			writeErr(w, http.StatusBadRequest, "前置中转节点不能指向自己")
			return
		}
		orig.DetourNodeID = *patch.DetourNodeID
	}
	if err := s.store.UpdateNode(orig); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"node":  orig,
		"nodes": s.store.ListNodes(),
	})
}

func (s *Server) handleDeleteNode(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.store.DeleteNode(id); err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":    true,
		"nodes": s.store.ListNodes(),
	})
}

func (s *Server) handleListProfiles(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"profiles": s.store.ListProfiles(),
	})
}

func (s *Server) handleSaveProfile(w http.ResponseWriter, r *http.Request) {
	var p model.GameProfile
	if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(p.Name) == "" {
		writeErr(w, http.StatusBadRequest, "游戏名称不能为空")
		return
	}
	saved, err := s.store.SaveProfile(p)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"profile":  saved,
		"profiles": s.store.ListProfiles(),
	})
}

func (s *Server) handleDeleteProfile(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.store.DeleteProfile(id); err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"profiles": s.store.ListProfiles(),
	})
}

func (s *Server) handleImportRules(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Content   string `json:"content"`
		ProfileID string `json:"profile_id"`
		Mode      string `json:"mode"` // "merge" or "replace"
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	pack := splittunnel.ParseNetchOrSSTapRules(req.Content)
	if len(pack.CIDRs) == 0 {
		writeErr(w, http.StatusBadRequest, "未解析到有效 IP/CIDR 规则")
		return
	}

	var updated *model.GameProfile
	if req.ProfileID != "" {
		if p, ok := s.store.GetProfile(req.ProfileID); ok {
			if req.Mode == "replace" {
				p.GameCIDRs = pack.CIDRs
			} else {
				seen := map[string]bool{}
				for _, c := range p.GameCIDRs {
					seen[c] = true
				}
				for _, c := range pack.CIDRs {
					if !seen[c] {
						seen[c] = true
						p.GameCIDRs = append(p.GameCIDRs, c)
					}
				}
			}
			saved, err := s.store.SaveProfile(p)
			if err == nil {
				updated = &saved
			}
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"parsed":  pack,
		"profile": updated,
	})
}

func (s *Server) handleSimulateSplit(w http.ResponseWriter, r *http.Request) {
	var req model.RuleSimRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	profile, ok := s.store.GetProfile(req.ProfileID)
	if !ok {
		writeErr(w, http.StatusNotFound, "未找到所选游戏分流配置")
		return
	}
	proxyServer := ""
	settings := s.store.GetSettings()
	if node, ok := s.store.GetNode(settings.SelectedNodeID); ok {
		proxyServer = node.Server
	}
	res := splittunnel.Simulate(req, profile, proxyServer)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleListProcesses(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"processes": core.ListRunningProcesses(),
	})
}

func (s *Server) handleDiscoverGames(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"games": core.DiscoverInstalledGames(),
	})
}

func (s *Server) handleProbeNAT(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Mode       string `json:"mode"` // "direct" or "proxy"
		NodeID     string `json:"node_id"`
		STUNServer string `json:"stun_server"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	settings := s.store.GetSettings()
	servers := settings.STUNServers
	if strings.TrimSpace(req.STUNServer) != "" {
		servers = append([]string{strings.TrimSpace(req.STUNServer)}, servers...)
	}

	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()

	if req.Mode == "proxy" && req.NodeID != "" {
		node, ok := s.store.GetNode(req.NodeID)
		if !ok {
			writeErr(w, http.StatusNotFound, "未找到所选节点")
			return
		}
		socksCfg, getLogs, cleanup, err := s.manager.AcquireNodeSocksTunnel(ctx, node)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		defer cleanup()

		res := probe.RunNATTest(ctx, servers, socksCfg, node.ID, node.Name)
		if !res.UDPSupported {
			// Run a quick TCP sanity check through the same SOCKS5 tunnel to distinguish
			// "node unreachable / wrong password" from "TCP works, only UDP blocked".
			tcpCtx, tcpCancel := context.WithTimeout(ctx, 4*time.Second)
			conn, tcpRTT, tcpErr := probe.DialSocks5TCP(tcpCtx, *socksCfg, "1.1.1.1", 443)
			tcpCancel()
			if tcpErr == nil {
				_ = conn.Close()
				res.Steps = append(res.Steps, model.STUNStepTrace{
					Step:      "TCP 连通对照检测 (验证节点密码/路由)",
					Target:    "1.1.1.1:443",
					Success:   true,
					LatencyMs: tcpRTT.Milliseconds(),
					Detail:    "经节点 TCP 连通正常！说明节点地址/密码/路由均正确，仅 UDP 数据包未收到回包（可能是家用路由器/光猫 IPv6 防火墙或宽带拦截了该端口 UDP，可切手机热点对比验证）",
				})
			} else {
				res.Steps = append(res.Steps, model.STUNStepTrace{
					Step:    "TCP 连通对照检测 (验证节点密码/路由)",
					Target:  "1.1.1.1:443",
					Success: false,
					Detail:  fmt.Sprintf("经节点 TCP 也无法连通 (%v)！请检查节点密码/加密方式、插件参数或本机到节点的 IPv4/IPv6 连通性", tcpErr),
				})
			}
		}
		res.CoreLogs = getLogs()
		if !res.UDPSupported {
			enrichNATFailureAdvice(&res, node)
		}
		s.store.UpdateNodeProbe(node.ID, 0, string(res.NATType))
		writeJSON(w, http.StatusOK, res)
		return
	}

	res := probe.RunNATTest(ctx, servers, nil, "", "")
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleProbeLatency(w http.ResponseWriter, r *http.Request) {
	var req struct {
		NodeID         string              `json:"node_id"`
		ProfileID      string              `json:"profile_id"`
		CustomEndpoint *model.GameEndpoint `json:"custom_endpoint"`
		Samples        int                 `json:"samples"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Samples <= 0 {
		req.Samples = 4
	}

	var endpoints []model.GameEndpoint
	if req.CustomEndpoint != nil && req.CustomEndpoint.Host != "" && req.CustomEndpoint.Port > 0 {
		ep := *req.CustomEndpoint
		if ep.Name == "" {
			ep.Name = fmt.Sprintf("%s:%d", ep.Host, ep.Port)
		}
		if ep.Region == "" {
			ep.Region = "自定义目标"
		}
		if ep.Protocol == "" {
			ep.Protocol = "tcp"
		}
		endpoints = []model.GameEndpoint{ep}
	} else {
		profile, ok := s.store.GetProfile(req.ProfileID)
		if !ok {
			writeErr(w, http.StatusNotFound, "未找到游戏配置")
			return
		}
		endpoints = profile.TestServers
	}

	ctx, cancel := context.WithTimeout(r.Context(), 35*time.Second)
	defer cancel()

	var nodePtr *model.ProxyNode
	var socksCfg *probe.Socks5Config
	cleanup := func() {}

	if req.NodeID != "" {
		node, ok := s.store.GetNode(req.NodeID)
		if !ok {
			writeErr(w, http.StatusNotFound, "未找到所选节点")
			return
		}
		nodePtr = &node
		var err error
		socksCfg, _, cleanup, err = s.manager.AcquireNodeSocksTunnel(ctx, node)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		defer cleanup()
	}

	results := make([]model.E2ELatencyResult, len(endpoints))
	var wg sync.WaitGroup
	for i, ep := range endpoints {
		wg.Add(1)
		go func(idx int, target model.GameEndpoint) {
			defer wg.Done()
			results[idx] = probe.MeasureE2ELatency(ctx, target, nodePtr, socksCfg, req.Samples)
		}(i, ep)
	}
	wg.Wait()

	// Cache best observed E2E or first-hop latency on node
	if nodePtr != nil {
		bestMs := 0
		for _, r := range results {
			if r.EndToEndProxy.Available && (bestMs == 0 || int(r.EndToEndProxy.AvgMs) < bestMs) {
				bestMs = int(r.EndToEndProxy.AvgMs)
			} else if bestMs == 0 && r.FirstHopLocalToNode.Available {
				bestMs = int(r.FirstHopLocalToNode.AvgMs)
			}
		}
		if bestMs > 0 {
			s.store.UpdateNodeProbe(nodePtr.ID, bestMs, "")
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"results": results,
	})
}

func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.store.GetSettings())
}

func (s *Server) handleSaveSettings(w http.ResponseWriter, r *http.Request) {
	var next model.AppSettings
	if err := json.NewDecoder(r.Body).Decode(&next); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.store.SaveSettings(next); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.store.GetSettings())
}

func (s *Server) activeLocalSocksAddr() string {
	st := s.manager.Status()
	if st.Running {
		port := s.store.GetSettings().LocalSocksPort
		if port > 0 {
			return fmt.Sprintf("127.0.0.1:%d", port)
		}
	}
	return ""
}

func (s *Server) handleUpdateCheck(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	info, err := updater.Check(ctx, s.activeLocalSocksAddr())
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, info)
}

func (s *Server) handleUpdateApply(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 130*time.Second)
	defer cancel()

	socksAddr := s.activeLocalSocksAddr()
	info, err := updater.Check(ctx, socksAddr)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	if !info.HasUpdate {
		writeJSON(w, http.StatusOK, updater.ApplyResult{
			OK:         true,
			NewVersion: info.CurrentVersion,
			Restarting: false,
			Message:    "当前已是最新版本 (" + info.CurrentVersion + ")",
		})
		return
	}

	res, triggerSwap, err := updater.DownloadAndStage(ctx, info, socksAddr)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	// Stop sing-box cleanly before exiting so WinTUN & files unlock cleanly on Windows.
	_ = s.manager.Stop()
	if err := triggerSwap(); err != nil {
		writeErr(w, http.StatusInternalServerError, "启动自动替换脚本失败: "+err.Error())
		return
	}

	writeJSON(w, http.StatusOK, res)
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}

	// Give the HTTP response a moment to reach the browser, then exit so the updater script swaps & relaunches.
	go func() {
		time.Sleep(450 * time.Millisecond)
		os.Exit(0)
	}()
}

func enrichNATFailureAdvice(res *model.NATTestResult, node model.ProxyNode) {
	// Filter out benign probe-socks readiness check EOF lines before checking for real errors.
	var realLines []string
	for _, line := range res.CoreLogs {
		low := strings.ToLower(line)
		if strings.Contains(low, "probe-socks]: connection closed: eof") {
			continue
		}
		realLines = append(realLines, low)
	}
	joined := strings.Join(realLines, "\n")

	if strings.Contains(joined, "unreachable") || strings.Contains(joined, "no route to host") || strings.Contains(joined, "unreachable network") {
		res.GamingVerdict = "无法连接到代理节点服务器（常见于纯 IPv6 节点但本机无 IPv6）"
		res.Advice = fmt.Sprintf("底层 sing-box 无法拨号到节点 %s:%d（network unreachable）。若这是纯 IPv6 入口节点（如仅含 AAAA 记录），手机 5G 可连通但无 IPv6 的 Windows 电脑/路由器会无法连接，请检查本机 IPv6 或更换 IPv4 入口节点。", node.Server, node.Port)
		return
	}
	if strings.Contains(joined, "decrypt") || strings.Contains(joined, "cipher") || strings.Contains(joined, "bad key") || strings.Contains(joined, "authentication failed") {
		res.GamingVerdict = "节点握手/加密校验异常"
		res.Advice = "下方 sing-box 底层日志检测到握手或加密错误，请核对节点密码、加密方式或是否需要插件参数。"
		return
	}
	if node.Protocol == model.ProtoShadowsocks && !node.UDPOverTCP && node.DetourNodeID == "" {
		res.Advice = "若该节点 TCP 延迟很低但原生 UDP 不通，可点击「TCP转UDP / 链式中转」：① 开启 Shadowsocks UoT (UDP over TCP，需服务端支持)；② 或将此低延迟节点设为另一个支持 UDP 的 VLESS/Trojan/VMess 落地节点的「前置中转 (detour)」，全程走 TCP 转发实现 Full-Cone UDP！"
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"error": msg})
}

func withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}
