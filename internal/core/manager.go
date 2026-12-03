package core

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	"velox-booster/internal/model"
	"velox-booster/internal/platform"
	"velox-booster/internal/probe"
	"velox-booster/internal/splittunnel"
	"velox-booster/internal/store"
	"velox-booster/internal/version"
)

// Manager supervises the sing-box proxy core, logs, ephemeral probe tunnels,
// live Clash API telemetry, and binary downloads.
type Manager struct {
	mu            sync.RWMutex
	store         *store.Store
	binDir        string
	cmd           *exec.Cmd
	running       bool
	startedAt     *time.Time
	activeNode    model.ProxyNode
	activeProfile model.GameProfile
	configPath    string
	lastError     string
	logs          []string
	maxLogs       int
}

func NewManager(st *store.Store, binDir string) *Manager {
	_ = os.MkdirAll(binDir, 0o755)
	return &Manager{
		store:   st,
		binDir:  binDir,
		maxLogs: 250,
	}
}

// ResolveCorePath finds sing-box binary in settings, local binDir, current dir, or PATH.
func (m *Manager) ResolveCorePath() string {
	settings := m.store.GetSettings()
	if settings.SingBoxPath != "" {
		if _, err := os.Stat(settings.SingBoxPath); err == nil {
			return settings.SingBoxPath
		}
	}
	binName := platform.SingBoxBinaryName()
	candidates := []string{
		filepath.Join(m.binDir, binName),
		filepath.Join(".", binName),
		filepath.Join(".", "bin", binName),
	}
	for _, c := range candidates {
		if abs, err := filepath.Abs(c); err == nil {
			if _, err := os.Stat(abs); err == nil {
				return abs
			}
		}
	}
	if p, err := exec.LookPath(binName); err == nil {
		return p
	}
	return filepath.Join(m.binDir, binName)
}

func (m *Manager) CoreVersion(corePath string) (bool, string) {
	if corePath == "" {
		return false, ""
	}
	if _, err := os.Stat(corePath); err != nil {
		return false, ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, corePath, "version").CombinedOutput()
	if err != nil {
		return true, "installed"
	}
	firstLine := strings.TrimSpace(strings.Split(string(out), "\n")[0])
	return true, firstLine
}

func (m *Manager) Status() model.CoreStatus {
	m.mu.RLock()
	defer m.mu.RUnlock()
	corePath := m.ResolveCorePath()
	installed, ver := m.CoreVersion(corePath)

	st := model.CoreStatus{
		AppVersion:    version.Current,
		Running:       m.running,
		CoreInstalled: installed,
		CoreVersion:   ver,
		CorePath:      corePath,
		IsAdmin:       platform.IsAdmin(),
		OS:            runtime.GOOS,
		LastError:     m.lastError,
		ConfigPath:    m.configPath,
	}
	if m.running {
		st.ActiveNodeID = m.activeNode.ID
		st.ActiveNodeName = m.activeNode.Name
		st.ActiveProfileID = m.activeProfile.ID
		st.ActiveProfileName = m.activeProfile.Name
		st.ActiveSplitMode = m.activeProfile.SplitMode
		st.StartedAt = m.startedAt
		if m.startedAt != nil {
			st.UptimeSec = int64(time.Since(*m.startedAt).Seconds())
		}
	}
	return st
}

func (m *Manager) Logs() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]string, len(m.logs))
	copy(out, m.logs)
	return out
}

var ansiEscapeRe = regexp.MustCompile(`\x1b\[[0-9;]*[a-zA-Z]`)

func (m *Manager) appendLog(line string) {
	clean := ansiEscapeRe.ReplaceAllString(line, "")
	m.mu.Lock()
	defer m.mu.Unlock()
	ts := time.Now().Format("15:04:05")
	m.logs = append(m.logs, fmt.Sprintf("[%s] %s", ts, clean))
	if len(m.logs) > m.maxLogs {
		m.logs = m.logs[len(m.logs)-m.maxLogs:]
	}
}

// Start compiles the sing-box WinTUN + Split-Tunnel config and launches sing-box.
func (m *Manager) Start(nodeID, profileID string) error {
	m.mu.Lock()
	if m.running {
		m.mu.Unlock()
		_ = m.Stop()
		m.mu.Lock()
	}

	node, ok := m.store.GetNode(nodeID)
	if !ok {
		m.mu.Unlock()
		return errors.New("未找到所选节点，请先导入自备节点")
	}
	profile, ok := m.store.GetProfile(profileID)
	if !ok {
		m.mu.Unlock()
		return errors.New("未找到所选游戏分流方案")
	}

	corePath := m.ResolveCorePath()
	if _, err := os.Stat(corePath); err != nil {
		m.mu.Unlock()
		return fmt.Errorf("未检测到 sing-box 核心 (%s)，请先点击「一键下载内核」或手动放入 bin 目录", corePath)
	}

	settings := m.store.GetSettings()
	var relayPtr *model.ProxyNode
	if node.DetourNodeID != "" && node.DetourNodeID != node.ID {
		if rn, ok := m.store.GetNode(node.DetourNodeID); ok {
			relayPtr = &rn
		}
	}
	cfgJSON, err := splittunnel.CompileSingBoxJSON(node, profile, settings, relayPtr)
	if err != nil {
		m.mu.Unlock()
		return fmt.Errorf("编译配置失败: %w", err)
	}

	cfgPath := filepath.Join(m.store.DataDir(), "runtime-singbox.json")
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o644); err != nil {
		m.mu.Unlock()
		return fmt.Errorf("写入运行配置失败: %w", err)
	}

	cmd := exec.Command(corePath, "run", "-c", cfgPath)
	stdout, _ := cmd.StdoutPipe()
	stderr, _ := cmd.StderrPipe()

	if err := cmd.Start(); err != nil {
		m.lastError = err.Error()
		m.mu.Unlock()
		return fmt.Errorf("启动 sing-box 失败: %w", err)
	}

	now := time.Now().UTC()
	m.cmd = cmd
	m.running = true
	m.startedAt = &now
	m.activeNode = node
	m.activeProfile = profile
	m.configPath = cfgPath
	m.lastError = ""
	m.mu.Unlock()

	m.appendLog(fmt.Sprintf("已启动加速引擎 | 节点: %s (%s) | 游戏: %s [%s 模式]", node.Name, node.Protocol, profile.Name, profile.SplitMode))

	go m.streamLogs(stdout)
	go m.streamLogs(stderr)
	go func(c *exec.Cmd) {
		err := c.Wait()
		m.mu.Lock()
		if m.cmd == c {
			m.running = false
			m.cmd = nil
			if err != nil {
				m.lastError = "核心进程已退出: " + err.Error()
			}
		}
		m.mu.Unlock()
		if err != nil {
			m.appendLog("sing-box 异常退出: " + err.Error())
		} else {
			m.appendLog("sing-box 已停止")
		}
	}(cmd)

	// Persist selected node & profile
	settings.SelectedNodeID = nodeID
	settings.SelectedProfileID = profileID
	_ = m.store.SaveSettings(settings)

	return nil
}

func (m *Manager) Stop() error {
	m.mu.Lock()
	cmd := m.cmd
	m.running = false
	m.cmd = nil
	m.mu.Unlock()

	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
		m.appendLog("已停止游戏加速")
	}
	return nil
}

func (m *Manager) streamLogs(r io.Reader) {
	if r == nil {
		return
	}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line != "" {
			m.appendLog(line)
		}
	}
}

// AcquireNodeSocksTunnel prepares a local SOCKS5 endpoint routed to the given node
// so NAT Type testing and E2E Latency probing can run through ANY imported node.
// Returns (socksCfg, getProbeLogs, cleanupFunc, error).
func (m *Manager) AcquireNodeSocksTunnel(ctx context.Context, node model.ProxyNode) (*probe.Socks5Config, func() []string, func(), error) {
	emptyLogs := func() []string { return nil }

	var relayPtr *model.ProxyNode
	if node.DetourNodeID != "" && node.DetourNodeID != node.ID {
		if rn, ok := m.store.GetNode(node.DetourNodeID); ok {
			relayPtr = &rn
		}
	}

	// Fast path 1: If the node itself is a direct (non-chained) SOCKS5 node, connect directly!
	if node.Protocol == model.ProtoSOCKS5 && relayPtr == nil {
		return &probe.Socks5Config{
			Address:  fmt.Sprintf("%s:%d", node.Server, node.Port),
			Username: node.Username,
			Password: node.Password,
		}, emptyLogs, func() {}, nil
	}

	// Fast path 2: If the accelerator is already running with this exact node (and same UDP/chain settings), reuse its local SOCKS5 inbound!
	m.mu.RLock()
	if m.running && m.activeNode.ID == node.ID &&
		m.activeNode.UDPOverTCP == node.UDPOverTCP &&
		m.activeNode.UDPOverTCPVersion == node.UDPOverTCPVersion &&
		m.activeNode.UDPFragment == node.UDPFragment &&
		m.activeNode.DetourNodeID == node.DetourNodeID {
		port := m.store.GetSettings().LocalSocksPort
		m.mu.RUnlock()
		return &probe.Socks5Config{
			Address: fmt.Sprintf("127.0.0.1:%d", port),
		}, func() []string {
			all := m.Logs()
			if len(all) > 15 {
				return all[len(all)-15:]
			}
			return all
		}, func() {}, nil
	}
	m.mu.RUnlock()

	// Otherwise, spin up an ephemeral zero-TUN sing-box instance on a free localhost port!
	corePath := m.ResolveCorePath()
	if _, err := os.Stat(corePath); err != nil {
		return nil, emptyLogs, func() {}, fmt.Errorf("测试 %s 节点需要 sing-box 核心，请先点击「一键下载内核」", strings.ToUpper(string(node.Protocol)))
	}

	port, err := findFreeTCPPort()
	if err != nil {
		return nil, emptyLogs, func() {}, err
	}

	cfg, err := splittunnel.CompileEphemeralProbeConfig(node, port, relayPtr)
	if err != nil {
		return nil, emptyLogs, func() {}, err
	}
	b, _ := json.MarshalIndent(cfg, "", "  ")
	tmpFile, err := os.CreateTemp("", "velox-probe-*.json")
	if err != nil {
		return nil, emptyLogs, func() {}, err
	}
	tmpPath := tmpFile.Name()
	_, _ = tmpFile.Write(b)
	_ = tmpFile.Close()

	cmd := exec.CommandContext(ctx, corePath, "run", "-c", tmpPath)
	stdout, _ := cmd.StdoutPipe()
	stderr, _ := cmd.StderrPipe()

	var logMu sync.Mutex
	var probeLogs []string
	collect := func(r io.Reader) {
		if r == nil {
			return
		}
		sc := bufio.NewScanner(r)
		for sc.Scan() {
			line := strings.TrimSpace(ansiEscapeRe.ReplaceAllString(sc.Text(), ""))
			if line == "" {
				continue
			}
			logMu.Lock()
			probeLogs = append(probeLogs, line)
			if len(probeLogs) > 50 {
				probeLogs = probeLogs[len(probeLogs)-50:]
			}
			logMu.Unlock()
		}
	}

	if err := cmd.Start(); err != nil {
		_ = os.Remove(tmpPath)
		return nil, emptyLogs, func() {}, fmt.Errorf("启动临时探测核心失败: %w", err)
	}
	go collect(stdout)
	go collect(stderr)

	getLogs := func() []string {
		logMu.Lock()
		defer logMu.Unlock()
		out := make([]string, len(probeLogs))
		copy(out, probeLogs)
		return out
	}

	cleanup := func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}
		_ = os.Remove(tmpPath)
	}

	// Wait until local SOCKS5 port accepts connections (up to 3s)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	deadline := time.Now().Add(3 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, 150*time.Millisecond)
		if err == nil {
			_ = c.Close()
			ready = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !ready {
		logs := getLogs()
		cleanup()
		detail := "临时探测核心启动超时，请检查节点配置是否合法"
		if len(logs) > 0 {
			detail += ": " + logs[len(logs)-1]
		}
		return nil, emptyLogs, func() {}, errors.New(detail)
	}

	return &probe.Socks5Config{Address: addr}, getLogs, cleanup, nil
}

// FetchClashConnections queries sing-box's Clash API /connections for live split-tunnel flow monitoring.
func (m *Manager) FetchClashConnections() (map[string]any, error) {
	m.mu.RLock()
	running := m.running
	m.mu.RUnlock()
	if !running {
		return map[string]any{
			"downloadTotal": 0,
			"uploadTotal":   0,
			"connections":   []any{},
		}, nil
	}
	port := m.store.GetSettings().ClashAPIPort
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/connections", port))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var data map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&data); err != nil {
		return nil, err
	}
	return data, nil
}

// DownloadSingBox downloads the latest official sing-box binary for the current OS/arch from GitHub Releases.
func (m *Manager) DownloadSingBox(ctx context.Context) (string, string, error) {
	m.appendLog("正在查询最新官方 sing-box 版本...")
	client := &http.Client{Timeout: 90 * time.Second}

	req, _ := http.NewRequestWithContext(ctx, "GET", "https://api.github.com/repos/SagerNet/sing-box/releases/latest", nil)
	req.Header.Set("User-Agent", "VeloxBooster/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return "", "", fmt.Errorf("查询 GitHub Releases 失败: %w", err)
	}
	defer resp.Body.Close()

	var release struct {
		TagName string `json:"tag_name"`
		Assets  []struct {
			Name               string `json:"name"`
			BrowserDownloadURL string `json:"browser_download_url"`
		} `json:"assets"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&release); err != nil {
		return "", "", err
	}

	targetOS := runtime.GOOS
	targetArch := runtime.GOARCH
	ext := ".tar.gz"
	if targetOS == "windows" {
		ext = ".zip"
	}
	wantSub := fmt.Sprintf("-%s-%s%s", targetOS, targetArch, ext)

	var dlURL, assetName string
	for _, a := range release.Assets {
		if strings.HasSuffix(a.Name, wantSub) && !strings.Contains(a.Name, "legacy") && !strings.Contains(a.Name, "musl") {
			dlURL = a.BrowserDownloadURL
			assetName = a.Name
			break
		}
	}
	if dlURL == "" {
		return "", "", fmt.Errorf("未找到适配 %s/%s 的 sing-box 发布包", targetOS, targetArch)
	}

	m.appendLog(fmt.Sprintf("开始下载 %s (%s)...", assetName, release.TagName))
	dlReq, _ := http.NewRequestWithContext(ctx, "GET", dlURL, nil)
	dlReq.Header.Set("User-Agent", "VeloxBooster/1.0")
	dlResp, err := client.Do(dlReq)
	if err != nil {
		return "", "", fmt.Errorf("下载失败: %w", err)
	}
	defer dlResp.Body.Close()

	tmpArc, err := os.CreateTemp("", "singbox-*"+ext)
	if err != nil {
		return "", "", err
	}
	tmpArcPath := tmpArc.Name()
	defer os.Remove(tmpArcPath)
	if _, err := io.Copy(tmpArc, dlResp.Body); err != nil {
		_ = tmpArc.Close()
		return "", "", err
	}
	_ = tmpArc.Close()

	destPath := filepath.Join(m.binDir, platform.SingBoxBinaryName())
	if ext == ".zip" {
		if err := extractBinaryFromZip(tmpArcPath, platform.SingBoxBinaryName(), destPath); err != nil {
			return "", "", err
		}
	} else {
		if err := extractBinaryFromTarGz(tmpArcPath, platform.SingBoxBinaryName(), destPath); err != nil {
			return "", "", err
		}
	}

	m.appendLog(fmt.Sprintf("sing-box %s 下载安装完成 -> %s", release.TagName, destPath))
	return destPath, release.TagName, nil
}

func extractBinaryFromZip(zipPath, binName, destPath string) error {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return err
	}
	defer zr.Close()
	destDir := filepath.Dir(destPath)
	foundMain := false
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		base := filepath.Base(f.Name)
		low := strings.ToLower(base)
		isMain := strings.EqualFold(base, binName)
		isDLL := strings.HasSuffix(low, ".dll")
		if !isMain && !isDLL {
			continue
		}
		target := filepath.Join(destDir, base)
		if isMain {
			target = destPath
			foundMain = true
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
		if err != nil {
			_ = rc.Close()
			return err
		}
		_, copyErr := io.Copy(out, rc)
		_ = out.Close()
		_ = rc.Close()
		if copyErr != nil {
			return copyErr
		}
	}
	if !foundMain {
		return fmt.Errorf("archive did not contain %s", binName)
	}
	return nil
}

func extractBinaryFromTarGz(tarGzPath, binName, destPath string) error {
	f, err := os.Open(tarGzPath)
	if err != nil {
		return err
	}
	defer f.Close()
	gr, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gr.Close()
	tr := tar.NewReader(gr)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if filepath.Base(hdr.Name) == binName {
			out, err := os.OpenFile(destPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
			if err != nil {
				return err
			}
			_, err = io.Copy(out, tr)
			_ = out.Close()
			return err
		}
	}
	return fmt.Errorf("tar.gz did not contain %s", binName)
}

func findFreeTCPPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port, nil
}
