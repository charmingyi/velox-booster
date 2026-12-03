package updater

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"velox-booster/internal/probe"
	"velox-booster/internal/version"
)

// UpdateInfo describes the latest GitHub Release compared to the running version.
type UpdateInfo struct {
	CurrentVersion string `json:"current_version"`
	LatestVersion  string `json:"latest_version"`
	HasUpdate      bool   `json:"has_update"`
	ReleaseName    string `json:"release_name"`
	ReleaseNotes   string `json:"release_notes"`
	ReleaseURL     string `json:"release_url"`
	PublishedAt    string `json:"published_at"`
	AssetName      string `json:"asset_name,omitempty"`
	AssetSize      int64  `json:"asset_size,omitempty"`
	DownloadURL    string `json:"download_url,omitempty"`
	ChecksumURL    string `json:"checksum_url,omitempty"`
	UsedProxy      bool   `json:"used_proxy"`
}

// ApplyResult summarizes the outcome of downloading and staging an update.
type ApplyResult struct {
	OK          bool   `json:"ok"`
	NewVersion  string `json:"new_version"`
	AssetName   string `json:"asset_name"`
	SHA256OK    bool   `json:"sha256_verified"`
	Restarting  bool   `json:"restarting"`
	Message     string `json:"message"`
}

type ghRelease struct {
	TagName     string `json:"tag_name"`
	Name        string `json:"name"`
	Body        string `json:"body"`
	HTMLURL     string `json:"html_url"`
	PublishedAt string `json:"published_at"`
	Assets      []struct {
		Name               string `json:"name"`
		Size               int64  `json:"size"`
		BrowserDownloadURL string `json:"browser_download_url"`
	} `json:"assets"`
}

// Check queries GitHub Releases for the latest version.
// If socksAddr is non-empty and direct fetch fails, automatically retries through the local SOCKS5 proxy.
func Check(ctx context.Context, socksAddr string) (UpdateInfo, error) {
	apiURL := fmt.Sprintf("https://api.github.com/repos/%s/releases/latest", version.GitHubRepo)
	body, usedProxy, err := fetchWithFallback(ctx, apiURL, socksAddr, 15*time.Second)
	if err != nil {
		return UpdateInfo{}, fmt.Errorf("查询 GitHub 最新版本失败: %w", err)
	}

	var rel ghRelease
	if err := json.Unmarshal(body, &rel); err != nil {
		return UpdateInfo{}, fmt.Errorf("解析版本信息失败: %w", err)
	}

	info := UpdateInfo{
		CurrentVersion: version.Current,
		LatestVersion:  rel.TagName,
		HasUpdate:      CompareSemver(rel.TagName, version.Current) > 0,
		ReleaseName:    rel.Name,
		ReleaseNotes:   rel.Body,
		ReleaseURL:     rel.HTMLURL,
		PublishedAt:    rel.PublishedAt,
		UsedProxy:      usedProxy,
	}

	// Pick best upgrade asset for current OS:
	// On Windows, prefer lite.zip (~3.6MB) so upgrades are fast and preserve local bin/sing-box.exe & data/.
	// Fall back to portable.zip if lite.zip is absent.
	var fallbackName, fallbackURL string
	var fallbackSize int64
	for _, a := range rel.Assets {
		low := strings.ToLower(a.Name)
		if low == "sha256sums.txt" {
			info.ChecksumURL = a.BrowserDownloadURL
			continue
		}
		if runtime.GOOS == "windows" {
			if strings.Contains(low, "windows-amd64-lite.zip") {
				info.AssetName = a.Name
				info.AssetSize = a.Size
				info.DownloadURL = a.BrowserDownloadURL
			} else if strings.Contains(low, "windows-amd64-portable.zip") && fallbackURL == "" {
				fallbackName = a.Name
				fallbackSize = a.Size
				fallbackURL = a.BrowserDownloadURL
			}
		} else if runtime.GOOS == "linux" {
			if strings.Contains(low, "linux-amd64") {
				info.AssetName = a.Name
				info.AssetSize = a.Size
				info.DownloadURL = a.BrowserDownloadURL
			}
		}
	}
	if info.DownloadURL == "" && fallbackURL != "" {
		info.AssetName = fallbackName
		info.AssetSize = fallbackSize
		info.DownloadURL = fallbackURL
	}
	return info, nil
}

// DownloadAndStage downloads the release zip, verifies SHA256 if available, extracts the new binary
// next to the running executable, and returns a launcher function that finishes the swap & restarts.
func DownloadAndStage(ctx context.Context, info UpdateInfo, socksAddr string) (ApplyResult, func() error, error) {
	if info.DownloadURL == "" {
		return ApplyResult{}, nil, errors.New("当前平台未找到可用的自动升级包，请前往 GitHub Release 页面手动下载")
	}

	exePath, err := os.Executable()
	if err != nil {
		return ApplyResult{}, nil, fmt.Errorf("无法获取当前程序路径: %w", err)
	}
	exePath, _ = filepath.EvalSymlinks(exePath)
	exeDir := filepath.Dir(exePath)

	// 1. Download archive
	archiveBytes, _, err := fetchWithFallback(ctx, info.DownloadURL, socksAddr, 120*time.Second)
	if err != nil {
		return ApplyResult{}, nil, fmt.Errorf("下载升级包失败: %w", err)
	}

	// 2. Verify SHA256 if SHA256SUMS.txt exists
	shaOK := false
	if info.ChecksumURL != "" {
		if sumBytes, _, sErr := fetchWithFallback(ctx, info.ChecksumURL, socksAddr, 15*time.Second); sErr == nil {
			expected := findChecksumForAsset(string(sumBytes), info.AssetName)
			if expected != "" {
				h := sha256.Sum256(archiveBytes)
				actual := hex.EncodeToString(h[:])
				if !strings.EqualFold(actual, expected) {
					return ApplyResult{}, nil, fmt.Errorf("SHA256 校验失败（期望 %s，实际 %s），已中止升级", expected[:12], actual[:12])
				}
				shaOK = true
			}
		}
	}

	tmpZip, err := os.CreateTemp("", "velox-update-*.zip")
	if err != nil {
		return ApplyResult{}, nil, err
	}
	tmpZipPath := tmpZip.Name()
	defer os.Remove(tmpZipPath)
	if _, err := tmpZip.Write(archiveBytes); err != nil {
		_ = tmpZip.Close()
		return ApplyResult{}, nil, err
	}
	_ = tmpZip.Close()

	// 3. Extract new executable to <exePath>.new
	newExePath := exePath + ".new"
	if runtime.GOOS == "windows" {
		if err := extractWindowsUpdate(tmpZipPath, newExePath, exeDir); err != nil {
			return ApplyResult{}, nil, err
		}
	} else {
		if err := os.WriteFile(newExePath, archiveBytes, 0o755); err != nil {
			return ApplyResult{}, nil, err
		}
	}

	res := ApplyResult{
		OK:         true,
		NewVersion: info.LatestVersion,
		AssetName:  info.AssetName,
		SHA256OK:   shaOK,
		Restarting: true,
		Message:    fmt.Sprintf("已下载并校验 %s，正在自动替换并重启程序...", info.LatestVersion),
	}

	triggerSwap := func() error {
		return spawnSwapAndRestart(exePath, newExePath)
	}
	return res, triggerSwap, nil
}

func extractWindowsUpdate(zipPath, newExePath, exeDir string) error {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return fmt.Errorf("解压升级包失败: %w", err)
	}
	defer zr.Close()

	foundExe := false
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		base := filepath.Base(f.Name)
		low := strings.ToLower(base)
		var dst string
		switch {
		case low == "veloxbooster.exe":
			dst = newExePath
			foundExe = true
		case low == "run-as-admin.bat" || low == "readme.md" || low == "使用说明.txt":
			dst = filepath.Join(exeDir, base)
		default:
			continue
		}

		rc, err := f.Open()
		if err != nil {
			return err
		}
		out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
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
	if !foundExe {
		return errors.New("升级包中未找到 VeloxBooster.exe")
	}
	return nil
}

func spawnSwapAndRestart(exePath, newExePath string) error {
	if runtime.GOOS == "windows" {
		// On Windows, a running .exe cannot be overwritten directly.
		// Launch a short detached .bat updater in TEMP that terminates the old PID if needed,
		// swaps the binary, relaunches VeloxBooster.exe with --no-browser (so the already-open
		// app window reloads in-place without spawning a duplicate window!), and deletes itself.
		pid := os.Getpid()
		batFile, err := os.CreateTemp("", "velox-apply-update-*.bat")
		if err != nil {
			return err
		}
		batPath := batFile.Name()
		script := fmt.Sprintf(
			"@echo off\r\n"+
				"timeout /t 1 /nobreak >nul\r\n"+
				"taskkill /F /PID %d >nul 2>&1\r\n"+
				"set /a tries=0\r\n"+
				":retry\r\n"+
				"set /a tries+=1\r\n"+
				"move /y \"%s\" \"%s\" >nul 2>&1\r\n"+
				"if errorlevel 1 (\r\n"+
				"  if %%tries%% LSS 15 (\r\n"+
				"    timeout /t 1 /nobreak >nul\r\n"+
				"    goto retry\r\n"+
				"  )\r\n"+
				")\r\n"+
				"start \"\" \"%s\" --no-browser\r\n"+
				"del \"%%~f0\"\r\n",
			pid, newExePath, exePath, exePath,
		)
		_, _ = batFile.WriteString(script)
		_ = batFile.Close()

		cmd := exec.Command("cmd", "/C", "start", "", "/min", batPath)
		return cmd.Start()
	}

	// Unix: atomic rename works on a running binary
	if err := os.Rename(newExePath, exePath); err != nil {
		return err
	}
	args := append([]string{"--no-browser"}, os.Args[1:]...)
	cmd := exec.Command(exePath, args...)
	return cmd.Start()
}

func fetchWithFallback(ctx context.Context, targetURL, socksAddr string, timeout time.Duration) ([]byte, bool, error) {
	data, err := doHTTPGet(ctx, targetURL, "", timeout)
	if err == nil {
		return data, false, nil
	}
	if socksAddr != "" {
		if proxyData, pErr := doHTTPGet(ctx, targetURL, socksAddr, timeout); pErr == nil {
			return proxyData, true, nil
		}
	}
	return nil, false, err
}

func doHTTPGet(ctx context.Context, targetURL, socksAddr string, timeout time.Duration) ([]byte, error) {
	tr := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
	}
	if socksAddr != "" {
		tr.Proxy = nil
		tr.DialContext = func(dCtx context.Context, network, addr string) (net.Conn, error) {
			host, portStr, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			port, _ := strconv.Atoi(portStr)
			conn, _, err := probe.DialSocks5TCP(dCtx, probe.Socks5Config{Address: socksAddr}, host, port)
			return conn, err
		}
	}
	client := &http.Client{
		Transport: tr,
		Timeout:   timeout,
	}
	req, err := http.NewRequestWithContext(ctx, "GET", targetURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "VeloxBooster/"+version.Current)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 80*1024*1024))
}

func findChecksumForAsset(sumsContent, assetName string) string {
	for _, line := range strings.Split(sumsContent, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && strings.EqualFold(filepath.Base(fields[1]), assetName) {
			return fields[0]
		}
	}
	return ""
}

// CompareSemver compares two version strings like "v1.0.2" and "v1.0.1".
// Returns 1 if a > b, -1 if a < b, 0 if equal.
func CompareSemver(a, b string) int {
	pa := parseSemverParts(a)
	pb := parseSemverParts(b)
	for i := 0; i < 3; i++ {
		if pa[i] > pb[i] {
			return 1
		}
		if pa[i] < pb[i] {
			return -1
		}
	}
	return 0
}

func parseSemverParts(v string) [3]int {
	v = strings.TrimSpace(strings.TrimPrefix(strings.ToLower(v), "v"))
	if idx := strings.IndexAny(v, "-+"); idx >= 0 {
		v = v[:idx]
	}
	parts := strings.Split(v, ".")
	var out [3]int
	for i := 0; i < 3 && i < len(parts); i++ {
		n, _ := strconv.Atoi(parts[i])
		out[i] = n
	}
	return out
}
