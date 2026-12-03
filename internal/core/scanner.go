package core

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"velox-booster/internal/model"
	"velox-booster/internal/platform"
)

// ListRunningProcesses discovers currently running processes (Windows PowerShell/tasklist or Linux /proc).
func ListRunningProcesses() []model.ProcessInfo {
	if runtime.GOOS == "windows" {
		return listWindowsProcesses()
	}
	return listUnixProcesses()
}

func listWindowsProcesses() []model.ProcessInfo {
	// Prefer PowerShell Get-Process for full executable path, fallback to tasklist.
	psCmd := `Get-Process | Where-Object { $_.Path -ne $null } | Select-Object Id,ProcessName,Path | ConvertTo-Json -Compress`
	out, err := exec.Command("powershell", "-NoProfile", "-Command", psCmd).Output()
	if err == nil && len(bytes.TrimSpace(out)) > 0 {
		type psProc struct {
			ID   int    `json:"Id"`
			Name string `json:"ProcessName"`
			Path string `json:"Path"`
		}
		var list []psProc
		trimmed := bytes.TrimSpace(out)
		if bytes.HasPrefix(trimmed, []byte("{")) {
			var single psProc
			if json.Unmarshal(trimmed, &single) == nil {
				list = append(list, single)
			}
		} else {
			_ = json.Unmarshal(trimmed, &list)
		}
		if len(list) > 0 {
			seen := map[string]bool{}
			var res []model.ProcessInfo
			for _, p := range list {
				exe := p.Name
				if !strings.HasSuffix(strings.ToLower(exe), ".exe") {
					exe += ".exe"
				}
				key := strings.ToLower(exe) + "|" + strings.ToLower(p.Path)
				if seen[key] {
					continue
				}
				seen[key] = true
				res = append(res, model.ProcessInfo{PID: p.ID, Name: exe, Path: p.Path})
			}
			sort.Slice(res, func(i, j int) bool { return strings.ToLower(res[i].Name) < strings.ToLower(res[j].Name) })
			return res
		}
	}

	// Fallback: tasklist /FO CSV /NH
	out, err = exec.Command("tasklist", "/FO", "CSV", "/NH").Output()
	if err != nil {
		return nil
	}
	r := csv.NewReader(bytes.NewReader(out))
	rows, _ := r.ReadAll()
	seen := map[string]bool{}
	var res []model.ProcessInfo
	for _, row := range rows {
		if len(row) < 2 {
			continue
		}
		name := strings.TrimSpace(row[0])
		if seen[strings.ToLower(name)] {
			continue
		}
		seen[strings.ToLower(name)] = true
		pid, _ := strconv.Atoi(strings.TrimSpace(row[1]))
		res = append(res, model.ProcessInfo{PID: pid, Name: name})
	}
	sort.Slice(res, func(i, j int) bool { return strings.ToLower(res[i].Name) < strings.ToLower(res[j].Name) })
	return res
}

func listUnixProcesses() []model.ProcessInfo {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var res []model.ProcessInfo
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		comm, err := os.ReadFile(filepath.Join("/proc", e.Name(), "comm"))
		if err != nil {
			continue
		}
		name := strings.TrimSpace(string(comm))
		exe, _ := os.Readlink(filepath.Join("/proc", e.Name(), "exe"))
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		res = append(res, model.ProcessInfo{PID: pid, Name: name, Path: exe})
	}
	sort.Slice(res, func(i, j int) bool { return strings.ToLower(res[i].Name) < strings.ToLower(res[j].Name) })
	return res
}

// DiscoverInstalledGames scans common Windows/Steam/Riot/Epic directories for installed games
// and collects their executable names so users can build split-tunnel rules in 1 click.
func DiscoverInstalledGames() []model.DiscoveredGame {
	roots := platform.CommonGameRoots()
	var games []model.DiscoveredGame
	for _, root := range roots {
		entries, err := os.ReadDir(root.Path)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			gameDir := filepath.Join(root.Path, e.Name())
			exes := findExecutables(gameDir, 3)
			if len(exes) == 0 {
				continue
			}
			games = append(games, model.DiscoveredGame{
				Name:       e.Name(),
				Platform:   root.Platform,
				InstallDir: gameDir,
				ExeNames:   exes,
			})
		}
	}
	return games
}

func findExecutables(dir string, maxDepth int) []string {
	var found []string
	seen := map[string]bool{}
	var walk func(cur string, depth int)
	walk = func(cur string, depth int) {
		if depth > maxDepth || len(found) >= 8 {
			return
		}
		entries, err := os.ReadDir(cur)
		if err != nil {
			return
		}
		for _, e := range entries {
			if e.IsDir() {
				low := strings.ToLower(e.Name())
				if low == "redist" || low == "_commonredist" || low == "directx" || low == "vcredist" {
					continue
				}
				walk(filepath.Join(cur, e.Name()), depth+1)
				continue
			}
			name := e.Name()
			low := strings.ToLower(name)
			if strings.HasSuffix(low, ".exe") &&
				!strings.Contains(low, "unins") &&
				!strings.Contains(low, "crash") &&
				!strings.Contains(low, "redist") &&
				!strings.Contains(low, "setup") {
				if !seen[low] {
					seen[low] = true
					found = append(found, name)
				}
			}
		}
	}
	walk(dir, 0)
	return found
}
