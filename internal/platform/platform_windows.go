//go:build windows

package platform

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// IsAdmin checks whether the process holds Windows Administrator privileges
// (required for WinTUN virtual network adapter creation & routing table edits).
func IsAdmin() bool {
	// Opening \\.\PHYSICALDRIVE0 succeeds only when elevated as Administrator.
	f, err := os.Open("\\\\.\\PHYSICALDRIVE0")
	if err == nil {
		_ = f.Close()
		return true
	}
	cmd := exec.Command("net", "session")
	return cmd.Run() == nil
}

// OpenAppWindow launches the dashboard in a sleek standalone Chromium/Edge app window on Windows,
// falling back to the default browser if Edge/Chrome is not found.
func OpenAppWindow(url string) {
	candidates := []string{
		filepath.Join(os.Getenv("ProgramFiles(x86)"), "Microsoft", "Edge", "Application", "msedge.exe"),
		filepath.Join(os.Getenv("ProgramFiles"), "Microsoft", "Edge", "Application", "msedge.exe"),
		filepath.Join(os.Getenv("ProgramFiles"), "Google", "Chrome", "Application", "chrome.exe"),
		filepath.Join(os.Getenv("ProgramFiles(x86)"), "Google", "Chrome", "Application", "chrome.exe"),
	}
	for _, bin := range candidates {
		if bin != "" {
			if _, err := os.Stat(bin); err == nil {
				cmd := exec.Command(bin, "--app="+url, "--window-size=1280,820")
				_ = cmd.Start()
				return
			}
		}
	}
	_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
}

// SingBoxBinaryName returns the expected core binary filename for Windows.
func SingBoxBinaryName() string {
	return "sing-box.exe"
}

// CommonGameRoots returns well-known Windows game launcher installation folders.
func CommonGameRoots() []struct{ Platform, Path string } {
	drives := []string{"C:", "D:", "E:", "F:", "G:"}
	templates := []struct{ Platform, Rel string }{
		{"Steam", `Program Files (x86)\Steam\steamapps\common`},
		{"Steam", `SteamLibrary\steamapps\common`},
		{"Steam", `Games\Steam\steamapps\common`},
		{"Riot", `Riot Games`},
		{"Epic", `Program Files\Epic Games`},
		{"Epic", `Epic Games`},
		{"Battle.net", `Program Files (x86)\Battle.net`},
		{"EA", `Program Files\EA Games`},
		{"Xbox", `XboxGames`},
	}
	var out []struct{ Platform, Path string }
	for _, d := range drives {
		for _, t := range templates {
			p := d + `\` + t.Rel
			if info, err := os.Stat(p); err == nil && info.IsDir() {
				out = append(out, struct{ Platform, Path string }{t.Platform, strings.TrimSpace(p)})
			}
		}
	}
	return out
}
