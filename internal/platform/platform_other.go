//go:build !windows

package platform

import (
	"os"
	"os/exec"
	"runtime"
)

func IsAdmin() bool {
	return os.Geteuid() == 0
}

func OpenAppWindow(url string) {
	if runtime.GOOS == "darwin" {
		_ = exec.Command("open", url).Start()
	} else {
		_ = exec.Command("xdg-open", url).Start()
	}
}

func SingBoxBinaryName() string {
	return "sing-box"
}

func CommonGameRoots() []struct{ Platform, Path string } {
	home, _ := os.UserHomeDir()
	candidates := []struct{ Platform, Path string }{
		{"Steam", home + "/.steam/steam/steamapps/common"},
		{"Steam", home + "/.local/share/Steam/steamapps/common"},
	}
	var out []struct{ Platform, Path string }
	for _, c := range candidates {
		if info, err := os.Stat(c.Path); err == nil && info.IsDir() {
			out = append(out, c)
		}
	}
	return out
}
