package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"velox-booster/internal/api"
	"velox-booster/internal/core"
	"velox-booster/internal/platform"
	"velox-booster/internal/store"
	"velox-booster/internal/version"
	"velox-booster/web"
)

func main() {
	addrFlag := flag.String("addr", "127.0.0.1:17890", "HTTP listen address for desktop UI & API")
	dataFlag := flag.String("data", "", "Data directory path (defaults to ./data next to executable)")
	noBrowser := flag.Bool("no-browser", false, "Do not auto-open desktop app window on launch")
	flag.Parse()

	baseDir := "."
	if exe, err := os.Executable(); err == nil {
		exeDir := filepath.Dir(exe)
		// Avoid writing inside go run temp directories
		if !isTempDir(exeDir) {
			baseDir = exeDir
		}
	}

	dataDir := *dataFlag
	if dataDir == "" {
		dataDir = filepath.Join(baseDir, "data")
	}
	binDir := filepath.Join(baseDir, "bin")

	st, err := store.New(dataDir)
	if err != nil {
		log.Fatalf("failed to initialize data store: %v", err)
	}
	mgr := core.NewManager(st, binDir)
	srv := api.NewServer(st, mgr, web.StaticFS())

	ln, err := net.Listen("tcp", *addrFlag)
	if err != nil {
		// If default port is busy, fall back to an ephemeral localhost port.
		ln, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			log.Fatalf("failed to listen: %v", err)
		}
	}

	uiURL := fmt.Sprintf("http://%s", ln.Addr().String())
	log.Printf("Velox Windows Game Accelerator %s ready at %s (data: %s, admin: %v)", version.Current, uiURL, dataDir, platform.IsAdmin())

	httpServer := &http.Server{
		Handler:      srv.Handler(),
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 150 * time.Second,
	}

	go func() {
		if err := httpServer.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Fatalf("http server error: %v", err)
		}
	}()

	if !*noBrowser {
		go func() {
			time.Sleep(250 * time.Millisecond)
			platform.OpenAppWindow(uiURL)
		}()
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	log.Println("Shutting down Velox Booster...")
	_ = mgr.Stop()
}

func isTempDir(dir string) bool {
	tmp := os.TempDir()
	return len(dir) >= len(tmp) && dir[:len(tmp)] == tmp
}
