//go:build ignore

package main

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

func main() {
	version := flag.String("version", "v1.0.0", "release version")
	exePath := flag.String("exe", "dist/VeloxBooster.exe", "compiled Windows exe")
	batPath := flag.String("bat", "scripts/run-as-admin.bat", "admin launcher bat")
	readmePath := flag.String("readme", "README.md", "readme path")
	sbZipPath := flag.String("singbox-zip", "", "path to official sing-box windows amd64 zip")
	outDir := flag.String("out-dir", "dist", "output directory")
	flag.Parse()

	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		fatal(err)
	}

	rootName := fmt.Sprintf("VeloxBooster-%s-windows-amd64", *version)
	liteZip := filepath.Join(*outDir, fmt.Sprintf("VeloxBooster-%s-windows-amd64-lite.zip", *version))
	portableZip := filepath.Join(*outDir, fmt.Sprintf("VeloxBooster-%s-windows-amd64-portable.zip", *version))

	if err := buildZip(liteZip, rootName, *exePath, *batPath, *readmePath, ""); err != nil {
		fatal(err)
	}
	fmt.Printf("Created %s\n", liteZip)

	var checksums []string
	checksums = append(checksums, mustSHA256Line(liteZip))

	if *sbZipPath != "" {
		if err := buildZip(portableZip, rootName, *exePath, *batPath, *readmePath, *sbZipPath); err != nil {
			fatal(err)
		}
		fmt.Printf("Created %s\n", portableZip)
		checksums = append(checksums, mustSHA256Line(portableZip))
	}

	sumPath := filepath.Join(*outDir, "SHA256SUMS.txt")
	if err := os.WriteFile(sumPath, []byte(strings.Join(checksums, "\n")+"\n"), 0o644); err != nil {
		fatal(err)
	}
	fmt.Printf("Created %s\n", sumPath)
}

func buildZip(dstZip, rootName, exePath, batPath, readmePath, sbZipPath string) error {
	f, err := os.Create(dstZip)
	if err != nil {
		return err
	}
	defer f.Close()

	zw := zip.NewWriter(f)
	defer zw.Close()

	if err := addFile(zw, exePath, rootName+"/VeloxBooster.exe"); err != nil {
		return err
	}
	if err := addFile(zw, batPath, rootName+"/run-as-admin.bat"); err != nil {
		return err
	}
	if err := addFile(zw, readmePath, rootName+"/README.md"); err != nil {
		return err
	}

	quickStart := "Velox Booster Windows 解压即用说明\r\n" +
		"=================================\r\n\r\n" +
		"1. 请完整解压本压缩包到任意文件夹（不要直接在压缩包内双击运行）。\r\n" +
		"2. 双击 run-as-admin.bat（请求管理员权限，WinTUN 虚拟网卡必需）。\r\n" +
		"3. 桌面窗口自动打开后：\r\n" +
		"   - 在「自备节点」粘贴您的 VLESS / VMess / Trojan / SS / Hysteria2 / TUIC / SOCKS5 节点。\r\n" +
		"   - 在「NAT 与全链路测速」确认节点 UDP NAT 类型（优先 NAT1）及目标游戏区服全链路延迟。\r\n" +
		"   - 回到「加速总控台」选择游戏和节点，点击「启动加速」即可！\r\n"
	if err := addBytes(zw, []byte(quickStart), rootName+"/使用说明.txt"); err != nil {
		return err
	}

	if sbZipPath != "" {
		zr, err := zip.OpenReader(sbZipPath)
		if err != nil {
			return err
		}
		defer zr.Close()
		for _, entry := range zr.File {
			if entry.FileInfo().IsDir() {
				continue
			}
			base := filepath.Base(entry.Name)
			low := strings.ToLower(base)
			if low == "sing-box.exe" || strings.HasSuffix(low, ".dll") || low == "license" {
				rc, err := entry.Open()
				if err != nil {
					return err
				}
				w, err := zw.Create(rootName + "/bin/" + base)
				if err != nil {
					_ = rc.Close()
					return err
				}
				if _, err := io.Copy(w, rc); err != nil {
					_ = rc.Close()
					return err
				}
				_ = rc.Close()
			}
		}
	}
	return nil
}

func addFile(zw *zip.Writer, srcPath, zipName string) error {
	f, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer f.Close()
	w, err := zw.Create(zipName)
	if err != nil {
		return err
	}
	_, err = io.Copy(w, f)
	return err
}

func addBytes(zw *zip.Writer, data []byte, zipName string) error {
	w, err := zw.Create(zipName)
	if err != nil {
		return err
	}
	_, err = w.Write(data)
	return err
}

func mustSHA256Line(path string) string {
	f, err := os.Open(path)
	if err != nil {
		fatal(err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		fatal(err)
	}
	return fmt.Sprintf("%s  %s", hex.EncodeToString(h.Sum(nil)), filepath.Base(path))
}

func fatal(err error) {
	fmt.Fprintf(os.Stderr, "error: %v\n", err)
	os.Exit(1)
}
