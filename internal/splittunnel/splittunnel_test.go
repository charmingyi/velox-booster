package splittunnel

import (
	"strings"
	"testing"

	"velox-booster/internal/model"
	"velox-booster/internal/store"
)

func TestParseNetchOrSSTapRules(t *testing.T) {
	raw := `#Apex Legends,Apex英雄日服,0,0,1,0,1,0,By-Rule
# comment line
13.112.0.0/14
52.192.0.0/11
52.192.0.0/11
1.1.1.1
!192.168.0.0/16
not-an-ip
`
	pack := ParseNetchOrSSTapRules(raw)
	if pack.SuggestedName != "Apex英雄日服" {
		t.Fatalf("expected suggested name Apex英雄日服, got %q", pack.SuggestedName)
	}
	if len(pack.CIDRs) != 3 {
		t.Fatalf("expected 3 deduplicated CIDRs, got %v", pack.CIDRs)
	}
	if pack.CIDRs[2] != "1.1.1.1/32" {
		t.Fatalf("expected plain IP normalized to /32, got %s", pack.CIDRs[2])
	}
	if len(pack.InvalidLines) != 1 {
		t.Fatalf("expected 1 invalid line, got %v", pack.InvalidLines)
	}
}

func TestCompileSingBoxConfigAndSimulate(t *testing.T) {
	node := model.ProxyNode{
		ID:            "node_1",
		Name:          "Tokyo-VLESS",
		Protocol:      model.ProtoVLESS,
		Server:        "jp.game.example.com",
		Port:          443,
		UUID:          "11111111-2222-3333-4444-555555555555",
		Flow:          "xtls-rprx-vision",
		TLS:           true,
		Reality:       true,
		SNI:           "www.microsoft.com",
		RealityPubKey: "testpubkey",
	}
	profiles := store.DefaultGameProfiles()
	apex := profiles[0]
	settings := store.DefaultSettings()

	cfgJSON, err := CompileSingBoxJSON(node, apex, settings)
	if err != nil {
		t.Fatalf("CompileSingBoxJSON failed: %v", err)
	}
	for _, want := range []string{`"endpoint_independent_nat": true`, `"packet_encoding": "xudp"`, `"r5apex.exe"`, `"steamcontent.com"`} {
		if !strings.Contains(cfgJSON, want) {
			t.Fatalf("compiled sing-box config missing %s", want)
		}
	}

	// Simulate 1: Apex process -> PROXY
	r1 := Simulate(model.RuleSimRequest{ProcessName: "r5apex.exe", DestIP: "8.8.8.8", DestPort: 37015, Protocol: "udp"}, apex, node.Server)
	if r1.Action != "PROXY" {
		t.Fatalf("expected r5apex.exe -> PROXY, got %+v", r1)
	}
	// Simulate 2: Short-lived UDP packet with missing process name but hitting Apex AWS CIDR -> PROXY fallback!
	r2 := Simulate(model.RuleSimRequest{ProcessName: "", DestIP: "13.112.10.20", DestPort: 37015, Protocol: "udp"}, apex, node.Server)
	if r2.Action != "PROXY" {
		t.Fatalf("expected Apex CIDR fallback -> PROXY, got %+v", r2)
	}
	// Simulate 3: Steam CDN download -> DIRECT
	r3 := Simulate(model.RuleSimRequest{ProcessName: "r5apex.exe", DestDomain: "cache1.steamcontent.com", DestPort: 443, Protocol: "tcp"}, apex, node.Server)
	if r3.Action != "DIRECT" {
		t.Fatalf("expected steamcontent.com -> DIRECT, got %+v", r3)
	}
	// Simulate 4: WeChat domestic traffic -> DIRECT
	r4 := Simulate(model.RuleSimRequest{ProcessName: "WeChat.exe", DestDomain: "wx.qq.com", DestPort: 443, Protocol: "tcp"}, apex, node.Server)
	if r4.Action != "DIRECT" {
		t.Fatalf("expected WeChat -> DIRECT, got %+v", r4)
	}
}
