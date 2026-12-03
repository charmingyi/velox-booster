package parser

import (
	"encoding/base64"
	"testing"

	"velox-booster/internal/model"
)

func TestParseURIs(t *testing.T) {
	vmessJSON := `{"v":"2","ps":"JP-Game-VMess","add":"jp.example.com","port":"443","id":"11111111-2222-3333-4444-555555555555","aid":"0","scy":"auto","net":"ws","path":"/ws","host":"jp.example.com","tls":"tls","sni":"jp.example.com"}`
	vmessURI := "vmess://" + base64.StdEncoding.EncodeToString([]byte(vmessJSON))

	ssCred := base64.StdEncoding.EncodeToString([]byte("aes-256-gcm:secretpass"))
	ssURI := "ss://" + ssCred + "@hk.example.com:8388#HK-SS-Game"

	cases := []struct {
		name     string
		uri      string
		protocol model.Protocol
		server   string
		port     int
	}{
		{
			name:     "VLESS Reality",
			uri:      "vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@tok.example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=PubKey123&sid=ab12&type=tcp#Tokyo-Reality",
			protocol: model.ProtoVLESS,
			server:   "tok.example.com",
			port:     443,
		},
		{
			name:     "VMess WS TLS",
			uri:      vmessURI,
			protocol: model.ProtoVMess,
			server:   "jp.example.com",
			port:     443,
		},
		{
			name:     "Trojan",
			uri:      "trojan://mypassword@sg.example.com:443?security=tls&sni=sg.example.com#SG-Trojan",
			protocol: model.ProtoTrojan,
			server:   "sg.example.com",
			port:     443,
		},
		{
			name:     "Shadowsocks SIP002",
			uri:      ssURI,
			protocol: model.ProtoShadowsocks,
			server:   "hk.example.com",
			port:     8388,
		},
		{
			name:     "Hysteria2",
			uri:      "hy2://hy2pass@kr.example.com:8443?sni=kr.example.com&obfs=salamander&obfs-password=obfspass&insecure=1#KR-HY2",
			protocol: model.ProtoHysteria2,
			server:   "kr.example.com",
			port:     8443,
		},
		{
			name:     "SOCKS5",
			uri:      "socks5://user:pass@127.0.0.1:1080#Local-Socks",
			protocol: model.ProtoSOCKS5,
			server:   "127.0.0.1",
			port:     1080,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			node, err := ParseURI(tc.uri)
			if err != nil {
				t.Fatalf("ParseURI failed: %v", err)
			}
			if node.Protocol != tc.protocol {
				t.Fatalf("got proto %s want %s", node.Protocol, tc.protocol)
			}
			if node.Server != tc.server || node.Port != tc.port {
				t.Fatalf("got %s:%d want %s:%d", node.Server, node.Port, tc.server, tc.port)
			}
		})
	}
}

func TestParseBatchBase64Subscription(t *testing.T) {
	raw := "socks5://1.2.3.4:1080#NodeA\ntrojan://pass@5.6.7.8:443#NodeB\n"
	sub := base64.StdEncoding.EncodeToString([]byte(raw))
	nodes, errs := ParseBatch(sub, "MySub")
	if len(errs) != 0 {
		t.Fatalf("unexpected errs: %v", errs)
	}
	if len(nodes) != 2 {
		t.Fatalf("expected 2 nodes, got %d", len(nodes))
	}
	if nodes[0].Group != "MySub" || nodes[1].Name != "NodeB" {
		t.Fatalf("unexpected parsed nodes: %+v", nodes)
	}
}
