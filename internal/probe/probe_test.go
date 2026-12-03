package probe

import (
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"velox-booster/internal/model"
)

func TestSTUNPacketBuildAndParse(t *testing.T) {
	txID := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	req := buildSTUNBindingRequest(txID, changeIPFlag|changePortFlag)
	if len(req) != 28 {
		t.Fatalf("expected 28 bytes, got %d", len(req))
	}

	// Synthesize a STUN Binding Response with XOR-MAPPED-ADDRESS (203.0.113.42:54321) and CHANGED-ADDRESS (198.51.100.9:3479)
	resp := make([]byte, 20+12+12)
	binary.BigEndian.PutUint16(resp[0:2], stunBindingResponse)
	binary.BigEndian.PutUint16(resp[2:4], 24)
	binary.BigEndian.PutUint32(resp[4:8], stunMagicCookie)
	copy(resp[8:20], txID)

	// XOR-MAPPED-ADDRESS
	binary.BigEndian.PutUint16(resp[20:22], attrXorMappedAddress)
	binary.BigEndian.PutUint16(resp[22:24], 8)
	resp[25] = 0x01
	binary.BigEndian.PutUint16(resp[26:28], uint16(54321)^uint16(stunMagicCookie>>16))
	cookie := make([]byte, 4)
	binary.BigEndian.PutUint32(cookie, stunMagicCookie)
	ip := net.IPv4(203, 0, 113, 42).To4()
	for i := 0; i < 4; i++ {
		resp[28+i] = ip[i] ^ cookie[i]
	}

	// CHANGED-ADDRESS
	binary.BigEndian.PutUint16(resp[32:34], attrChangedAddress)
	binary.BigEndian.PutUint16(resp[34:36], 8)
	resp[37] = 0x01
	binary.BigEndian.PutUint16(resp[38:40], 3479)
	copy(resp[40:44], net.IPv4(198, 51, 100, 9).To4())

	parsed, err := parseSTUNResponse(resp, txID)
	if err != nil {
		t.Fatalf("parseSTUNResponse failed: %v", err)
	}
	if parsed.MappedAddr.String() != "203.0.113.42:54321" {
		t.Fatalf("unexpected mapped addr: %s", parsed.MappedAddr)
	}
	if parsed.ChangedAddr.String() != "198.51.100.9:3479" {
		t.Fatalf("unexpected changed addr: %s", parsed.ChangedAddr)
	}
}

func TestSocks5UDPWrapUnwrap(t *testing.T) {
	dst := &net.UDPAddr{IP: net.IPv4(8, 8, 8, 8), Port: 53}
	payload := []byte("velox-udp-test")
	wrapped, err := wrapSocks5UDP(dst, payload)
	if err != nil {
		t.Fatalf("wrap failed: %v", err)
	}
	out, addr, err := unwrapSocks5UDP(wrapped)
	if err != nil {
		t.Fatalf("unwrap failed: %v", err)
	}
	if string(out) != string(payload) || addr.String() != "8.8.8.8:53" {
		t.Fatalf("mismatch: %q %s", string(out), addr)
	}
}

func TestMeasureLocalTCPServer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	tcpAddr := ln.Addr().(*net.TCPAddr)
	ep := model.GameEndpoint{
		Name:     "Local Mock Game Server",
		Host:     "127.0.0.1",
		Port:     tcpAddr.Port,
		Protocol: "tcp",
		Probe:    "tcp",
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res := MeasureE2ELatency(ctx, ep, nil, nil, 3)
	if !res.Direct.Available || res.Direct.Received != 3 || res.Direct.LossPct != 0 {
		t.Fatalf("expected 3/3 direct TCP probes, got %+v", res.Direct)
	}
}
