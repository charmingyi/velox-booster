package probe

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"math"
	"net"
	"strconv"
	"strings"
	"time"

	"velox-booster/internal/model"
)

// MeasureE2ELatency runs a true full-chain latency diagnostic to a game server endpoint:
// 1) Direct Baseline: Local -> Game Server
// 2) First Hop:       Local -> Proxy Node (TCP RTT to proxy)
// 3) Full Chain E2E:  Local -> Proxy Node (via SOCKS5) -> Game Server
//
// IMPORTANT: Protocols like Shadowsocks / VLESS / Trojan use TCP early-data (optimistic CONNECT reply),
// so timing SOCKS5 CONNECT alone only measures Local -> Proxy!
// For HTTPS/TLS/HTTP endpoints (port 443/80 or probe="https"/"http"), we measure real application-layer
// round-trips (keep-alive HEAD / over TLS or HTTP) so the destination server MUST actually reply!
func MeasureE2ELatency(
	ctx context.Context,
	ep model.GameEndpoint,
	node *model.ProxyNode,
	socksCfg *Socks5Config,
	samples int,
) model.E2ELatencyResult {
	if samples < 1 {
		samples = 5
	}
	if samples > 20 {
		samples = 20
	}
	res := model.E2ELatencyResult{
		Endpoint: ep,
		TestedAt: time.Now().UTC(),
	}
	if node != nil {
		res.NodeID = node.ID
		res.NodeName = node.Name
	}

	// 1. Direct path baseline
	res.Direct = measureEndpoint(ctx, ep, nil, samples)

	// 2. First hop (Local -> Node raw TCP RTT)
	if node != nil {
		nodeEp := model.GameEndpoint{
			Host:     node.Server,
			Port:     node.Port,
			Protocol: "tcp",
			Probe:    "tcp-raw",
		}
		res.FirstHopLocalToNode = measureEndpoint(ctx, nodeEp, nil, minInt(samples, 4))
	}

	// 3. Full Chain End-to-End via SOCKS5 tunnel to the selected node
	if socksCfg != nil {
		res.EndToEndProxy = measureEndpoint(ctx, ep, socksCfg, samples)
	}

	// Compute derived breakdown & gain
	if res.EndToEndProxy.Available && res.FirstHopLocalToNode.Available {
		est := res.EndToEndProxy.AvgMs - res.FirstHopLocalToNode.AvgMs
		if est < 0 {
			est = 0
		}
		res.EstSecondHopMs = round1(est)
	}
	if res.Direct.Available && res.EndToEndProxy.Available {
		res.GainMs = round1(res.Direct.AvgMs - res.EndToEndProxy.AvgMs)
		res.LossDeltaPct = round1(res.Direct.LossPct - res.EndToEndProxy.LossPct)
	}

	res.Verdict = buildLatencyVerdict(res)
	return res
}

func measureEndpoint(ctx context.Context, ep model.GameEndpoint, socksCfg *Socks5Config, samples int) model.SegmentStats {
	proto := strings.ToLower(ep.Protocol)
	if proto == "" {
		proto = "tcp"
	}
	probeKind := strings.ToLower(ep.Probe)

	// Use true application-layer keep-alive RTT for TLS/HTTP endpoints (port 443/80 or probe=https/http)
	// so Shadowsocks/VLESS early-data cannot produce fake 0ms second-hop latencies.
	if proto == "tcp" && probeKind != "tcp-raw" {
		if probeKind == "https" || ep.Port == 443 {
			return measureHTTPKeepAliveRTT(ctx, ep, socksCfg, samples, true)
		}
		if probeKind == "http" || ep.Port == 80 {
			return measureHTTPKeepAliveRTT(ctx, ep, socksCfg, samples, false)
		}
	}

	var rtts []float64
	var lastErr string

	for i := 0; i < samples; i++ {
		if ctx.Err() != nil {
			lastErr = ctx.Err().Error()
			break
		}
		var d time.Duration
		var err error
		if proto == "udp" {
			d, err = probeUDPOnce(ctx, ep, socksCfg)
		} else {
			d, err = probeTCPOnce(ctx, ep, socksCfg)
		}
		if err != nil {
			lastErr = err.Error()
		} else {
			ms := round1(float64(d.Microseconds()) / 1000.0)
			rtts = append(rtts, ms)
		}
		if i < samples-1 {
			select {
			case <-ctx.Done():
			case <-time.After(120 * time.Millisecond):
			}
		}
	}

	return finalizeStats(samples, rtts, lastErr)
}

// measureHTTPKeepAliveRTT establishes a real TLS (or plain HTTP) connection to the target
// (directly or through SOCKS5) and measures pure 1-RTT application round-trips using HTTP/1.1 HEAD.
// If the server closes the connection after each response, it transparently re-establishes and measures
// TLS handshake RTT / HTTP RTT accurately.
func measureHTTPKeepAliveRTT(ctx context.Context, ep model.GameEndpoint, socksCfg *Socks5Config, samples int, useTLS bool) model.SegmentStats {
	var rtts []float64
	var lastErr string

	openConn := func() (net.Conn, *bufio.Reader, error) {
		pCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		var raw net.Conn
		var err error
		if socksCfg != nil {
			raw, _, err = DialSocks5TCP(pCtx, *socksCfg, ep.Host, ep.Port)
		} else {
			dialer := &net.Dialer{Timeout: 5 * time.Second}
			raw, err = dialer.DialContext(pCtx, "tcp", net.JoinHostPort(ep.Host, strconv.Itoa(ep.Port)))
		}
		if err != nil {
			return nil, nil, err
		}
		if useTLS {
			tlsConn := tls.Client(raw, &tls.Config{
				ServerName:         ep.Host,
				InsecureSkipVerify: true,
				NextProtos:         []string{"http/1.1"},
			})
			_ = tlsConn.SetDeadline(time.Now().Add(5 * time.Second))
			if err := tlsConn.HandshakeContext(pCtx); err != nil {
				_ = raw.Close()
				return nil, nil, err
			}
			_ = tlsConn.SetDeadline(time.Time{})
			return tlsConn, bufio.NewReader(tlsConn), nil
		}
		return raw, bufio.NewReader(raw), nil
	}

	var conn net.Conn
	var reader *bufio.Reader
	defer func() {
		if conn != nil {
			_ = conn.Close()
		}
	}()

	reqBytes := []byte(fmt.Sprintf("HEAD / HTTP/1.1\r\nHost: %s\r\nUser-Agent: VeloxProbe/1.0\r\nConnection: keep-alive\r\n\r\n", ep.Host))

	// Warm up one connection before measuring so TCP/TLS/Shadowsocks early-data setup is complete.
	var err error
	conn, reader, err = openConn()
	if err != nil {
		return finalizeStats(samples, nil, err.Error())
	}

	for i := 0; i < samples; i++ {
		if ctx.Err() != nil {
			lastErr = ctx.Err().Error()
			break
		}
		if conn == nil {
			conn, reader, err = openConn()
			if err != nil {
				lastErr = err.Error()
				continue
			}
		}

		_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
		start := time.Now()
		if _, wErr := conn.Write(reqBytes); wErr != nil {
			_ = conn.Close()
			conn = nil
			lastErr = wErr.Error()
			continue
		}

		// Read status line + drain headers so keep-alive stays clean for next sample.
		statusLine, rErr := reader.ReadString('\n')
		rtt := time.Since(start)
		if rErr != nil || !strings.HasPrefix(statusLine, "HTTP/") {
			_ = conn.Close()
			conn = nil
			if rErr != nil {
				lastErr = rErr.Error()
			} else {
				lastErr = "unexpected http response"
			}
			continue
		}
		// Drain remaining headers until blank line.
		connClose := false
		for {
			line, hErr := reader.ReadString('\n')
			if hErr != nil {
				connClose = true
				break
			}
			trimmed := strings.TrimSpace(line)
			if trimmed == "" {
				break
			}
			if strings.EqualFold(trimmed, "Connection: close") {
				connClose = true
			}
		}
		if connClose {
			_ = conn.Close()
			conn = nil
		}

		rtts = append(rtts, round1(float64(rtt.Microseconds())/1000.0))
		if i < samples-1 {
			select {
			case <-ctx.Done():
			case <-time.After(100 * time.Millisecond):
			}
		}
	}

	return finalizeStats(samples, rtts, lastErr)
}

func finalizeStats(samples int, rtts []float64, lastErr string) model.SegmentStats {
	stats := model.SegmentStats{
		Sent:      samples,
		Received:  len(rtts),
		SamplesMs: rtts,
		LossPct:   round1(float64(samples-len(rtts)) / float64(samples) * 100.0),
	}
	if len(rtts) == 0 {
		stats.Available = false
		stats.Error = lastErr
		return stats
	}

	stats.Available = true
	minV, maxV, sum := rtts[0], rtts[0], 0.0
	for _, v := range rtts {
		if v < minV {
			minV = v
		}
		if v > maxV {
			maxV = v
		}
		sum += v
	}
	stats.MinMs = round1(minV)
	stats.MaxMs = round1(maxV)
	stats.AvgMs = round1(sum / float64(len(rtts)))

	if len(rtts) > 1 {
		diffSum := 0.0
		for i := 1; i < len(rtts); i++ {
			diffSum += math.Abs(rtts[i] - rtts[i-1])
		}
		stats.JitterMs = round1(diffSum / float64(len(rtts)-1))
	}
	return stats
}

func probeTCPOnce(ctx context.Context, ep model.GameEndpoint, socksCfg *Socks5Config) (time.Duration, error) {
	pCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()

	if socksCfg != nil {
		conn, rtt, err := DialSocks5TCP(pCtx, *socksCfg, ep.Host, ep.Port)
		if err != nil {
			return 0, err
		}
		_ = conn.Close()
		return rtt, nil
	}

	addr := net.JoinHostPort(ep.Host, strconv.Itoa(ep.Port))
	dialer := &net.Dialer{Timeout: 4 * time.Second}
	start := time.Now()
	conn, err := dialer.DialContext(pCtx, "tcp", addr)
	if err != nil {
		return 0, err
	}
	rtt := time.Since(start)
	_ = conn.Close()
	return rtt, nil
}

func probeUDPOnce(ctx context.Context, ep model.GameEndpoint, socksCfg *Socks5Config) (time.Duration, error) {
	dst, err := resolveUDP4(net.JoinHostPort(ep.Host, strconv.Itoa(ep.Port)))
	if err != nil {
		return 0, err
	}

	var tr PacketTransport
	if socksCfg != nil {
		tr, err = NewSocks5UDPTransport(ctx, *socksCfg)
	} else {
		tr, err = NewDirectUDPTransport()
	}
	if err != nil {
		return 0, err
	}
	defer tr.Close()

	payload := buildUDPProbePayload(ep.Probe)
	start := time.Now()
	if err := tr.SendTo(payload, dst); err != nil {
		return 0, err
	}
	_, _, err = tr.RecvFrom(time.Now().Add(2500 * time.Millisecond))
	if err != nil {
		return 0, err
	}
	return time.Since(start), nil
}

func buildUDPProbePayload(probeKind string) []byte {
	switch strings.ToLower(probeKind) {
	case "stun":
		txID := make([]byte, 12)
		_, _ = rand.Read(txID)
		return buildSTUNBindingRequest(txID, 0)
	case "a2s":
		// Valve Source Engine A2S_INFO query packet
		return append([]byte{0xFF, 0xFF, 0xFF, 0xFF, 0x54}, []byte("Source Engine Query\x00")...)
	default:
		// Minimal valid DNS standard query for "." (root NS) — universally answered by UDP:53 servers
		tx := make([]byte, 2)
		_, _ = rand.Read(tx)
		pkt := []byte{
			tx[0], tx[1], // Transaction ID
			0x01, 0x00, // Standard query, RD=1
			0x00, 0x01, // QDCOUNT=1
			0x00, 0x00, // ANCOUNT=0
			0x00, 0x00, // NSCOUNT=0
			0x00, 0x00, // ARCOUNT=0
			0x00,       // Root domain "."
			0x00, 0x02, // QTYPE=NS
			0x00, 0x01, // QCLASS=IN
		}
		_ = binary.BigEndian
		return pkt
	}
}

func buildLatencyVerdict(r model.E2ELatencyResult) string {
	if !r.EndToEndProxy.Available && r.NodeID != "" {
		return fmt.Sprintf("经节点全链路不通 (%s)", r.EndToEndProxy.Error)
	}
	if r.NodeID == "" {
		if r.Direct.Available {
			return fmt.Sprintf("直连平均 %.1f ms (抖动 %.1f ms, 丢包 %.0f%%)", r.Direct.AvgMs, r.Direct.JitterMs, r.Direct.LossPct)
		}
		return "直连探测超时"
	}
	if !r.Direct.Available && r.EndToEndProxy.Available {
		return fmt.Sprintf("直连不通 -> 节点加速后 %.1f ms (救活链路!)", r.EndToEndProxy.AvgMs)
	}
	if r.GainMs > 10 {
		return fmt.Sprintf("加速显著：降低 %.1f ms (%.1f -> %.1f ms, 抖动 %.1f ms)", r.GainMs, r.Direct.AvgMs, r.EndToEndProxy.AvgMs, r.EndToEndProxy.JitterMs)
	}
	if r.GainMs >= -5 {
		if r.LossDeltaPct > 0 {
			return fmt.Sprintf("丢包改善 %.0f%%，延迟稳定在 %.1f ms", r.LossDeltaPct, r.EndToEndProxy.AvgMs)
		}
		return fmt.Sprintf("延迟持平 (%.1f ms)，适合防丢包/稳抖动", r.EndToEndProxy.AvgMs)
	}
	return fmt.Sprintf("该节点相对直连绕路 +%.1f ms，建议换更近的游戏区服节点", -r.GainMs)
}

func round1(v float64) float64 {
	return math.Round(v*10) / 10
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
