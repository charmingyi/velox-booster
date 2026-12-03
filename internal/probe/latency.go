package probe

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"math"
	"net"
	"strconv"
	"strings"
	"time"

	"velox-booster/internal/model"
)

// MeasureE2ELatency runs a full-chain latency diagnostic to a game server endpoint:
// 1) Direct Baseline: Local -> Game Server
// 2) First Hop:       Local -> Proxy Node (if node provided)
// 3) Full Chain E2E:  Local -> Proxy Node (via SOCKS5) -> Game Server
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

	// 2. First hop (Local -> Node)
	if node != nil {
		nodeEp := model.GameEndpoint{
			Host:     node.Server,
			Port:     node.Port,
			Protocol: "tcp",
			Probe:    "tcp",
		}
		// For QUIC/UDP-only protocols (Hysteria2/TUIC), still attempt TCP RTT or mark gracefully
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
	stats := model.SegmentStats{
		Sent: samples,
	}
	var rtts []float64
	var lastErr string

	proto := strings.ToLower(ep.Protocol)
	if proto == "" {
		proto = "tcp"
	}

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

	stats.Received = len(rtts)
	stats.SamplesMs = rtts
	stats.LossPct = round1(float64(stats.Sent-stats.Received) / float64(stats.Sent) * 100.0)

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
