package probe

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"time"

	"velox-booster/internal/model"
)

const (
	stunBindingRequest  uint16 = 0x0001
	stunBindingResponse uint16 = 0x0101
	stunMagicCookie     uint32 = 0x2112A442

	attrMappedAddress    uint16 = 0x0001
	attrChangeRequest    uint16 = 0x0003
	attrSourceAddress    uint16 = 0x0004
	attrChangedAddress   uint16 = 0x0005
	attrXorMappedAddress uint16 = 0x0020
	attrOtherAddress     uint16 = 0x802c

	changeIPFlag   uint32 = 0x00000004
	changePortFlag uint32 = 0x00000002
)

type stunResponse struct {
	MappedAddr  *net.UDPAddr
	ChangedAddr *net.UDPAddr
	SourceAddr  *net.UDPAddr
	FromAddr    *net.UDPAddr
	LatencyMs   int64
}

// RunNATTest executes the RFC 3489 / RFC 5780 STUN NAT classification algorithm.
// If socksCfg is nil, tests local direct internet UDP NAT type.
// If socksCfg is non-nil, sends all STUN UDP packets via SOCKS5 UDP Associate through the proxy node.
func RunNATTest(ctx context.Context, stunServers []string, socksCfg *Socks5Config, nodeID, nodeName string) model.NATTestResult {
	started := time.Now()
	mode := "direct"
	if socksCfg != nil {
		mode = "proxy"
	}
	res := model.NATTestResult{
		Mode:     mode,
		NodeID:   nodeID,
		NodeName: nodeName,
		TestedAt: started.UTC(),
	}

	if len(stunServers) == 0 {
		stunServers = []string{"stun.miwifi.com:3478", "stun.qq.com:3478", "stun.syncthing.net:3478"}
	}

	var transport PacketTransport
	var err error
	if socksCfg != nil {
		transport, err = NewSocks5UDPTransport(ctx, *socksCfg)
		if err != nil {
			res.NATType = model.NATUDPBlocked
			res.NATGrade = "F"
			res.UDPSupported = false
			res.DurationMs = time.Since(started).Milliseconds()
			res.Error = err.Error()
			res.GamingVerdict = "节点 UDP 转发不可用"
			res.Advice = "SOCKS5 UDP Associate 握手失败：请检查该代理节点是否已启用 UDP 转发，或更换支持完整 UDP 的协议（如 VLESS-Reality / Hysteria2 / TUIC / Shadowsocks UDP）。"
			return res
		}
	} else {
		transport, err = NewDirectUDPTransport()
		if err != nil {
			res.NATType = model.NATUnknown
			res.NATGrade = "F"
			res.Error = err.Error()
			res.DurationMs = time.Since(started).Milliseconds()
			return res
		}
	}
	defer transport.Close()
	res.LocalAddr = transport.LocalAddr()

	// Step 1: Find a working dual-IP STUN server via Test I.
	var primaryAddr *net.UDPAddr
	var test1 *stunResponse
	var chosenServer string

	for _, srv := range stunServers {
		addr, rErr := resolveUDP4(srv)
		if rErr != nil {
			res.Steps = append(res.Steps, model.STUNStepTrace{
				Step:    "Test I (DNS解析)",
				Target:  srv,
				Success: false,
				Detail:  fmt.Sprintf("解析失败: %v", rErr),
			})
			continue
		}

		resp, pErr := stunExchange(ctx, transport, addr, 0, 2, 1800*time.Millisecond)
		if pErr != nil {
			res.Steps = append(res.Steps, model.STUNStepTrace{
				Step:    "Test I (基础连通与公网映射)",
				Target:  srv,
				Success: false,
				Detail:  fmt.Sprintf("无响应/超时: %v", pErr),
			})
			continue
		}

		chosenServer = srv
		primaryAddr = addr
		test1 = resp
		detail := fmt.Sprintf("外网映射 %s", resp.MappedAddr.String())
		if resp.ChangedAddr != nil {
			detail += fmt.Sprintf(" | 备用地址 %s", resp.ChangedAddr.String())
		} else {
			detail += " | 该STUN服务器未提供双IP(CHANGED-ADDRESS)，尝试下一个"
		}
		res.Steps = append(res.Steps, model.STUNStepTrace{
			Step:       "Test I (基础连通与公网映射)",
			Target:     srv,
			Success:    true,
			MappedAddr: resp.MappedAddr.String(),
			LatencyMs:  resp.LatencyMs,
			Detail:     detail,
		})
		if resp.ChangedAddr != nil {
			break
		}
	}

	if test1 == nil {
		res.NATType = model.NATUDPBlocked
		res.NATGrade = "F"
		res.UDPSupported = false
		res.MappingBehavior = "Blocked"
		res.FilteringBehavior = "Blocked"
		res.DurationMs = time.Since(started).Milliseconds()
		res.GamingVerdict = "UDP 链路被阻断，无法进行联机游戏"
		res.Advice = "所有 STUN 探测均无 UDP 回包。若为节点测试，说明节点未放行 UDP 或防火墙丢弃了 UDP；若为本地直连，请检查 Windows 防火墙或路由器设置。"
		return res
	}

	res.STUNServer = chosenServer
	res.UDPSupported = true
	res.ExternalAddr = test1.MappedAddr.String()

	if test1.ChangedAddr == nil {
		// Server responded to UDP but does not support RFC 3489/5780 dual-IP NAT classification.
		res.NATType = model.NATUnknown
		res.NATGrade = "B"
		res.MappingBehavior = "UDP Reachable (单IP STUN无法细分NAT)"
		res.FilteringBehavior = "Unknown"
		res.DurationMs = time.Since(started).Milliseconds()
		res.GamingVerdict = "UDP 畅通，但所选 STUN 服务器不支持双 IP 检测"
		res.Advice = "请在设置中配置支持 RFC 3489/5780 双 IP 的 STUN 服务器（如 stun.miwifi.com:3478、stun.qq.com:3478、stun.syncthing.net:3478）。"
		return res
	}
	res.ChangedServer = test1.ChangedAddr.String()

	sameAsLocal := mode == "direct" && isSameLocalAddr(res.LocalAddr, test1.MappedAddr)

	// Step 2: Test II — Request response from DIFFERENT IP AND DIFFERENT PORT.
	test2, err2 := stunExchange(ctx, transport, primaryAddr, changeIPFlag|changePortFlag, 2, 1800*time.Millisecond)
	if err2 == nil {
		res.Steps = append(res.Steps, model.STUNStepTrace{
			Step:       "Test II (换IP+换端口回包 / Full-Cone 检测)",
			Target:     primaryAddr.String(),
			Success:    true,
			MappedAddr: test2.MappedAddr.String(),
			LatencyMs:  test2.LatencyMs,
			Detail:     "成功收到来自不同IP和端口的回包 -> 端点无关过滤 (Full Cone)",
		})
		if sameAsLocal {
			res.NATType = model.NATOpenInternet
			res.NATGrade = "S"
			res.MappingBehavior = "Direct Public IP (无 NAT)"
			res.FilteringBehavior = "Endpoint-Independent (无限制)"
			res.GamingVerdict = "极佳 (Open Internet / 公网直通)"
			res.Advice = "具备直接公网 UDP 能力，所有 P2P 联机与主机游戏均可达到最佳联机体验。"
		} else {
			res.NATType = model.NATFullCone
			res.NATGrade = "S"
			res.MappingBehavior = "Endpoint-Independent (端点无关映射)"
			res.FilteringBehavior = "Endpoint-Independent (端点无关过滤)"
			res.GamingVerdict = "极佳 (NAT1 Full Cone — 游戏加速器黄金标准)"
			res.Advice = "支持完全圆锥型 NAT，怪物猎人/GTA/COD/主机 P2P 联机房主与匹配均畅通无阻。"
		}
		res.DurationMs = time.Since(started).Milliseconds()
		return res
	}

	res.Steps = append(res.Steps, model.STUNStepTrace{
		Step:    "Test II (换IP+换端口回包 / Full-Cone 检测)",
		Target:  primaryAddr.String(),
		Success: false,
		Detail:  "未收到跨IP回包，非 Full Cone，继续检测是否对称型 NAT",
	})

	if sameAsLocal {
		res.NATType = model.NATSymmetricFirewall
		res.NATGrade = "B"
		res.MappingBehavior = "Direct Public IP"
		res.FilteringBehavior = "Symmetric UDP Firewall"
		res.GamingVerdict = "公网 IP 但存在严格 UDP 防火墙"
		res.Advice = "建议放行游戏端口或启用 UPnP。"
		res.DurationMs = time.Since(started).Milliseconds()
		return res
	}

	// Step 3: Test I' — Send Binding Request to the ALTERNATE STUN IP:Port.
	// Compare mapped external IP:Port to detect Symmetric NAT (NAT4).
	test1Alt, errAlt := stunExchange(ctx, transport, test1.ChangedAddr, 0, 2, 1800*time.Millisecond)
	if errAlt != nil {
		res.Steps = append(res.Steps, model.STUNStepTrace{
			Step:    "Test I' (连接备用STUN IP / 对称型检测)",
			Target:  test1.ChangedAddr.String(),
			Success: false,
			Detail:  fmt.Sprintf("备用 STUN 地址超时: %v", errAlt),
		})
		res.NATType = model.NATPortRestrictedCone
		res.NATGrade = "B"
		res.MappingBehavior = "Unknown (备用STUN超时)"
		res.FilteringBehavior = "Restricted"
		res.GamingVerdict = "UDP 可用，但备用 STUN 不可达"
		res.Advice = "建议切换其他 STUN 服务器复测以确认是否为 NAT3/NAT4。"
		res.DurationMs = time.Since(started).Milliseconds()
		return res
	}

	sameMapping := test1.MappedAddr.IP.Equal(test1Alt.MappedAddr.IP) && test1.MappedAddr.Port == test1Alt.MappedAddr.Port
	res.Steps = append(res.Steps, model.STUNStepTrace{
		Step:       "Test I' (连接备用STUN IP / 对称型检测)",
		Target:     test1.ChangedAddr.String(),
		Success:    true,
		MappedAddr: test1Alt.MappedAddr.String(),
		LatencyMs:  test1Alt.LatencyMs,
		Detail: fmt.Sprintf("原映射 %s vs 新映射 %s -> %s",
			test1.MappedAddr.String(), test1Alt.MappedAddr.String(),
			ternary(sameMapping, "端口一致 (圆锥型映射)", "端口改变 (对称型映射 Symmetric NAT!)")),
	})

	if !sameMapping {
		res.NATType = model.NATSymmetric
		res.NATGrade = "D"
		res.MappingBehavior = "Address and Port-Dependent (端口随目标变化)"
		res.FilteringBehavior = "Address and Port-Dependent (严格过滤)"
		res.GamingVerdict = "较差 (NAT4 Symmetric — P2P 联机易掉线/匹配慢)"
		if mode == "proxy" {
			res.Advice = "当前代理节点为对称型 NAT！常见原因：服务端防火墙/内核未开启 Full-Cone，或代理协议不支持 packetaddr/XUDP。建议改用 Hysteria2 / TUIC / VLESS-Vision 或在自建 VPS 开启 nftables/iptables Full-Cone。"
		} else {
			res.Advice = "本地宽带为严格 NAT4（常见于运营商 CGNAT）。使用支持 Full-Cone (NAT1) 的自备游戏节点即可显著改善联机体验！"
		}
		res.DurationMs = time.Since(started).Milliseconds()
		return res
	}

	// Step 4: Test III — Send Binding Request to Alternate Server with CHANGE-PORT only.
	test3, err3 := stunExchange(ctx, transport, test1.ChangedAddr, changePortFlag, 2, 1800*time.Millisecond)
	if err3 == nil {
		res.Steps = append(res.Steps, model.STUNStepTrace{
			Step:       "Test III (同IP换端口回包 / NAT2 vs NAT3)",
			Target:     test1.ChangedAddr.String(),
			Success:    true,
			MappedAddr: test3.MappedAddr.String(),
			LatencyMs:  test3.LatencyMs,
			Detail:     "收到同IP不同端口回包 -> Restricted Cone (NAT2)",
		})
		res.NATType = model.NATRestrictedCone
		res.NATGrade = "A"
		res.MappingBehavior = "Endpoint-Independent (端点无关映射)"
		res.FilteringBehavior = "Address-Dependent (仅校验源IP)"
		res.GamingVerdict = "良好 (NAT2 Restricted Cone — 绝大多数游戏流畅)"
		res.Advice = "绝大多数 FPS/MOBA 服务器模式游戏和大部分 P2P 联机均可正常游玩。"
	} else {
		res.Steps = append(res.Steps, model.STUNStepTrace{
			Step:    "Test III (同IP换端口回包 / NAT2 vs NAT3)",
			Target:  test1.ChangedAddr.String(),
			Success: false,
			Detail:  "未收到同IP换端口回包 -> Port Restricted Cone (NAT3)",
		})
		res.NATType = model.NATPortRestrictedCone
		res.NATGrade = "B"
		res.MappingBehavior = "Endpoint-Independent (端点无关映射)"
		res.FilteringBehavior = "Address and Port-Dependent (校验源IP与端口)"
		res.GamingVerdict = "一般 (NAT3 Port Restricted — 专服游戏正常，部分P2P受限)"
		res.Advice = "Apex/Valorant/CS2/PUBG 等专用服务器游戏完全没问题；若玩怪猎/GTA等 P2P 游戏，建议优化节点出口为 NAT1。"
	}

	res.DurationMs = time.Since(started).Milliseconds()
	return res
}

func stunExchange(ctx context.Context, tr PacketTransport, target *net.UDPAddr, changeFlags uint32, retries int, timeout time.Duration) (*stunResponse, error) {
	txID := make([]byte, 12)
	if _, err := rand.Read(txID); err != nil {
		return nil, err
	}
	pkt := buildSTUNBindingRequest(txID, changeFlags)

	var lastErr error
	for attempt := 0; attempt < retries; attempt++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		start := time.Now()
		if err := tr.SendTo(pkt, target); err != nil {
			lastErr = err
			continue
		}
		deadline := time.Now().Add(timeout)
		for time.Now().Before(deadline) {
			data, from, err := tr.RecvFrom(deadline)
			if err != nil {
				lastErr = err
				break
			}
			parsed, err := parseSTUNResponse(data, txID)
			if err != nil {
				// Ignore stale/unrelated datagrams
				continue
			}
			parsed.FromAddr = from
			parsed.LatencyMs = time.Since(start).Milliseconds()
			return parsed, nil
		}
	}
	if lastErr == nil {
		lastErr = errors.New("timeout")
	}
	return nil, lastErr
}

func buildSTUNBindingRequest(txID []byte, changeFlags uint32) []byte {
	var attrs []byte
	if changeFlags != 0 {
		attrs = make([]byte, 8)
		binary.BigEndian.PutUint16(attrs[0:2], attrChangeRequest)
		binary.BigEndian.PutUint16(attrs[2:4], 4)
		binary.BigEndian.PutUint32(attrs[4:8], changeFlags)
	}
	pkt := make([]byte, 20+len(attrs))
	binary.BigEndian.PutUint16(pkt[0:2], stunBindingRequest)
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(attrs)))
	binary.BigEndian.PutUint32(pkt[4:8], stunMagicCookie)
	copy(pkt[8:20], txID[:12])
	copy(pkt[20:], attrs)
	return pkt
}

func parseSTUNResponse(data []byte, expectedTxID []byte) (*stunResponse, error) {
	if len(data) < 20 {
		return nil, errors.New("stun packet too short")
	}
	msgType := binary.BigEndian.Uint16(data[0:2])
	if msgType != stunBindingResponse {
		return nil, fmt.Errorf("unexpected stun msg type 0x%04x", msgType)
	}
	msgLen := int(binary.BigEndian.Uint16(data[2:4]))
	if len(data) < 20+msgLen {
		return nil, errors.New("truncated stun payload")
	}
	if !bytes.Equal(data[8:20], expectedTxID[:12]) {
		return nil, errors.New("stun transaction id mismatch")
	}

	resp := &stunResponse{}
	pos := 20
	end := 20 + msgLen
	for pos+4 <= end {
		attrType := binary.BigEndian.Uint16(data[pos : pos+2])
		attrLen := int(binary.BigEndian.Uint16(data[pos+2 : pos+4]))
		pos += 4
		if pos+attrLen > end {
			break
		}
		val := data[pos : pos+attrLen]
		switch attrType {
		case attrMappedAddress:
			if addr := parseSTUNAddr(val, false, expectedTxID); addr != nil && resp.MappedAddr == nil {
				resp.MappedAddr = addr
			}
		case attrXorMappedAddress:
			if addr := parseSTUNAddr(val, true, expectedTxID); addr != nil {
				resp.MappedAddr = addr // prefer XOR-MAPPED-ADDRESS
			}
		case attrChangedAddress, attrOtherAddress:
			if addr := parseSTUNAddr(val, false, expectedTxID); addr != nil {
				resp.ChangedAddr = addr
			}
		case attrSourceAddress:
			if addr := parseSTUNAddr(val, false, expectedTxID); addr != nil {
				resp.SourceAddr = addr
			}
		}
		// STUN attributes are padded to 4-byte boundary.
		padded := (attrLen + 3) &^ 3
		pos += padded
	}

	if resp.MappedAddr == nil {
		return nil, errors.New("stun response missing mapped address")
	}
	return resp, nil
}

func parseSTUNAddr(val []byte, xor bool, txID []byte) *net.UDPAddr {
	if len(val) < 8 {
		return nil
	}
	family := val[1]
	port := binary.BigEndian.Uint16(val[2:4])
	if xor {
		port ^= uint16(stunMagicCookie >> 16)
	}
	if family == 0x01 && len(val) >= 8 { // IPv4
		ipBytes := make([]byte, 4)
		copy(ipBytes, val[4:8])
		if xor {
			cookie := make([]byte, 4)
			binary.BigEndian.PutUint32(cookie, stunMagicCookie)
			for i := 0; i < 4; i++ {
				ipBytes[i] ^= cookie[i]
			}
		}
		return &net.UDPAddr{IP: net.IP(ipBytes), Port: int(port)}
	}
	if family == 0x02 && len(val) >= 20 { // IPv6
		ipBytes := make([]byte, 16)
		copy(ipBytes, val[4:20])
		if xor {
			mask := make([]byte, 16)
			binary.BigEndian.PutUint32(mask[0:4], stunMagicCookie)
			copy(mask[4:16], txID[:12])
			for i := 0; i < 16; i++ {
				ipBytes[i] ^= mask[i]
			}
		}
		return &net.UDPAddr{IP: net.IP(ipBytes), Port: int(port)}
	}
	return nil
}

func resolveUDP4(hostPort string) (*net.UDPAddr, error) {
	return net.ResolveUDPAddr("udp4", hostPort)
}

func isSameLocalAddr(localStr string, mapped *net.UDPAddr) bool {
	if mapped == nil {
		return false
	}
	lAddr, err := net.ResolveUDPAddr("udp", localStr)
	if err != nil {
		return false
	}
	if lAddr.Port != mapped.Port {
		return false
	}
	if lAddr.IP.Equal(mapped.IP) {
		return true
	}
	// If local bound to 0.0.0.0, check host interface IPs.
	if lAddr.IP.IsUnspecified() {
		ifaces, err := net.InterfaceAddrs()
		if err != nil {
			return false
		}
		for _, ifa := range ifaces {
			if ipNet, ok := ifa.(*net.IPNet); ok && ipNet.IP.Equal(mapped.IP) {
				return true
			}
		}
	}
	return false
}

func ternary(cond bool, a, b string) string {
	if cond {
		return a
	}
	return b
}
