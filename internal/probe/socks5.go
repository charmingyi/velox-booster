package probe

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"
)

// PacketTransport abstracts a UDP datagram channel (either Direct OS UDP or SOCKS5 UDP Associate).
type PacketTransport interface {
	SendTo(payload []byte, dst *net.UDPAddr) error
	RecvFrom(deadline time.Time) ([]byte, *net.UDPAddr, error)
	LocalAddr() string
	Close() error
}

// DirectUDPTransport sends/receives raw UDP packets directly on the host network.
type DirectUDPTransport struct {
	conn *net.UDPConn
}

func NewDirectUDPTransport() (*DirectUDPTransport, error) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return nil, err
	}
	return &DirectUDPTransport{conn: conn}, nil
}

func (d *DirectUDPTransport) SendTo(payload []byte, dst *net.UDPAddr) error {
	_, err := d.conn.WriteToUDP(payload, dst)
	return err
}

func (d *DirectUDPTransport) RecvFrom(deadline time.Time) ([]byte, *net.UDPAddr, error) {
	if err := d.conn.SetReadDeadline(deadline); err != nil {
		return nil, nil, err
	}
	buf := make([]byte, 4096)
	n, addr, err := d.conn.ReadFromUDP(buf)
	if err != nil {
		return nil, nil, err
	}
	return buf[:n], addr, nil
}

func (d *DirectUDPTransport) LocalAddr() string {
	return d.conn.LocalAddr().String()
}

func (d *DirectUDPTransport) Close() error {
	return d.conn.Close()
}

// Socks5Config defines connection settings for a SOCKS5 proxy (local sing-box or remote node).
type Socks5Config struct {
	Address  string
	Username string
	Password string
}

// DialSocks5TCP connects to targetHost:targetPort through a SOCKS5 server and returns
// the connection plus the exact CONNECT round-trip duration (which approximates full-chain TCP RTT).
func DialSocks5TCP(ctx context.Context, cfg Socks5Config, targetHost string, targetPort int) (net.Conn, time.Duration, error) {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", cfg.Address)
	if err != nil {
		return nil, 0, fmt.Errorf("dial socks5 %s: %w", cfg.Address, err)
	}

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(6 * time.Second))
	}

	if err := socks5Handshake(conn, cfg.Username, cfg.Password); err != nil {
		_ = conn.Close()
		return nil, 0, err
	}

	req := buildSocks5Request(0x01, targetHost, targetPort)
	start := time.Now()
	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		return nil, 0, fmt.Errorf("socks5 connect write: %w", err)
	}
	if _, _, err := readSocks5Reply(conn); err != nil {
		_ = conn.Close()
		return nil, 0, err
	}
	rtt := time.Since(start)
	_ = conn.SetDeadline(time.Time{})
	return conn, rtt, nil
}

// Socks5UDPTransport implements RFC 1928 UDP Associate over a SOCKS5 proxy.
type Socks5UDPTransport struct {
	ctrlConn  net.Conn
	udpConn   *net.UDPConn
	relayAddr *net.UDPAddr
}

func NewSocks5UDPTransport(ctx context.Context, cfg Socks5Config) (*Socks5UDPTransport, error) {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	ctrlConn, err := dialer.DialContext(ctx, "tcp", cfg.Address)
	if err != nil {
		return nil, fmt.Errorf("dial socks5 ctrl %s: %w", cfg.Address, err)
	}
	_ = ctrlConn.SetDeadline(time.Now().Add(6 * time.Second))

	if err := socks5Handshake(ctrlConn, cfg.Username, cfg.Password); err != nil {
		_ = ctrlConn.Close()
		return nil, err
	}

	// Send UDP ASSOCIATE (CMD=0x03) with 0.0.0.0:0
	req := buildSocks5Request(0x03, "0.0.0.0", 0)
	if _, err := ctrlConn.Write(req); err != nil {
		_ = ctrlConn.Close()
		return nil, fmt.Errorf("socks5 udp associate write: %w", err)
	}

	bndHost, bndPort, err := readSocks5Reply(ctrlConn)
	if err != nil {
		_ = ctrlConn.Close()
		return nil, fmt.Errorf("socks5 udp associate failed (node may not support UDP): %w", err)
	}
	_ = ctrlConn.SetDeadline(time.Time{})

	// Many SOCKS5 servers return 0.0.0.0 or :: as BND.ADDR; substitute proxy's host IP.
	if bndHost == "" || bndHost == "0.0.0.0" || bndHost == "::" {
		host, _, _ := net.SplitHostPort(cfg.Address)
		bndHost = host
	}
	relayAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(bndHost, strconv.Itoa(bndPort)))
	if err != nil {
		_ = ctrlConn.Close()
		return nil, fmt.Errorf("resolve socks5 udp relay %s:%d: %w", bndHost, bndPort, err)
	}

	udpNet := "udp6"
	var localBind *net.UDPAddr
	if relayAddr.IP.To4() != nil {
		udpNet = "udp4"
		if relayAddr.IP.IsLoopback() {
			// Explicitly bind 127.0.0.1 on Windows so Defender Firewall never blocks loopback UDP replies.
			localBind = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0}
		}
	} else if relayAddr.IP.IsLoopback() {
		localBind = &net.UDPAddr{IP: net.IPv6loopback, Port: 0}
	}
	udpConn, err := net.ListenUDP(udpNet, localBind)
	if err != nil {
		_ = ctrlConn.Close()
		return nil, err
	}

	return &Socks5UDPTransport{
		ctrlConn:  ctrlConn,
		udpConn:   udpConn,
		relayAddr: relayAddr,
	}, nil
}

func (s *Socks5UDPTransport) SendTo(payload []byte, dst *net.UDPAddr) error {
	pkt, err := wrapSocks5UDP(dst, payload)
	if err != nil {
		return err
	}
	_, err = s.udpConn.WriteToUDP(pkt, s.relayAddr)
	return err
}

func (s *Socks5UDPTransport) RecvFrom(deadline time.Time) ([]byte, *net.UDPAddr, error) {
	if err := s.udpConn.SetReadDeadline(deadline); err != nil {
		return nil, nil, err
	}
	buf := make([]byte, 4096)
	n, _, err := s.udpConn.ReadFromUDP(buf)
	if err != nil {
		return nil, nil, err
	}
	return unwrapSocks5UDP(buf[:n])
}

func (s *Socks5UDPTransport) LocalAddr() string {
	return s.relayAddr.String()
}

func (s *Socks5UDPTransport) Close() error {
	_ = s.udpConn.Close()
	return s.ctrlConn.Close()
}

func socks5Handshake(conn net.Conn, user, pass string) error {
	methods := []byte{0x00}
	if user != "" {
		methods = []byte{0x00, 0x02}
	}
	greet := append([]byte{0x05, byte(len(methods))}, methods...)
	if _, err := conn.Write(greet); err != nil {
		return fmt.Errorf("socks5 greeting write: %w", err)
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return fmt.Errorf("socks5 greeting read: %w", err)
	}
	if resp[0] != 0x05 {
		return fmt.Errorf("unexpected socks version %d", resp[0])
	}
	switch resp[1] {
	case 0x00:
		return nil
	case 0x02:
		if len(user) > 255 || len(pass) > 255 {
			return errors.New("socks5 credentials too long")
		}
		auth := make([]byte, 0, 3+len(user)+len(pass))
		auth = append(auth, 0x01, byte(len(user)))
		auth = append(auth, []byte(user)...)
		auth = append(auth, byte(len(pass)))
		auth = append(auth, []byte(pass)...)
		if _, err := conn.Write(auth); err != nil {
			return err
		}
		ar := make([]byte, 2)
		if _, err := io.ReadFull(conn, ar); err != nil {
			return err
		}
		if ar[1] != 0x00 {
			return errors.New("socks5 username/password authentication rejected")
		}
		return nil
	default:
		return fmt.Errorf("socks5 unsupported auth method 0x%02x", resp[1])
	}
}

func buildSocks5Request(cmd byte, host string, port int) []byte {
	req := []byte{0x05, cmd, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		req = append(req, 0x03, byte(len(host)))
		req = append(req, []byte(host)...)
	}
	p := make([]byte, 2)
	binary.BigEndian.PutUint16(p, uint16(port))
	return append(req, p...)
}

func readSocks5Reply(conn net.Conn) (string, int, error) {
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return "", 0, fmt.Errorf("socks5 reply header: %w", err)
	}
	if hdr[0] != 0x05 {
		return "", 0, fmt.Errorf("invalid socks5 reply version %d", hdr[0])
	}
	if hdr[1] != 0x00 {
		return "", 0, fmt.Errorf("socks5 reply error code 0x%02x (%s)", hdr[1], socks5ReplyText(hdr[1]))
	}
	var host string
	switch hdr[3] {
	case 0x01:
		b := make([]byte, 4)
		if _, err := io.ReadFull(conn, b); err != nil {
			return "", 0, err
		}
		host = net.IP(b).String()
	case 0x04:
		b := make([]byte, 16)
		if _, err := io.ReadFull(conn, b); err != nil {
			return "", 0, err
		}
		host = net.IP(b).String()
	case 0x03:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(conn, lb); err != nil {
			return "", 0, err
		}
		b := make([]byte, int(lb[0]))
		if _, err := io.ReadFull(conn, b); err != nil {
			return "", 0, err
		}
		host = string(b)
	default:
		return "", 0, fmt.Errorf("unsupported socks5 atyp 0x%02x", hdr[3])
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(conn, pb); err != nil {
		return "", 0, err
	}
	return host, int(binary.BigEndian.Uint16(pb)), nil
}

func wrapSocks5UDP(dst *net.UDPAddr, payload []byte) ([]byte, error) {
	if dst == nil || dst.IP == nil {
		return nil, errors.New("nil udp destination")
	}
	var hdr []byte
	if ip4 := dst.IP.To4(); ip4 != nil {
		hdr = make([]byte, 10+len(payload))
		hdr[3] = 0x01
		copy(hdr[4:8], ip4)
		binary.BigEndian.PutUint16(hdr[8:10], uint16(dst.Port))
		copy(hdr[10:], payload)
	} else {
		ip16 := dst.IP.To16()
		hdr = make([]byte, 22+len(payload))
		hdr[3] = 0x04
		copy(hdr[4:20], ip16)
		binary.BigEndian.PutUint16(hdr[20:22], uint16(dst.Port))
		copy(hdr[22:], payload)
	}
	return hdr, nil
}

func unwrapSocks5UDP(pkt []byte) ([]byte, *net.UDPAddr, error) {
	if len(pkt) < 10 {
		return nil, nil, errors.New("socks5 udp packet too short")
	}
	if pkt[2] != 0x00 {
		return nil, nil, errors.New("socks5 udp fragmentation not supported")
	}
	atyp := pkt[3]
	var ip net.IP
	var offset int
	switch atyp {
	case 0x01:
		if len(pkt) < 10 {
			return nil, nil, errors.New("short ipv4 socks5 udp")
		}
		ip = net.IP(append([]byte(nil), pkt[4:8]...))
		offset = 8
	case 0x04:
		if len(pkt) < 22 {
			return nil, nil, errors.New("short ipv6 socks5 udp")
		}
		ip = net.IP(append([]byte(nil), pkt[4:20]...))
		offset = 20
	case 0x03:
		dlen := int(pkt[4])
		if len(pkt) < 5+dlen+2 {
			return nil, nil, errors.New("short domain socks5 udp")
		}
		domain := string(pkt[5 : 5+dlen])
		ips, _ := net.LookupIP(domain)
		if len(ips) > 0 {
			ip = ips[0]
		}
		offset = 5 + dlen
	default:
		return nil, nil, fmt.Errorf("unknown socks5 udp atyp 0x%02x", atyp)
	}
	port := int(binary.BigEndian.Uint16(pkt[offset : offset+2]))
	data := append([]byte(nil), pkt[offset+2:]...)
	return data, &net.UDPAddr{IP: ip, Port: port}, nil
}

func socks5ReplyText(code byte) string {
	switch code {
	case 0x01:
		return "general SOCKS server failure"
	case 0x02:
		return "connection not allowed by ruleset"
	case 0x03:
		return "network unreachable"
	case 0x04:
		return "host unreachable"
	case 0x05:
		return "connection refused"
	case 0x06:
		return "TTL expired"
	case 0x07:
		return "command not supported (UDP Associate disabled?)"
	case 0x08:
		return "address type not supported"
	default:
		return "unknown error"
	}
}
