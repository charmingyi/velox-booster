package parser

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"velox-booster/internal/model"
)

// ParseBatch parses either a single URI, multiple newline-separated URIs,
// or a Base64-encoded subscription payload containing multiple URIs.
func ParseBatch(raw string, group string) ([]model.ProxyNode, []string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, []string{"empty input"}
	}

	// If it doesn't contain a known scheme, try base64 decoding (subscription format).
	if !containsKnownScheme(trimmed) {
		if decoded, err := decodeBase64Flexible(trimmed); err == nil && containsKnownScheme(decoded) {
			trimmed = decoded
		}
	}

	lines := strings.Split(trimmed, "\n")
	var nodes []model.ProxyNode
	var errs []string
	for i, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		node, err := ParseURI(line)
		if err != nil {
			errs = append(errs, fmt.Sprintf("line %d: %v", i+1, err))
			continue
		}
		if group != "" {
			node.Group = group
		}
		nodes = append(nodes, node)
	}
	return nodes, errs
}

func containsKnownScheme(s string) bool {
	schemes := []string{"vless://", "vmess://", "trojan://", "ss://", "hy2://", "hysteria2://", "tuic://", "socks5://", "socks://"}
	lower := strings.ToLower(s)
	for _, sc := range schemes {
		if strings.Contains(lower, sc) {
			return true
		}
	}
	return false
}

// ParseURI parses a single proxy share URI into a ProxyNode.
func ParseURI(uri string) (model.ProxyNode, error) {
	uri = strings.TrimSpace(uri)
	lower := strings.ToLower(uri)

	var node model.ProxyNode
	var err error
	switch {
	case strings.HasPrefix(lower, "vless://"):
		node, err = parseVLESS(uri)
	case strings.HasPrefix(lower, "vmess://"):
		node, err = parseVMess(uri)
	case strings.HasPrefix(lower, "trojan://"):
		node, err = parseTrojan(uri)
	case strings.HasPrefix(lower, "ss://"):
		node, err = parseShadowsocks(uri)
	case strings.HasPrefix(lower, "hy2://") || strings.HasPrefix(lower, "hysteria2://"):
		node, err = parseHysteria2(uri)
	case strings.HasPrefix(lower, "tuic://"):
		node, err = parseTUIC(uri)
	case strings.HasPrefix(lower, "socks5://") || strings.HasPrefix(lower, "socks://"):
		node, err = parseSOCKS5(uri)
	default:
		return model.ProxyNode{}, fmt.Errorf("unsupported proxy scheme in %q", truncate(uri, 24))
	}
	if err != nil {
		return model.ProxyNode{}, err
	}

	if node.ID == "" {
		node.ID = newID("node")
	}
	if node.Name == "" {
		node.Name = fmt.Sprintf("%s-%s:%d", strings.ToUpper(string(node.Protocol)), node.Server, node.Port)
	}
	node.UDP = true
	node.RawURI = uri
	node.CreatedAt = time.Now().UTC()
	return node, nil
}

func parseVLESS(raw string) (model.ProxyNode, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return model.ProxyNode{}, err
	}
	port, err := parsePort(u.Port(), 443)
	if err != nil {
		return model.ProxyNode{}, err
	}
	q := u.Query()
	sec := strings.ToLower(q.Get("security"))
	name, _ := url.QueryUnescape(u.Fragment)

	node := model.ProxyNode{
		Name:           strings.TrimSpace(name),
		Protocol:       model.ProtoVLESS,
		Server:         u.Hostname(),
		Port:           port,
		UUID:           u.User.Username(),
		Flow:           q.Get("flow"),
		Network:        defaultStr(q.Get("type"), "tcp"),
		Path:           firstNonEmpty(q.Get("path"), q.Get("serviceName")),
		Host:           firstNonEmpty(q.Get("host"), q.Get("authority")),
		SNI:            firstNonEmpty(q.Get("sni"), q.Get("peer")),
		Fingerprint:    defaultStr(q.Get("fp"), "chrome"),
		ALPN:           splitNonEmpty(q.Get("alpn"), ","),
		AllowInsecure:  parseBool(q.Get("allowInsecure")) || parseBool(q.Get("insecure")),
		TLS:            sec == "tls" || sec == "reality",
		Reality:        sec == "reality",
		RealityPubKey:  q.Get("pbk"),
		RealityShortID: q.Get("sid"),
	}
	if node.Server == "" || node.UUID == "" {
		return model.ProxyNode{}, errors.New("vless requires server and uuid")
	}
	return node, nil
}

type vmessJSON struct {
	V    any    `json:"v"`
	PS   string `json:"ps"`
	Add  string `json:"add"`
	Port any    `json:"port"`
	ID   string `json:"id"`
	Aid  any    `json:"aid"`
	Scy  string `json:"scy"`
	Net  string `json:"net"`
	Type string `json:"type"`
	Host string `json:"host"`
	Path string `json:"path"`
	TLS  string `json:"tls"`
	SNI  string `json:"sni"`
	ALPN string `json:"alpn"`
	FP   string `json:"fp"`
}

func parseVMess(raw string) (model.ProxyNode, error) {
	payload := strings.TrimPrefix(raw, "vmess://")
	payload = strings.TrimPrefix(payload, "VMESS://")
	decoded, err := decodeBase64Flexible(payload)
	if err != nil {
		return model.ProxyNode{}, fmt.Errorf("invalid vmess base64: %w", err)
	}
	var v vmessJSON
	if err := json.Unmarshal([]byte(decoded), &v); err != nil {
		return model.ProxyNode{}, fmt.Errorf("invalid vmess json: %w", err)
	}
	port := anyToInt(v.Port)
	if v.Add == "" || port <= 0 || v.ID == "" {
		return model.ProxyNode{}, errors.New("vmess missing add/port/id")
	}
	return model.ProxyNode{
		Name:        strings.TrimSpace(v.PS),
		Protocol:    model.ProtoVMess,
		Server:      v.Add,
		Port:        port,
		UUID:        v.ID,
		AlterID:     anyToInt(v.Aid),
		Security:    defaultStr(v.Scy, "auto"),
		Network:     defaultStr(v.Net, "tcp"),
		Host:        v.Host,
		Path:        v.Path,
		TLS:         strings.EqualFold(v.TLS, "tls"),
		SNI:         firstNonEmpty(v.SNI, v.Host),
		Fingerprint: v.FP,
		ALPN:        splitNonEmpty(v.ALPN, ","),
	}, nil
}

func parseTrojan(raw string) (model.ProxyNode, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return model.ProxyNode{}, err
	}
	port, err := parsePort(u.Port(), 443)
	if err != nil {
		return model.ProxyNode{}, err
	}
	q := u.Query()
	name, _ := url.QueryUnescape(u.Fragment)
	pass := u.User.Username()
	if p, ok := u.User.Password(); ok && p != "" {
		pass = pass + ":" + p
	}
	if u.Hostname() == "" || pass == "" {
		return model.ProxyNode{}, errors.New("trojan requires server and password")
	}
	sec := strings.ToLower(q.Get("security"))
	return model.ProxyNode{
		Name:          strings.TrimSpace(name),
		Protocol:      model.ProtoTrojan,
		Server:        u.Hostname(),
		Port:          port,
		Password:      pass,
		Network:       defaultStr(q.Get("type"), "tcp"),
		Path:          firstNonEmpty(q.Get("path"), q.Get("serviceName")),
		Host:          q.Get("host"),
		TLS:           sec != "none",
		SNI:           firstNonEmpty(q.Get("sni"), q.Get("peer"), u.Hostname()),
		Fingerprint:   q.Get("fp"),
		ALPN:          splitNonEmpty(q.Get("alpn"), ","),
		AllowInsecure: parseBool(q.Get("allowInsecure")) || parseBool(q.Get("insecure")),
	}, nil
}

func parseShadowsocks(raw string) (model.ProxyNode, error) {
	body := raw[5:] // strip ss://
	name := ""
	if idx := strings.Index(body, "#"); idx >= 0 {
		name, _ = url.QueryUnescape(body[idx+1:])
		body = body[:idx]
	}
	uot := false
	if idx := strings.Index(body, "?"); idx >= 0 {
		queryPart := body[idx+1:]
		body = body[:idx]
		if q, err := url.ParseQuery(queryPart); err == nil {
			uot = parseBool(q.Get("uot")) || parseBool(q.Get("udp_over_tcp"))
		}
	}

	var method, password, hostPort string
	if atIdx := strings.LastIndex(body, "@"); atIdx >= 0 {
		// SIP002: base64(method:password)@host:port OR url-encoded/plain method:password@host:port
		// Use PathUnescape (NOT QueryUnescape) so '+' inside base64 SS-2022 keys is never turned into space!
		userPart := body[:atIdx]
		hostPort = body[atIdx+1:]
		if unesc, err := url.PathUnescape(userPart); err == nil && strings.Contains(unesc, ":") {
			userPart = unesc
		} else if !strings.Contains(userPart, ":") {
			decoded, err := decodeBase64Flexible(userPart)
			if err != nil {
				return model.ProxyNode{}, fmt.Errorf("invalid ss userinfo: %w", err)
			}
			userPart = decoded
		}
		colon := strings.Index(userPart, ":")
		if colon <= 0 {
			return model.ProxyNode{}, errors.New("invalid ss method:password")
		}
		method = userPart[:colon]
		password = userPart[colon+1:]
	} else {
		// Legacy: ss://base64(method:password@host:port)
		decoded, err := decodeBase64Flexible(body)
		if err != nil {
			return model.ProxyNode{}, fmt.Errorf("invalid legacy ss base64: %w", err)
		}
		at := strings.LastIndex(decoded, "@")
		if at < 0 {
			return model.ProxyNode{}, errors.New("invalid legacy ss format")
		}
		userPart := decoded[:at]
		hostPort = decoded[at+1:]
		colon := strings.Index(userPart, ":")
		if colon <= 0 {
			return model.ProxyNode{}, errors.New("invalid legacy ss method:password")
		}
		method = userPart[:colon]
		password = userPart[colon+1:]
	}

	u, err := url.Parse("ss://" + hostPort)
	if err != nil {
		return model.ProxyNode{}, err
	}
	port, err := parsePort(u.Port(), 0)
	if err != nil || port <= 0 || u.Hostname() == "" {
		return model.ProxyNode{}, errors.New("invalid ss server/port")
	}

	return model.ProxyNode{
		Name:       strings.TrimSpace(name),
		Protocol:   model.ProtoShadowsocks,
		Server:     u.Hostname(),
		Port:       port,
		Method:     method,
		Password:   password,
		UDPOverTCP: uot,
	}, nil
}

func parseHysteria2(raw string) (model.ProxyNode, error) {
	norm := raw
	if strings.HasPrefix(strings.ToLower(norm), "hy2://") {
		norm = "hysteria2://" + norm[6:]
	}
	u, err := url.Parse(norm)
	if err != nil {
		return model.ProxyNode{}, err
	}
	port, err := parsePort(u.Port(), 443)
	if err != nil {
		return model.ProxyNode{}, err
	}
	q := u.Query()
	name, _ := url.QueryUnescape(u.Fragment)
	pass := u.User.Username()
	if p, ok := u.User.Password(); ok && p != "" {
		pass = pass + ":" + p
	}
	if u.Hostname() == "" || pass == "" {
		return model.ProxyNode{}, errors.New("hysteria2 requires server and password")
	}
	upMbps, _ := strconv.Atoi(q.Get("upmbps"))
	downMbps, _ := strconv.Atoi(q.Get("downmbps"))

	return model.ProxyNode{
		Name:          strings.TrimSpace(name),
		Protocol:      model.ProtoHysteria2,
		Server:        u.Hostname(),
		Port:          port,
		Password:      pass,
		TLS:           true,
		SNI:           firstNonEmpty(q.Get("sni"), u.Hostname()),
		AllowInsecure: parseBool(q.Get("insecure")) || parseBool(q.Get("allowInsecure")),
		ObfsType:      q.Get("obfs"),
		ObfsPassword:  q.Get("obfs-password"),
		UpMbps:        upMbps,
		DownMbps:      downMbps,
	}, nil
}

func parseTUIC(raw string) (model.ProxyNode, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return model.ProxyNode{}, err
	}
	port, err := parsePort(u.Port(), 443)
	if err != nil {
		return model.ProxyNode{}, err
	}
	q := u.Query()
	name, _ := url.QueryUnescape(u.Fragment)
	pass, _ := u.User.Password()
	if u.Hostname() == "" || u.User.Username() == "" {
		return model.ProxyNode{}, errors.New("tuic requires server and uuid")
	}
	return model.ProxyNode{
		Name:          strings.TrimSpace(name),
		Protocol:      model.ProtoTUIC,
		Server:        u.Hostname(),
		Port:          port,
		UUID:          u.User.Username(),
		Password:      pass,
		TLS:           true,
		SNI:           firstNonEmpty(q.Get("sni"), u.Hostname()),
		ALPN:          splitNonEmpty(defaultStr(q.Get("alpn"), "h3"), ","),
		Congestion:    defaultStr(q.Get("congestion_control"), "bbr"),
		AllowInsecure: parseBool(q.Get("allow_insecure")) || parseBool(q.Get("insecure")),
	}, nil
}

func parseSOCKS5(raw string) (model.ProxyNode, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return model.ProxyNode{}, err
	}
	port, err := parsePort(u.Port(), 1080)
	if err != nil {
		return model.ProxyNode{}, err
	}
	name, _ := url.QueryUnescape(u.Fragment)
	if u.Hostname() == "" {
		return model.ProxyNode{}, errors.New("socks5 requires server")
	}
	user := ""
	pass := ""
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}
	return model.ProxyNode{
		Name:     strings.TrimSpace(name),
		Protocol: model.ProtoSOCKS5,
		Server:   u.Hostname(),
		Port:     port,
		Username: user,
		Password: pass,
	}, nil
}

func decodeBase64Flexible(s string) (string, error) {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", "")
	if m := len(s) % 4; m != 0 {
		s += strings.Repeat("=", 4-m)
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return string(b), nil
	}
	if b, err := base64.URLEncoding.DecodeString(s); err == nil {
		return string(b), nil
	}
	return "", errors.New("base64 decode failed")
}

func parsePort(p string, fallback int) (int, error) {
	if p == "" {
		return fallback, nil
	}
	n, err := strconv.Atoi(p)
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("invalid port %q", p)
	}
	return n, nil
}

func parseBool(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func defaultStr(s, def string) string {
	if strings.TrimSpace(s) == "" {
		return def
	}
	return strings.TrimSpace(s)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func splitNonEmpty(s, sep string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, sep)
	var out []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func anyToInt(v any) int {
	switch val := v.(type) {
	case float64:
		return int(val)
	case int:
		return val
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(val))
		return n
	default:
		return 0
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

func newID(prefix string) string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return prefix + "_" + hex.EncodeToString(b[:])
}
