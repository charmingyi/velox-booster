package splittunnel

import (
	"fmt"
	"net"
	"strings"
)

// ParsedRulePack holds the result of importing a Netch (.txt) or SSTap (.rules) file.
type ParsedRulePack struct {
	SuggestedName string   `json:"suggested_name"`
	CIDRs         []string `json:"cidrs"`
	InvalidLines  []string `json:"invalid_lines,omitempty"`
	TotalLines    int      `json:"total_lines"`
}

// ParseNetchOrSSTapRules parses Netch .txt and SSTap .rules CIDR lists.
// SSTap header lines look like: "#Apex Legends,Apex英雄,0,0,1,0,1,0,By-Rule"
// Netch rule files contain one CIDR or IP per line, with optional # or // comments.
func ParseNetchOrSSTapRules(content string) ParsedRulePack {
	var out ParsedRulePack
	seen := make(map[string]struct{})
	lines := strings.Split(content, "\n")

	for i, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		out.TotalLines++

		// Parse SSTap metadata header if present on first comment line.
		if strings.HasPrefix(line, "#") {
			if out.SuggestedName == "" {
				hdr := strings.TrimPrefix(line, "#")
				parts := strings.Split(hdr, ",")
				if len(parts) >= 2 && strings.TrimSpace(parts[1]) != "" {
					out.SuggestedName = strings.TrimSpace(parts[1])
				} else if strings.TrimSpace(parts[0]) != "" && !strings.Contains(parts[0], " ") {
					out.SuggestedName = strings.TrimSpace(parts[0])
				}
			}
			continue
		}
		if strings.HasPrefix(line, "//") || strings.HasPrefix(line, ";") {
			continue
		}

		// Strip inline comments
		if idx := strings.IndexAny(line, "#;"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		// Skip Netch exclusion lines prefixed with '!' (handled separately)
		if strings.HasPrefix(line, "!") {
			continue
		}

		normalized, err := normalizeCIDR(line)
		if err != nil {
			out.InvalidLines = append(out.InvalidLines, fmt.Sprintf("line %d: %q (%v)", i+1, line, err))
			continue
		}
		if _, dup := seen[normalized]; !dup {
			seen[normalized] = struct{}{}
			out.CIDRs = append(out.CIDRs, normalized)
		}
	}
	return out
}

func normalizeCIDR(s string) (string, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		_, ipNet, err := net.ParseCIDR(s)
		if err != nil {
			return "", err
		}
		return ipNet.String(), nil
	}
	ip := net.ParseIP(s)
	if ip == nil {
		return "", fmt.Errorf("not a valid IP or CIDR")
	}
	if ip.To4() != nil {
		return ip.String() + "/32", nil
	}
	return ip.String() + "/128", nil
}
