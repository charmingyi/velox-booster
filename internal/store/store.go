package store

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"

	"velox-booster/internal/model"
)

// Store manages persistent JSON state for nodes, game profiles, and settings.
type Store struct {
	mu       sync.RWMutex
	dataDir  string
	nodes    []model.ProxyNode
	profiles []model.GameProfile
	settings model.AppSettings
}

// New initializes the JSON store inside dataDir, seeding built-in defaults on first run.
func New(dataDir string) (*Store, error) {
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return nil, err
	}
	s := &Store{
		dataDir:  dataDir,
		settings: DefaultSettings(),
		profiles: DefaultGameProfiles(),
	}
	_ = s.loadJSON("settings.json", &s.settings)
	if len(s.settings.STUNServers) == 0 {
		s.settings.STUNServers = DefaultSettings().STUNServers
	}
	if s.settings.TunMTU == 0 {
		s.settings.TunMTU = 1400
	}
	if s.settings.LocalSocksPort == 0 {
		s.settings.LocalSocksPort = 17898
	}
	if s.settings.ClashAPIPort == 0 {
		s.settings.ClashAPIPort = 19090
	}
	if s.settings.TunInterfaceName == "" {
		s.settings.TunInterfaceName = "VeloxTun"
	}
	if s.settings.TunAddress == "" {
		s.settings.TunAddress = "172.19.0.1/30"
	}
	if s.settings.TunStack == "" {
		s.settings.TunStack = "mixed"
	}
	if s.settings.DirectDNS == "" {
		s.settings.DirectDNS = "223.5.5.5"
	}
	if s.settings.RemoteDNS == "" {
		s.settings.RemoteDNS = "https://1.1.1.1/dns-query"
	}

	_ = s.loadJSON("nodes.json", &s.nodes)

	var savedProfiles []model.GameProfile
	if err := s.loadJSON("profiles.json", &savedProfiles); err == nil && len(savedProfiles) > 0 {
		// Merge any newly introduced built-in game profiles (e.g. Diablo IV added in v1.0.1)
		existing := make(map[string]bool, len(savedProfiles))
		for _, p := range savedProfiles {
			existing[p.ID] = true
		}
		for _, def := range DefaultGameProfiles() {
			if !existing[def.ID] {
				savedProfiles = append(savedProfiles, def)
			}
		}
		s.profiles = savedProfiles
		_ = s.saveJSON("profiles.json", s.profiles)
	} else {
		_ = s.saveJSON("profiles.json", s.profiles)
	}
	_ = s.saveJSON("settings.json", s.settings)
	return s, nil
}

func (s *Store) DataDir() string {
	return s.dataDir
}

func (s *Store) ListNodes() []model.ProxyNode {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]model.ProxyNode, len(s.nodes))
	copy(out, s.nodes)
	return out
}

func (s *Store) GetNode(id string) (model.ProxyNode, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, n := range s.nodes {
		if n.ID == id {
			return n, true
		}
	}
	return model.ProxyNode{}, false
}

func (s *Store) AddNodes(newNodes []model.ProxyNode) ([]model.ProxyNode, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range newNodes {
		if newNodes[i].ID == "" {
			newNodes[i].ID = genID("node")
		}
		if newNodes[i].CreatedAt.IsZero() {
			newNodes[i].CreatedAt = time.Now().UTC()
		}
		newNodes[i].UDP = true
		s.nodes = append(s.nodes, newNodes[i])
	}
	if s.settings.SelectedNodeID == "" && len(s.nodes) > 0 {
		s.settings.SelectedNodeID = s.nodes[0].ID
		_ = s.saveJSON("settings.json", s.settings)
	}
	return newNodes, s.saveJSON("nodes.json", s.nodes)
}

func (s *Store) UpdateNode(node model.ProxyNode) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.nodes {
		if s.nodes[i].ID == node.ID {
			if node.CreatedAt.IsZero() {
				node.CreatedAt = s.nodes[i].CreatedAt
			}
			s.nodes[i] = node
			return s.saveJSON("nodes.json", s.nodes)
		}
	}
	return errors.New("node not found")
}

func (s *Store) UpdateNodeProbe(id string, latencyMs int, natType string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := false
	for i := range s.nodes {
		if s.nodes[i].ID == id {
			if latencyMs > 0 {
				s.nodes[i].LastLatencyMs = latencyMs
				changed = true
			}
			if natType != "" {
				s.nodes[i].LastNATType = natType
				changed = true
			}
			break
		}
	}
	if changed {
		_ = s.saveJSON("nodes.json", s.nodes)
	}
}

func (s *Store) DeleteNode(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	idx := -1
	for i, n := range s.nodes {
		if n.ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return errors.New("node not found")
	}
	s.nodes = append(s.nodes[:idx], s.nodes[idx+1:]...)
	if s.settings.SelectedNodeID == id {
		if len(s.nodes) > 0 {
			s.settings.SelectedNodeID = s.nodes[0].ID
		} else {
			s.settings.SelectedNodeID = ""
		}
		_ = s.saveJSON("settings.json", s.settings)
	}
	return s.saveJSON("nodes.json", s.nodes)
}

func (s *Store) ListProfiles() []model.GameProfile {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]model.GameProfile, len(s.profiles))
	copy(out, s.profiles)
	return out
}

func (s *Store) GetProfile(id string) (model.GameProfile, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, p := range s.profiles {
		if p.ID == id {
			return p, true
		}
	}
	return model.GameProfile{}, false
}

func (s *Store) SaveProfile(p model.GameProfile) (model.GameProfile, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p.ID == "" {
		p.ID = genID("game")
	}
	if p.SplitMode == "" {
		p.SplitMode = model.SplitModeHybrid
	}
	if p.Icon == "" {
		p.Icon = "🎮"
	}
	found := false
	for i := range s.profiles {
		if s.profiles[i].ID == p.ID {
			s.profiles[i] = p
			found = true
			break
		}
	}
	if !found {
		s.profiles = append(s.profiles, p)
	}
	return p, s.saveJSON("profiles.json", s.profiles)
}

func (s *Store) DeleteProfile(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, p := range s.profiles {
		if p.ID == id {
			s.profiles = append(s.profiles[:i], s.profiles[i+1:]...)
			if s.settings.SelectedProfileID == id && len(s.profiles) > 0 {
				s.settings.SelectedProfileID = s.profiles[0].ID
				_ = s.saveJSON("settings.json", s.settings)
			}
			return s.saveJSON("profiles.json", s.profiles)
		}
	}
	return errors.New("profile not found")
}

func (s *Store) GetSettings() model.AppSettings {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.settings
}

func (s *Store) SaveSettings(next model.AppSettings) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.settings = next
	return s.saveJSON("settings.json", s.settings)
}

func (s *Store) loadJSON(filename string, dst any) error {
	b, err := os.ReadFile(filepath.Join(s.dataDir, filename))
	if err != nil {
		return err
	}
	return json.Unmarshal(b, dst)
}

func (s *Store) saveJSON(filename string, src any) error {
	b, err := json.MarshalIndent(src, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(s.dataDir, filename+".tmp")
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(s.dataDir, filename))
}

func genID(prefix string) string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return prefix + "_" + hex.EncodeToString(b[:])
}
