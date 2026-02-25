package peer

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// TrustedPeer is a persisted trust entry mapped by user handle.
type TrustedPeer struct {
	PublicKeyB64 string `json:"public_key_b64"`
	Fingerprint  string `json:"fingerprint"`
	LastIP       string `json:"last_ip"`
	LastSeen     int64  `json:"last_seen"`
}

// DiscoveredPeer is cached from UDP discovery.
type DiscoveredPeer struct {
	User        string `json:"user"`
	IP          string `json:"ip"`
	DeviceID    string `json:"device_id"`
	TCPPort     int    `json:"tcp_port"`
	UIPort      int    `json:"ui_port"`
	Fingerprint string `json:"fingerprint"`
	PubKeyB64   string `json:"pubkey_b64"`
	TS          int64  `json:"ts"`
	LastSeen    int64  `json:"last_seen"`
}

func trustPath(dataDir string) string {
	return filepath.Join(dataDir, "trusted_peers.json")
}

func cachePath(dataDir string) string {
	return filepath.Join(dataDir, "peers_cache.json")
}

func LoadTrust(dataDir string) (map[string]TrustedPeer, error) {
	path := trustPath(dataDir)
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return map[string]TrustedPeer{}, nil
		}
		return nil, err
	}
	var out map[string]TrustedPeer
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, fmt.Errorf("invalid trust store %s: %w", path, err)
	}
	if out == nil {
		out = map[string]TrustedPeer{}
	}
	return out, nil
}

func SaveTrust(dataDir string, trust map[string]TrustedPeer) error {
	if trust == nil {
		trust = map[string]TrustedPeer{}
	}
	b, err := json.MarshalIndent(trust, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(trustPath(dataDir), b, 0o644)
}

func FindTrustedByFingerprint(trust map[string]TrustedPeer, fp string) (string, TrustedPeer, bool) {
	for user, entry := range trust {
		if entry.Fingerprint == fp {
			return user, entry, true
		}
	}
	return "", TrustedPeer{}, false
}

func LoadCache(dataDir string) ([]DiscoveredPeer, error) {
	path := cachePath(dataDir)
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []DiscoveredPeer{}, nil
		}
		return nil, err
	}
	var out []DiscoveredPeer
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, fmt.Errorf("invalid peer cache %s: %w", path, err)
	}
	if out == nil {
		out = []DiscoveredPeer{}
	}
	return out, nil
}

func SaveCache(dataDir string, peers []DiscoveredPeer) error {
	if peers == nil {
		peers = []DiscoveredPeer{}
	}
	b, err := json.MarshalIndent(peers, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(cachePath(dataDir), b, 0o644)
}

func MergeCache(existing, fresh []DiscoveredPeer) []DiscoveredPeer {
	byFP := map[string]DiscoveredPeer{}
	for _, p := range existing {
		if p.Fingerprint != "" {
			byFP[p.Fingerprint] = p
		}
	}
	now := time.Now().Unix()
	for _, p := range fresh {
		if p.LastSeen == 0 {
			p.LastSeen = now
		}
		if cur, ok := byFP[p.Fingerprint]; !ok || p.TS >= cur.TS {
			byFP[p.Fingerprint] = p
		}
	}
	out := make([]DiscoveredPeer, 0, len(byFP))
	for _, v := range byFP {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LastSeen > out[j].LastSeen })
	return out
}

func NewestByUser(peers []DiscoveredPeer, user string) (DiscoveredPeer, bool) {
	var best DiscoveredPeer
	ok := false
	for _, p := range peers {
		if p.User != user {
			continue
		}
		if !ok || p.TS > best.TS {
			best = p
			ok = true
		}
	}
	return best, ok
}
