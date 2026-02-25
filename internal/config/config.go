package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	DefaultDiscoveryPort = 45454
	DefaultUIPort        = 45455
	DefaultTCPPort       = 45456
)

// Config holds daemon and client identity/runtime settings.
type Config struct {
	User          string `json:"user"`
	DiscoveryPort int    `json:"discovery_port,omitempty"`
	UIPort        int    `json:"ui_port,omitempty"`
	TCPPort       int    `json:"tcp_port,omitempty"`
}

func withDefaults(c Config) Config {
	if c.DiscoveryPort == 0 {
		c.DiscoveryPort = DefaultDiscoveryPort
	}
	if c.UIPort == 0 {
		c.UIPort = DefaultUIPort
	}
	if c.TCPPort == 0 {
		c.TCPPort = DefaultTCPPort
	}
	return c
}

func dataBaseDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	if runtime.GOOS == "darwin" {
		return filepath.Join(home, "Library", "Application Support"), nil
	}
	if xdg := os.Getenv("XDG_DATA_HOME"); xdg != "" {
		return xdg, nil
	}
	return filepath.Join(home, ".local", "share"), nil
}

func configBaseDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	if runtime.GOOS == "darwin" {
		return filepath.Join(home, "Library", "Application Support"), nil
	}
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		return xdg, nil
	}
	return filepath.Join(home, ".config"), nil
}

func DataDir() (string, error) {
	base, err := dataBaseDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(base, "mims")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	return dir, nil
}

func ConfigDir() (string, error) {
	base, err := configBaseDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(base, "mims")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	return dir, nil
}

func ConfigPath() (string, error) {
	dir, err := ConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "config.json"), nil
}

func readConfig(path string) (Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return Config{}, fmt.Errorf("invalid config at %s: %w", path, err)
	}
	return withDefaults(c), nil
}

func Active(c Config) bool {
	return strings.TrimSpace(c.User) != ""
}

func Load() (Config, error) {
	path, err := ConfigPath()
	if err != nil {
		return Config{}, err
	}
	c, err := readConfig(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Config{}, fmt.Errorf("config missing at %s; create it with {\"user\":\"your-name\"}", path)
		}
		return Config{}, err
	}
	if c.User == "" {
		return Config{}, fmt.Errorf("config at %s must include non-empty \"user\"", path)
	}
	return c, nil
}

func LoadOptional() (Config, error) {
	path, err := ConfigPath()
	if err != nil {
		return Config{}, err
	}
	c, err := readConfig(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return withDefaults(Config{}), nil
		}
		return Config{}, err
	}
	return c, nil
}

func LoadWithOverride(userOverride string) (Config, error) {
	c, err := LoadOptional()
	if err != nil {
		return Config{}, err
	}
	if userOverride != "" {
		c.User = userOverride
	}
	if c.User == "" {
		path, _ := ConfigPath()
		return Config{}, fmt.Errorf("user is required; set --user or configure %s", path)
	}
	return withDefaults(c), nil
}

func Save(c Config) (Config, error) {
	if c.DiscoveryPort < 0 || c.DiscoveryPort > 65535 {
		return Config{}, fmt.Errorf("discovery_port must be between 0 and 65535")
	}
	if c.UIPort < 0 || c.UIPort > 65535 {
		return Config{}, fmt.Errorf("ui_port must be between 0 and 65535")
	}
	if c.TCPPort < 0 || c.TCPPort > 65535 {
		return Config{}, fmt.Errorf("tcp_port must be between 0 and 65535")
	}
	c = withDefaults(c)

	path, err := ConfigPath()
	if err != nil {
		return Config{}, err
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return Config{}, err
	}
	b = append(b, '\n')
	if err := os.WriteFile(path, b, 0o644); err != nil {
		return Config{}, err
	}
	return c, nil
}
