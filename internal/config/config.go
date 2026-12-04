// Package config loads /etc/hostrix/hostrix.toml with safe defaults.
package config

import (
	"fmt"
	"os"
	"path/filepath"

	toml "github.com/pelletier/go-toml/v2"
)

type Config struct {
	Paths    Paths    `toml:"paths"`
	API      API      `toml:"api"`
	Agent    Agent    `toml:"agent"`
	Security Security `toml:"security"`
}

type Paths struct {
	DataDir string `toml:"data_dir"`
	LogDir  string `toml:"log_dir"`
	EtcDir  string `toml:"etc_dir"`
}

type API struct {
	AdminListen string `toml:"admin_listen"` // admin/reseller port (default :2087)
	UserListen  string `toml:"user_listen"`  // user port (default :2083)
	TLSCert     string `toml:"tls_cert"`
	TLSKey      string `toml:"tls_key"`
}

type Agent struct {
	Socket  string `toml:"socket"`
	KeyFile string `toml:"key_file"`
}

type Security struct {
	MasterKeyFile  string `toml:"master_key_file"`
	SessionMinutes int    `toml:"session_minutes"`
}

// Default returns the stock configuration.
func Default() Config {
	return Config{
		Paths: Paths{DataDir: "/var/lib/hostrix", LogDir: "/var/log/hostrix", EtcDir: "/etc/hostrix"},
		API: API{AdminListen: ":2087", UserListen: ":2083",
			TLSCert: "/etc/hostrix/tls/panel.crt", TLSKey: "/etc/hostrix/tls/panel.key"},
		Agent:    Agent{Socket: "/run/hostrix/agent.sock", KeyFile: "/etc/hostrix/agent.key"},
		Security: Security{MasterKeyFile: "/etc/hostrix/master.key", SessionMinutes: 720},
	}
}

func (c Config) PanelDB() string { return filepath.Join(c.Paths.DataDir, "panel.db") }
func (c Config) AuditDB() string { return filepath.Join(c.Paths.DataDir, "audit.db") }

// Load reads path over the defaults. A missing file returns the defaults and no error only
// when allowMissing is true.
func Load(path string, allowMissing bool) (Config, error) {
	c := Default()
	b, err := os.ReadFile(path) //nolint:gosec // G304: the path comes from the administrator
	if err != nil {
		if allowMissing && os.IsNotExist(err) {
			return c, nil
		}
		return c, err
	}
	dec := toml.NewDecoder(bytesReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return c, fmt.Errorf("parse %s: %w", path, err)
	}
	return c, c.Validate()
}

func (c Config) Validate() error {
	if c.Security.SessionMinutes < 5 || c.Security.SessionMinutes > 60*24*30 {
		return fmt.Errorf("security.session_minutes out of range")
	}
	if c.API.AdminListen == c.API.UserListen {
		return fmt.Errorf("admin_listen and user_listen must differ")
	}
	return nil
}

// Marshal renders a config as TOML.
func (c Config) Marshal() ([]byte, error) { return toml.Marshal(c) }
