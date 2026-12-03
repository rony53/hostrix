package install

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/hostrix/hostrix/internal/agent/execx"
	"github.com/hostrix/hostrix/internal/agent/platform"
)

// phpFake behaves like apt: installing phpX.Y-fpm creates its configuration with the default pool.
type phpFake struct {
	aptFake
	root string
}

func (f *phpFake) Run(ctx context.Context, c execx.Cmd) (execx.Result, error) {
	res, err := f.aptFake.Run(ctx, c)
	if res.Code == 0 {
		for _, a := range c.Args {
			if v, ok := strings.CutSuffix(a, "-fpm"); ok && c.Bin == "apt-get" {
				dir := filepath.Join(f.root, "etc/php", strings.TrimPrefix(v, "php"), "fpm")
				_ = os.MkdirAll(filepath.Join(dir, "pool.d"), 0o755)
				_ = os.WriteFile(filepath.Join(dir, "php-fpm.conf"), nil, 0o644)
				_ = os.WriteFile(filepath.Join(dir, "pool.d/www.conf"), []byte("[www]"), 0o644)
			}
		}
	}
	return res, err
}

func runPHP(t *testing.T, f *phpFake, version string) error {
	t.Helper()
	return InstallPHP(context.Background(), PHPOptions{Run: f, Root: f.root, Version: version,
		Plat: platform.Info{ID: "ubuntu", Family: "debian"}})
}

func TestInstallPHP(t *testing.T) {
	f := &phpFake{root: t.TempDir()}
	if err := runPHP(t, f, "8.4"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"add-apt-repository -y ppa:ondrej/php", "php8.4-fpm", "php8.4-sqlite3", "php8.4-bcmath", "composer", "systemctl enable php8.4-fpm.service", "systemctl restart php8.4-fpm.service"} {
		if !f.ran(want) {
			t.Errorf("missing %q: %v", want, f.calls)
		}
	}
	// composer comes from Ubuntu itself, so it must be installed before the repository is added
	pos := func(s string) int {
		for i, c := range f.calls {
			if strings.Contains(c, s) {
				return i
			}
		}
		return -1
	}
	if pos("composer") > pos("add-apt-repository") {
		t.Errorf("order: %v", f.calls)
	}
	pools := filepath.Join(f.root, "etc/php/8.4/fpm/pool.d")
	if _, err := os.Stat(filepath.Join(pools, "www.conf")); !os.IsNotExist(err) {
		t.Error("default www pool still active")
	}
	if b, err := os.ReadFile(filepath.Join(pools, "00-hostrix-idle.conf")); err != nil || !strings.Contains(string(b), "hostrix-idle-8.4.sock") {
		t.Errorf("idle pool: %s %v", b, err)
	}
}

func TestInstallPHPKeepsRepositoryAndReportsFailure(t *testing.T) {
	f := &phpFake{root: t.TempDir(), aptFake: aptFake{failOn: "php7.4-fpm"}}
	list := filepath.Join(f.root, "etc/apt/sources.list.d/ondrej-ubuntu-php-noble.sources")
	_ = os.MkdirAll(filepath.Dir(list), 0o755)
	_ = os.WriteFile(list, nil, 0o644)
	err := runPHP(t, f, "7.4")
	if err == nil || !strings.Contains(err.Error(), "unmet dependencies") {
		t.Fatalf("err: %v", err)
	}
	if f.ran("add-apt-repository") || f.ran("systemctl enable php7.4") {
		t.Errorf("calls: %v", f.calls)
	}
}

func TestInstallPHPRefusesUnknownVersionsAndOtherSystems(t *testing.T) {
	f := &phpFake{root: t.TempDir()}
	for _, v := range []string{"5.6", "8.4 --force", "../8.4", ""} {
		if err := runPHP(t, f, v); err == nil {
			t.Errorf("%q accepted", v)
		}
	}
	err := InstallPHP(context.Background(), PHPOptions{Run: f, Root: f.root, Version: "8.4", Plat: platform.Info{ID: "almalinux", Family: "rhel"}})
	if err == nil || len(f.calls) != 0 {
		t.Errorf("rhel: %v %v", err, f.calls)
	}
}

// running the panel installer again after versions were added: two PHP-FPM masters must not share a socket
func TestWebStackGivesEveryPHPVersionItsOwnIdleSocket(t *testing.T) {
	root := t.TempDir()
	for _, v := range []string{"8.3", "7.4"} {
		dir := filepath.Join(root, "etc/php", v, "fpm")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(dir, "php-fpm.conf"), nil, 0o644)
	}
	in := &installer{Options: Options{Root: root}, plat: platform.Info{ID: "ubuntu", Family: "debian"}}
	if err := in.webStack(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"8.3", "7.4"} {
		b, err := os.ReadFile(filepath.Join(root, "etc/php", v, "fpm/pool.d/00-hostrix-idle.conf"))
		if err != nil || !strings.Contains(string(b), "hostrix-idle-"+v+".sock") {
			t.Errorf("%s: %s %v", v, b, err)
		}
	}
}

// one phpMyAdmin socket, so exactly one PHP-FPM version may own it, and it stays where it was
func TestPhpMyAdminPoolLivesInOneVersion(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("installer files are owned by root")
	}
	root := t.TempDir()
	in := &installer{Options: Options{Root: root}, plat: platform.Info{ID: "ubuntu", Family: "debian"}}
	pool := func(v string) string { return filepath.Join(root, "etc/php", v, "fpm/pool.d/hostrix-pma.conf") }
	for _, v := range []string{"8.5", "8.3"} {
		_ = os.MkdirAll(filepath.Dir(pool(v)), 0o755)
	}
	_ = os.WriteFile(pool("8.3"), []byte("old"), 0o644)
	if err := in.pmaPools([]string{"8.5", "8.3"}, "www-data"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(pool("8.5")); !os.IsNotExist(err) {
		t.Error("pool added to a second version")
	}
	if b, _ := os.ReadFile(pool("8.3")); !strings.Contains(string(b), "[hostrix-pma]") {
		t.Errorf("pool not refreshed: %s", b)
	}
}

func (f *aptFake) pos(s string) int {
	for i, c := range f.calls {
		if strings.Contains(c, s) {
			return i
		}
	}
	return -1
}

// an installation killed in the middle of apt leaves dpkg unfinished; retrying must repair that
func TestInstallPHPFinishesInterruptedPackagesFirst(t *testing.T) {
	f := &phpFake{root: t.TempDir()}
	if err := runPHP(t, f, "8.4"); err != nil {
		t.Fatal(err)
	}
	if p := f.pos("dpkg --force-confold --configure -a"); p < 0 || p > f.pos("apt-get") {
		t.Errorf("calls: %v", f.calls)
	}
}

// with the extra repository present, "apt-get install php-fpm" must keep meaning Ubuntu's PHP
func TestInstallPHPPinsTheUnversionedPackages(t *testing.T) {
	f := &phpFake{root: t.TempDir()}
	if err := runPHP(t, f, "8.4"); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(f.root, "etc/apt/preferences.d/hostrix-ondrej-php"))
	if err != nil {
		t.Fatal(err)
	}
	names := strings.Fields(strings.SplitN(string(b[strings.Index(string(b), "Package:")+len("Package:"):]), "\n", 2)[0])
	for _, want := range []string{"php", "php-fpm", "php-cli", "php-mysql", "php-bcmath", "php-sqlite3"} {
		if !slices.Contains(names, want) {
			t.Errorf("%s not pinned: %v", want, names)
		}
	}
	if slices.Contains(names, "php-common") { // the added versions need the repository's one
		t.Error("php-common must stay installable from the repository")
	}
	if !strings.Contains(string(b), "o=LP-PPA-ondrej-php") || !strings.Contains(string(b), "Pin-Priority: -1") {
		t.Errorf("pin: %s", b)
	}
}

// a version whose setup failed must not keep running with the stock web-server-user pool
func TestFailedPHPSetupStopsTheNewService(t *testing.T) {
	f := &phpFake{root: t.TempDir(), aptFake: aptFake{failOn: "php-fpm8.4 -t"}}
	if err := runPHP(t, f, "8.4"); err == nil {
		t.Fatal("no error")
	}
	if !f.ran("systemctl disable --now php8.4-fpm.service") {
		t.Errorf("calls: %v", f.calls)
	}
	if _, err := os.Stat(filepath.Join(f.root, "etc/php/8.4/fpm/pool.d/www.conf")); !os.IsNotExist(err) {
		t.Error("stock pool left active")
	}
}

func TestInstallPHPKeepsAManuallyInstalledComposer(t *testing.T) {
	f := &phpFake{root: t.TempDir()}
	_ = os.MkdirAll(filepath.Join(f.root, "usr/local/bin"), 0o755)
	_ = os.WriteFile(filepath.Join(f.root, "usr/local/bin/composer"), nil, 0o755)
	if err := runPHP(t, f, "8.4"); err != nil {
		t.Fatal(err)
	}
	if f.ran("composer") {
		t.Errorf("calls: %v", f.calls)
	}
}
