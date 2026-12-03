package fsjail

import (
	"os"
	"path/filepath"
	"testing"
)

// "upload site.zip to public_html and extract" must publish the site over the placeholder page
func TestExtractReplacesPreviewPage(t *testing.T) {
	j, home, _ := newJail(t)
	write(t, filepath.Join(home, "site/index.html"), `<!doctype html><meta name="generator" content="hostrix-preview">`)
	write(t, filepath.Join(home, "site/keep.txt"), "mine")
	z := makeZip(t, map[string]string{"index.html": "real site", "keep.txt": "theirs"}, nil)
	_ = os.WriteFile(filepath.Join(home, "site.zip"), z, 0o644)
	_, skipped, err := j.Extract("site.zip", "site", false)
	if err != nil || skipped != 1 {
		t.Fatalf("skipped=%d err=%v", skipped, err)
	}
	for name, want := range map[string]string{"index.html": "real site", "keep.txt": "mine"} {
		if b, _ := os.ReadFile(filepath.Join(home, "site", name)); string(b) != want {
			t.Errorf("%s = %q, want %q", name, b, want)
		}
	}
}
