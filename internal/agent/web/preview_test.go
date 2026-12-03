package web

import (
	"strings"
	"testing"

	"github.com/hostrix/hostrix/internal/proto"
)

func TestRenderPreview(t *testing.T) {
	out, err := RenderPreview("example.com")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"<!doctype html>", `name="viewport"`, "Your site is live", "example.com",
		"Upload your files to public_html to replace it.", "Mahbub Hasan", "Author", proto.PreviewMarker} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
	for _, bad := range []string{"<script", "http://", "https://", "@import", "<img"} {
		if strings.Contains(out, bad) {
			t.Errorf("page must be self-contained, found %q", bad)
		}
	}
	esc, err := RenderPreview("<b>x")
	if err != nil || strings.Contains(esc, "<b>x") {
		t.Errorf("domain not escaped: %v", err)
	}
}
