package web

import (
	"bytes"
	"html/template"

	"github.com/hostrix/hostrix/templates"
)

var previewTmpl = template.Must(template.ParseFS(templates.FS, "web/preview.html.tmpl"))

// RenderPreview renders the placeholder page put into the document root of a new domain.
func RenderPreview(domain string) (string, error) {
	var buf bytes.Buffer
	err := previewTmpl.Execute(&buf, map[string]string{"Domain": domain})
	return buf.String(), err
}
