package api

import (
	"io/fs"
	"net/http"
	"path"
	"strings"
)

// uiHandler serves the embedded single-page app with history-API fallback to index.html.
func (s *Server) uiHandler() http.Handler {
	if s.UI == nil {
		return http.NotFoundHandler()
	}
	files := http.FS(s.UI)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := path.Clean("/" + r.URL.Path)
		name := strings.TrimPrefix(p, "/")
		if name == "" {
			name = "index.html"
		}
		if st, err := fs.Stat(s.UI, name); err != nil || st.IsDir() {
			name = "index.html" // SPA route
		}
		if strings.HasPrefix(name, "assets/") {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "no-cache")
		}
		f, err := files.Open(name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer func() { _ = f.Close() }()
		st, _ := f.Stat()
		http.ServeContent(w, r, name, st.ModTime(), f)
	})
}
