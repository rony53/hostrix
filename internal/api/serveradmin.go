package api

import (
	"net/http"

	"github.com/hostrix/hostrix/internal/auth"
	"github.com/hostrix/hostrix/internal/proto"
)

func (rt *router) serverStats(w http.ResponseWriter, r *http.Request, p *principal) {
	if !rt.can(w, r, p, auth.ServerView, nil) {
		return
	}
	if rt.s.Sampler == nil {
		writeProblem(w, 503, "unavailable", "Statistics unavailable", "", nil)
		return
	}
	writeJSON(w, 200, rt.s.Sampler.Latest())
}

func (rt *router) serviceList(w http.ResponseWriter, r *http.Request, p *principal) {
	if !rt.can(w, r, p, auth.ServerView, nil) {
		return
	}
	var res proto.ServiceStatusResult
	if err := rt.s.Agent.Call(r.Context(), proto.ActServiceStatus, p.actor(), struct{}{}, &res); err != nil {
		rt.s.fail(w, r, err, true)
		return
	}
	if res.Services == nil {
		res.Services = []proto.ServiceState{}
	}
	writeJSON(w, 200, res)
}

func (rt *router) serviceControl(w http.ResponseWriter, r *http.Request, p *principal) {
	if !rt.can(w, r, p, auth.ServerManage, nil) {
		return
	}
	args := proto.ServiceControlArgs{Name: r.PathValue("name"), Op: r.PathValue("op")}
	if err := rt.s.Agent.Call(r.Context(), proto.ActServiceControl, p.actor(), args, nil); err != nil {
		rt.s.auditLog(r, p, "service."+args.Op, "service", args.Name, "error", map[string]any{"error": err.Error()})
		rt.s.fail(w, r, err, true)
		return
	}
	rt.s.auditLog(r, p, "service."+args.Op, "service", args.Name, "success", nil)
	writeJSON(w, 200, map[string]string{"status": "ok"})
}
