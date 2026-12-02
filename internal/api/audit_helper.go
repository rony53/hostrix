package api

import (
	"net/http"

	"github.com/hostrix/hostrix/internal/audit"
)

func auditEntry(r *http.Request, p *principal, action, targetType, targetID, outcome string, detail map[string]any) audit.Entry {
	e := audit.Entry{IP: clientIP(r), Action: action, TargetType: targetType, TargetID: targetID, Outcome: outcome, Detail: detail}
	if p != nil && p.User != nil {
		e.ActorID, e.ActorName = p.User.ID, p.User.Username
		if p.Session != nil && p.Session.ImpersonatorID != nil {
			e.ImpersonatorID = *p.Session.ImpersonatorID
		}
	}
	return e
}
