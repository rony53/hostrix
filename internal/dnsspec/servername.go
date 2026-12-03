package dnsspec

import (
	"regexp"
	"strings"
)

var reNameLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ServerName validates the name of a server or nameserver, such as ns1.example.com, and returns it
// in lower case without a trailing dot. It is stricter than Host: a full name, no underscores and
// nothing that reads as an IP address.
func ServerName(s string) (string, error) {
	s = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
	labels := strings.Split(s, ".")
	if len(s) > 253 || len(labels) < 2 || !strings.ContainsAny(labels[len(labels)-1], "abcdefghijklmnopqrstuvwxyz") {
		return "", bad("%q is not a full host name such as ns1.example.com", s)
	}
	for _, l := range labels {
		if !reNameLabel.MatchString(l) {
			return "", bad("%q is not a full host name such as ns1.example.com", s)
		}
	}
	return s, nil
}
