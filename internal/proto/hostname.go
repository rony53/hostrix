package proto

// The server's own host name, set from the admin panel.
const (
	ActHostnameGet = "server.hostname.get"
	ActHostnameSet = "server.hostname.set"
)

// Hostname is the argument of server.hostname.set and the result of server.hostname.get.
type Hostname struct {
	Name string `json:"name"`
}
