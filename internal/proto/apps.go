package proto

// Node.js applications. app.sync carries the complete set of applications of one account that
// should be running; every other application unit of the account is removed.
const (
	ActAppSync    = "app.sync"
	ActAppControl = "app.control"
)

type AppUnit struct {
	ID    int64             `json:"id"`
	Dir   string            `json:"dir"`   // relative to the home
	Entry string            `json:"entry"` // relative to Dir
	Port  int               `json:"port"`
	Env   map[string]string `json:"env"`
}

type AppSyncArgs struct {
	Owner Owner     `json:"owner"`
	Apps  []AppUnit `json:"apps"`
}

// AppControlArgs asks about or acts on one application: status | restart | logs | install.
type AppControlArgs struct {
	Owner Owner  `json:"owner"`
	ID    int64  `json:"id"`
	Op    string `json:"op"`
	Dir   string `json:"dir"` // install only
}

type AppResult struct {
	State  string `json:"state"`
	Output string `json:"output"`
}
