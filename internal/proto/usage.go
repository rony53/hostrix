package proto

// ActUsageCollect measures an account's disk use and counts new web traffic in its access logs.
const ActUsageCollect = "usage.collect"

// UsageCursor says how far one domain's access log has been counted. Head identifies the file
// (hash of its first line), so a rotated or recreated log is counted from its start.
type UsageCursor struct {
	Domain string `json:"domain"`
	Head   string `json:"head,omitempty"`
	Offset int64  `json:"offset,omitempty"`
}

type UsageArgs struct {
	Username string        `json:"username"`
	UID      int64         `json:"uid"`
	Disk     bool          `json:"disk"` // measure the home directory
	Logs     []UsageCursor `json:"logs"`
}

type UsageDisk struct {
	FilesBytes int64 `json:"files_bytes"`
	MailBytes  int64 `json:"mail_bytes"` // part of FilesBytes
	Inodes     int64 `json:"inodes"`
}

// UsageLog is the traffic found since the cursor: bytes of response bodies per UTC day.
type UsageLog struct {
	UsageCursor
	Days map[string]int64 `json:"days,omitempty"`
	More bool             `json:"more,omitempty"` // the log was not read to its end
}

type UsageResult struct {
	Disk     *UsageDisk `json:"disk,omitempty"`
	Logs     []UsageLog `json:"logs,omitempty"`
	Warnings []string   `json:"warnings,omitempty"`
}
