package proto

// Scheduled jobs of one account. The list is the complete desired state: jobs that are not in it
// are removed.
const ActCronSync = "cron.sync"

type CronJob struct {
	ID       int64  `json:"id"`
	Schedule string `json:"schedule"`
	Command  string `json:"command"`
}

type CronSyncArgs struct {
	Owner Owner     `json:"owner"`
	Jobs  []CronJob `json:"jobs"`
}
