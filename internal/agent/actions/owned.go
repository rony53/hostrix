package actions

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"strings"

	"github.com/hostrix/hostrix/internal/validate"
)

// mkdirOwned creates rel and its missing parents inside home and gives them to the tenant. The tenant
// controls everything below home and may plant symlinks at any time, so every step is resolved inside
// home (os.Root) and ownership is changed without following a final symlink. With rechown, directories
// that already exist are handed back to the tenant too.
func (e *Env) mkdirOwned(home, rel string, mode os.FileMode, uid, gid int, rechown bool) error {
	root, err := os.OpenRoot(home)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	outside := func(err error) error {
		return fmt.Errorf("%w: %s must be a directory inside the home directory (%w)", validate.ErrInvalid, rel, err)
	}
	cur := ""
	for _, part := range splitRel(rel) {
		cur = path.Join(cur, part)
		err := root.Mkdir(cur, mode)
		if errors.Is(err, fs.ErrExist) {
			if !rechown {
				continue
			}
		} else if err != nil {
			return outside(err)
		}
		if err := e.RootChown(root, cur, uid, gid); err != nil {
			return err
		}
	}
	st, err := root.Stat(rel) // an existing symlink must not lead out of the home
	if err != nil {
		return outside(err)
	}
	if !st.IsDir() {
		return outside(errors.New("not a directory"))
	}
	return nil
}

func splitRel(rel string) []string {
	return strings.Split(path.Clean(rel), "/")
}
