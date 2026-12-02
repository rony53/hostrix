package fsjail

import (
	"github.com/hostrix/hostrix/internal/proto"
)

// Do executes one request against the jail. It is the single entry point used by the helper.
func (j *Jail) Do(r *proto.FSRequest) (*proto.FSResponse, error) {
	resp := &proto.FSResponse{}
	var err error
	switch r.Op {
	case "list":
		resp.Entries, resp.Count, err = j.List(r.Path, r.Offset, r.Length)
	case "stat":
		resp.Stat, err = j.Stat(r.Path)
	case "read":
		resp.Data, resp.Size, resp.EOF, err = j.Read(r.Path, r.Offset, r.Length)
	case "put":
		err = j.Put(r.Dest, r.UploadID, r.Offset, r.Data, r.Overwrite)
	case "commit":
		err = j.Commit(r.Dest, r.UploadID, r.Overwrite)
	case "abort":
		err = j.Abort(r.Dest, r.UploadID)
	case "mkdir":
		err = j.Mkdir(r.Path, r.Overwrite) // Overwrite doubles as "parents" for mkdir
	case "touch":
		err = j.Touch(r.Path)
	case "move":
		err = j.Move(r.Path, r.Dest, r.Overwrite)
	case "copy":
		var skipped int64
		skipped, err = j.Copy(r.Path, r.Dest, r.Overwrite)
		resp.Count = skipped
	case "delete":
		for _, p := range r.Paths {
			if err = j.Delete(p, r.Permanent); err != nil {
				break
			}
		}
	case "chmod":
		err = j.Chmod(r.Path, r.Mode)
	case "archive":
		resp.Count, err = j.Archive(r.Paths, r.Dest, r.Format, r.Overwrite)
	case "extract":
		var skipped int64
		resp.Count, skipped, err = j.Extract(r.Path, r.Dest, r.Overwrite)
		resp.Size = skipped
	case "search":
		resp.Paths, err = j.Search(r.Path, r.Query)
	case "usage":
		resp.Size, resp.Count, resp.Usage, err = j.Usage(r.Path)
	case "trash.list":
		resp.Trash, err = j.ListTrash()
	case "trash.restore":
		err = j.RestoreTrash(r.TrashID)
	case "trash.empty":
		err = j.EmptyTrash()
	default:
		err = invalid("unknown operation %q", r.Op)
	}
	if err != nil {
		return nil, MapErr(err)
	}
	return resp, nil
}
