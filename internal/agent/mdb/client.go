package mdb

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/go-sql-driver/mysql"
)

const DefaultSocket = "/run/mysqld/mysqld.sock"

// Client is the agent's connection factory. Root access uses the unix socket (MariaDB's default
// root@localhost unix_socket authentication: no password exists or is needed).
type Client struct{ Socket string }

func (c *Client) socket() string {
	if c.Socket == "" {
		return DefaultSocket
	}
	return c.Socket
}

func (c *Client) open(user, pass, db string) (*sql.DB, error) {
	cfg := mysql.NewConfig()
	cfg.User, cfg.Passwd, cfg.Net, cfg.Addr, cfg.DBName = user, pass, "unix", c.socket(), db
	cfg.Timeout, cfg.ReadTimeout, cfg.WriteTimeout = 5*time.Second, 2*time.Minute, 2*time.Minute
	cfg.MultiStatements = false // one statement per call: no stacked-query surprises
	cfg.InterpolateParams = false
	cfg.AllowAllFiles = false // LOAD DATA LOCAL INFILE is never available to imports
	cfg.AllowNativePasswords = true
	cfg.MaxAllowedPacket = 64 << 20
	d, err := mysql.NewConnector(cfg)
	if err != nil {
		return nil, err
	}
	conn := sql.OpenDB(d)
	conn.SetMaxOpenConns(1)
	conn.SetConnMaxLifetime(time.Minute)
	return conn, nil
}

// Exec runs one administrative statement as root.
func (c *Client) Exec(ctx context.Context, stmt string) error {
	db, err := c.open("root", "", "")
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	_, err = db.ExecContext(ctx, stmt)
	return err
}

// Query runs a read-only administrative query as root and returns rows as strings.
func (c *Client) Query(ctx context.Context, stmt string) ([][]string, error) {
	db, err := c.open("root", "", "")
	if err != nil {
		return nil, err
	}
	defer func() { _ = db.Close() }()
	rows, err := db.QueryContext(ctx, stmt)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	cols, _ := rows.Columns()
	var out [][]string
	for rows.Next() {
		raw := make([]sql.RawBytes, len(cols))
		ptrs := make([]any, len(cols))
		for i := range raw {
			ptrs[i] = &raw[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, err
		}
		row := make([]string, len(cols))
		for i, b := range raw {
			row[i] = string(b)
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

// ImportResult summarises an import.
type ImportResult struct {
	Statements int
	FailedAt   int    // 1-based statement number, 0 if none
	Error      string // server error for the failing statement
}

// Import executes a SQL stream as a limited database user on a single connection (so session
// settings such as FOREIGN_KEY_CHECKS persist across statements). Execution stops at the first error.
func (c *Client) Import(ctx context.Context, user, pass, dbName string, r io.Reader) (ImportResult, error) {
	var res ImportResult
	db, err := c.open(user, pass, dbName)
	if err != nil {
		return res, err
	}
	defer func() { _ = db.Close() }()
	conn, err := db.Conn(ctx)
	if err != nil {
		return res, err
	}
	defer func() { _ = conn.Close() }()
	sp := NewSplitter(r, 32<<20)
	for {
		stmt, err := sp.Next()
		if errors.Is(err, io.EOF) {
			return res, nil
		}
		if err != nil {
			res.FailedAt, res.Error = res.Statements+1, err.Error()
			return res, fmt.Errorf("statement %d: %w", res.FailedAt, err)
		}
		res.Statements++
		if _, err := conn.ExecContext(ctx, stmt); err != nil {
			res.FailedAt, res.Error = res.Statements, err.Error()
			return res, fmt.Errorf("statement %d: %w", res.Statements, err)
		}
	}
}
