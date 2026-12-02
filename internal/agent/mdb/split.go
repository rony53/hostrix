// Package mdb talks to MariaDB. It deliberately does NOT use the `mariadb` command-line client for
// user-supplied SQL: that client interprets commands such as \! (shell), system, pager and source,
// which would be code execution. Imports are split into statements here and sent over a driver, so
// the server only ever receives SQL (and runs it as a limited, per-import database user).
package mdb

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Splitter yields SQL statements from a stream, honouring quotes, comments, executable comments
// (/*! ... */) and the DELIMITER command used by mysqldump for triggers and routines.
type Splitter struct {
	r       *bufio.Reader
	delim   string
	maxStmt int
}

// NewSplitter reads from r; a statement longer than maxStmt bytes is an error.
func NewSplitter(r io.Reader, maxStmt int) *Splitter {
	return &Splitter{r: bufio.NewReaderSize(r, 64<<10), delim: ";", maxStmt: maxStmt}
}

func isSpace(b byte) bool { return b == ' ' || b == '\t' || b == '\n' || b == '\r' }

// Next returns the next statement without its terminator, or io.EOF when the stream is exhausted.
func (s *Splitter) Next() (string, error) {
	var sb strings.Builder
	var quote byte
	for {
		if sb.Len() > s.maxStmt {
			return "", fmt.Errorf("statement larger than %d bytes", s.maxStmt)
		}
		b, err := s.r.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) {
				if t := strings.TrimSpace(sb.String()); t != "" {
					return t, nil
				}
			}
			return "", err
		}
		if quote != 0 {
			sb.WriteByte(b)
			if b == '\\' && quote != '`' { // backslash escape: take the next byte verbatim
				c, err := s.r.ReadByte()
				if err != nil {
					return "", errors.New("unterminated string literal")
				}
				sb.WriteByte(c)
				continue
			}
			if b == quote {
				if c, err := s.r.ReadByte(); err == nil {
					if c == quote { // doubled quote stays inside the literal
						sb.WriteByte(c)
						continue
					}
					_ = s.r.UnreadByte()
				}
				quote = 0
			}
			continue
		}
		// at the start of a statement: whitespace is dropped and DELIMITER is a directive
		if strings.TrimSpace(sb.String()) == "" {
			if isSpace(b) {
				continue
			}
			if b == 'd' || b == 'D' {
				_ = s.r.UnreadByte()
				if ok, err := s.tryDelimiter(); err != nil {
					return "", err
				} else if ok {
					sb.Reset()
					continue
				}
				_, _ = s.r.ReadByte()
			}
		}
		switch b {
		case '\'', '"', '`':
			quote = b
			sb.WriteByte(b)
			continue
		case '#':
			if _, err := s.r.ReadString('\n'); err != nil && !errors.Is(err, io.EOF) {
				return "", err
			}
			sb.WriteByte('\n')
			continue
		case '-':
			if p, _ := s.r.Peek(2); len(p) == 2 && p[0] == '-' && isSpace(p[1]) { // "-- " comment
				if _, err := s.r.ReadString('\n'); err != nil && !errors.Is(err, io.EOF) {
					return "", err
				}
				sb.WriteByte('\n')
				continue
			}
		case '/':
			if p, _ := s.r.Peek(1); len(p) == 1 && p[0] == '*' {
				_, _ = s.r.ReadByte()
				var cm strings.Builder
				cm.WriteString("/*")
				prev := byte(0)
				for {
					c, err := s.r.ReadByte()
					if err != nil {
						return "", errors.New("unterminated comment")
					}
					cm.WriteByte(c)
					if prev == '*' && c == '/' {
						break
					}
					prev = c
					if cm.Len() > s.maxStmt {
						return "", fmt.Errorf("comment larger than %d bytes", s.maxStmt)
					}
				}
				if t := cm.String(); strings.HasPrefix(t, "/*!") || strings.HasPrefix(t, "/*M!") {
					sb.WriteString(t) // executable comment: the server runs its content
				} else {
					sb.WriteByte(' ')
				}
				continue
			}
		}
		sb.WriteByte(b)
		if strings.HasSuffix(sb.String(), s.delim) {
			if t := strings.TrimSpace(strings.TrimSuffix(sb.String(), s.delim)); t != "" {
				return t, nil
			}
			sb.Reset()
		}
	}
}

// tryDelimiter handles "DELIMITER <x>" at the start of a statement. The reader is positioned on the
// first letter; on a non-match nothing is consumed.
func (s *Splitter) tryDelimiter() (bool, error) {
	p, _ := s.r.Peek(10)
	if len(p) < 10 || !strings.EqualFold(string(p[:9]), "delimiter") || !(p[9] == ' ' || p[9] == '\t') {
		return false, nil
	}
	_, _ = s.r.Discard(10)
	line, err := s.r.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	d := strings.TrimSpace(line)
	if d == "" || len(d) > 16 || strings.ContainsAny(d, "'\"`\\ \t") {
		return false, fmt.Errorf("invalid DELIMITER %q", d)
	}
	s.delim = d
	return true, nil
}
