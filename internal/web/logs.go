package web

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// logEntry is one packet logged by an fwos nft "log prefix" statement.
type logEntry struct {
	Time   int64  `json:"time"` // unix milliseconds
	Rule   string `json:"rule"` // rule id, or "default"
	Chain  string `json:"chain"`
	Action string `json:"action"`
	In     string `json:"in"`
	Out    string `json:"out"`
	Src    string `json:"src"`
	Dst    string `json:"dst"`
	Proto  string `json:"proto"`
	SPort  string `json:"spt"`
	DPort  string `json:"dpt"`
	Len    string `json:"len"`
}

// parseLogLine understands the two prefixes render emits:
//
//	"fwos drop input: IN=... SRC=..."      default policy drops
//	"fwos <rule-id> <action>: IN=... "     per-rule logging
func parseLogLine(msg string) (logEntry, bool) {
	i := strings.Index(msg, "fwos ")
	if i < 0 {
		return logEntry{}, false
	}
	prefix, rest, ok := strings.Cut(msg[i+5:], ": ")
	if !ok {
		return logEntry{}, false
	}
	p := strings.Fields(prefix)
	if len(p) != 2 {
		return logEntry{}, false
	}
	var e logEntry
	if p[0] == "drop" && (p[1] == "input" || p[1] == "forward") {
		e.Rule, e.Action, e.Chain = "default", "drop", p[1]
	} else {
		e.Rule, e.Action = p[0], p[1]
	}
	for _, f := range strings.Fields(rest) {
		k, v, _ := strings.Cut(f, "=")
		switch k {
		case "IN":
			e.In = v
		case "OUT":
			e.Out = v
		case "SRC":
			e.Src = v
		case "DST":
			e.Dst = v
		case "PROTO":
			e.Proto = strings.ToLower(v)
		case "SPT":
			e.SPort = v
		case "DPT":
			e.DPort = v
		case "LEN":
			if e.Len == "" { // the first LEN is the IP length
				e.Len = v
			}
		}
	}
	if strings.HasPrefix(e.Rule, "bl-") {
		e.Chain = "blocklist"
	}
	if e.Chain == "" {
		if e.Out == "" {
			e.Chain = "input"
		} else {
			e.Chain = "forward"
		}
	}
	return e, true
}

const maxLogEntries = 500

// journalFunc runs journalctl with the given extra arguments.
type journalFunc func(args ...string) ([]byte, error)

func journalctl(args ...string) ([]byte, error) {
	base := []string{"-k", "-o", "json", "--no-pager", "-q"}
	return exec.Command("journalctl", append(base, args...)...).Output()
}

// readLogs returns fwos entries newer than cursor (or the most recent ones
// when cursor is empty) and the cursor to resume from.
func readLogs(j journalFunc, cursor string) ([]logEntry, string, error) {
	args := []string{"-n", "5000"}
	if cursor != "" {
		args = append(args, "--after-cursor="+cursor)
	}
	out, err := j(args...)
	if err != nil && len(out) == 0 {
		return nil, cursor, err
	}
	var entries []logEntry
	next := cursor
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		var rec struct {
			Cursor  string          `json:"__CURSOR"`
			RealTS  json.RawMessage `json:"__REALTIME_TIMESTAMP"` // a quoted number in practice
			Message json.RawMessage `json:"MESSAGE"`
		}
		if json.Unmarshal(sc.Bytes(), &rec) != nil {
			continue
		}
		if rec.Cursor != "" {
			next = rec.Cursor
		}
		// journald stores non-UTF-8 messages as a byte array; those are
		// never ours, so only plain strings are considered.
		var msg string
		if json.Unmarshal(rec.Message, &msg) != nil {
			continue
		}
		e, ok := parseLogLine(msg)
		if !ok {
			continue
		}
		if us, err := strconv.ParseInt(strings.Trim(string(rec.RealTS), `"`), 10, 64); err == nil {
			e.Time = us / 1000
		} else {
			e.Time = time.Now().UnixMilli()
		}
		entries = append(entries, e)
	}
	if len(entries) > maxLogEntries {
		entries = entries[len(entries)-maxLogEntries:]
	}
	return entries, next, nil
}
