package apply

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"time"

	"fwos/internal/config"
)

// Version is one applied configuration kept in the history.
type Version struct {
	ID     string    `json:"id"`
	Time   time.Time `json:"time"`
	Note   string    `json:"note,omitempty"` // who/what applied it
	Status string    `json:"status"`         // pending | confirmed | rolled-back | applied
	Size   uint64    `json:"size"`
}

const historyKeep = 100

var versionID = regexp.MustCompile(`^[0-9]{8}-[0-9]{6}(-[0-9]+)?$`)

func (a *Applier) historyDir() string { return a.p("etc/fwos/history") }

func (a *Applier) loadIndex() []Version {
	var vs []Version
	if b, err := os.ReadFile(filepath.Join(a.historyDir(), "index.json")); err == nil {
		json.Unmarshal(b, &vs)
	}
	return vs
}

func (a *Applier) saveIndex(vs []Version) error {
	b, _ := json.MarshalIndent(vs, "", "  ")
	return writeFile(filepath.Join(a.historyDir(), "index.json"), b)
}

// Versions lists the history, newest first.
func (a *Applier) Versions() []Version {
	vs := a.loadIndex()
	sort.SliceStable(vs, func(i, j int) bool { return vs[i].Time.After(vs[j].Time) })
	return vs
}

// VersionData returns the YAML of one version.
func (a *Applier) VersionData(id string) ([]byte, error) {
	if !versionID.MatchString(id) {
		return nil, errors.New("versi tidak dikenal")
	}
	return os.ReadFile(filepath.Join(a.historyDir(), id+".yaml"))
}

// recordVersion stores c as a new version unless it equals the newest one
// (then only its status/note change).
func (a *Applier) recordVersion(c *config.Config, note, status string) error {
	b, err := yamlOf(c)
	if err != nil {
		return err
	}
	vs := a.loadIndex()
	if n := len(vs); n > 0 {
		if prev, err := a.VersionData(vs[n-1].ID); err == nil && string(prev) == string(b) {
			vs[n-1].Status, vs[n-1].Time = status, time.Now()
			if note != "" {
				vs[n-1].Note = note
			}
			return a.saveIndex(vs)
		}
	}
	now := time.Now()
	id := now.Format("20060102-150405")
	for i := 2; ; i++ {
		if _, err := os.Stat(filepath.Join(a.historyDir(), id+".yaml")); errors.Is(err, os.ErrNotExist) {
			break
		}
		id = fmt.Sprintf("%s-%d", now.Format("20060102-150405"), i)
	}
	if err := writeFile(filepath.Join(a.historyDir(), id+".yaml"), b); err != nil {
		return err
	}
	vs = append(vs, Version{ID: id, Time: now, Note: note, Status: status, Size: uint64(len(b))})
	for len(vs) > historyKeep {
		os.Remove(filepath.Join(a.historyDir(), vs[0].ID+".yaml"))
		vs = vs[1:]
	}
	return a.saveIndex(vs)
}

// markLatest sets the status of the newest version.
func (a *Applier) markLatest(status string) {
	vs := a.loadIndex()
	if n := len(vs); n > 0 {
		vs[n-1].Status = status
		a.saveIndex(vs)
	}
}
