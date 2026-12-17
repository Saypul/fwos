package web

import (
	"encoding/json"
	"os"
	"os/exec"
)

func jsonMarshal(v any) ([]byte, error)   { return json.Marshal(v) }
func jsonUnmarshal(b []byte, v any) error { return json.Unmarshal(b, v) }
func execOutput(name string, args ...string) ([]byte, error) {
	return exec.Command(name, args...).Output()
}

func readFile(path string) ([]byte, error) { return os.ReadFile(path) }
