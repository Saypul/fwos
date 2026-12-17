package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestMainRuns executes main() in a child process: a flag defined twice
// panics before any command runs, which only shows up this way.
func TestMainRuns(t *testing.T) {
	if os.Getenv("FWCTL_SMOKE") != "" {
		os.Args = []string{"fwctl", os.Getenv("FWCTL_SMOKE")}
		main()
		return
	}
	for _, cmd := range []string{"version", "history"} {
		c := exec.Command(os.Args[0], "-test.run=^TestMainRuns$")
		c.Env = append(os.Environ(), "FWCTL_SMOKE="+cmd)
		out, err := c.CombinedOutput()
		if strings.Contains(string(out), "panic") || (cmd == "version" && err != nil) {
			t.Errorf("fwctl %s: %v\n%s", cmd, err, out)
		}
	}
}
