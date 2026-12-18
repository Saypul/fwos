package osupdate

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const sim = `Reading package lists...
Calculating upgrade...
The following packages will be upgraded:
  libssl3t64 openssl tzdata
Inst libssl3t64 [3.5.1-1] (3.5.1-1+deb13u1 Debian-Security:13/stable-security [amd64])
Inst openssl [3.5.1-1] (3.5.1-1+deb13u1 Debian-Security:13/stable-security [amd64])
Inst tzdata [2025b-4] (2025b-4+deb13u1 Debian:13.1/stable [all])
Conf libssl3t64 (3.5.1-1+deb13u1 Debian-Security:13/stable-security [amd64])
`

func TestCheck(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "run"), 0o755)
	os.WriteFile(filepath.Join(root, "run/reboot-required"), nil, 0o644)
	os.WriteFile(filepath.Join(root, "run/reboot-required.pkgs"), []byte("linux-image-amd64\n"), 0o644)
	var calls []string
	run := func(_ context.Context, name string, args ...string) ([]byte, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		if strings.Contains(strings.Join(args, " "), "-s") {
			return []byte(sim), nil
		}
		return nil, nil
	}
	st, err := Check(context.Background(), run, root)
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Packages) != 3 || st.Security != 2 || st.Packages[2].Security || st.Packages[0].From != "3.5.1-1" || st.Packages[0].To != "3.5.1-1+deb13u1" {
		t.Errorf("status %+v", st)
	}
	if !st.RebootRequired || st.RebootPkgs[0] != "linux-image-amd64" {
		t.Error("reboot")
	}
	Install(context.Background(), run, false)
	Install(context.Background(), run, true)
	if !strings.HasPrefix(calls[2], "unattended-upgrade") || !strings.Contains(calls[3], "--force-confold dist-upgrade") {
		t.Errorf("calls %v", calls)
	}
	if !strings.Contains(AutoConf(true), `Unattended-Upgrade "1"`) || !strings.Contains(AutoConf(false), `Unattended-Upgrade "0"`) {
		t.Error("auto conf")
	}
}
