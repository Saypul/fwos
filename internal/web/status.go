package web

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

type ifaceStatus struct {
	Dev       string
	Up        bool
	Addresses []string
	RxBytes   uint64
	TxBytes   uint64
}

// interfaceStatus reads link state and addresses for the given devices.
func interfaceStatus(devs []string) []ifaceStatus {
	var raw []struct {
		Ifname    string `json:"ifname"`
		Operstate string `json:"operstate"`
		AddrInfo  []struct {
			Local     string `json:"local"`
			Prefixlen int    `json:"prefixlen"`
			Scope     string `json:"scope"`
		} `json:"addr_info"`
	}
	if out, err := exec.Command("ip", "-j", "addr", "show").Output(); err == nil {
		json.Unmarshal(out, &raw)
	}
	var res []ifaceStatus
	for _, d := range devs {
		st := ifaceStatus{Dev: d}
		for _, l := range raw {
			if l.Ifname != d {
				continue
			}
			st.Up = l.Operstate == "UP" || l.Operstate == "UNKNOWN"
			for _, a := range l.AddrInfo {
				if a.Scope != "link" {
					st.Addresses = append(st.Addresses, fmt.Sprintf("%s/%d", a.Local, a.Prefixlen))
				}
			}
		}
		st.RxBytes = readStat(d, "rx_bytes")
		st.TxBytes = readStat(d, "tx_bytes")
		res = append(res, st)
	}
	return res
}

func readStat(dev, name string) uint64 {
	b, err := os.ReadFile("/sys/class/net/" + dev + "/statistics/" + name)
	if err != nil {
		return 0
	}
	n, _ := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	return n
}

type counter struct{ Packets, Bytes uint64 }

// ruleCounters sums nft counters per fwos rule id (taken from the
// "fwos:<id>" rule comment). Dual-stack rules add up both lines.
func ruleCounters() map[string]counter {
	res := map[string]counter{}
	out, err := exec.Command("nft", "-j", "list", "table", "inet", "fwos").Output()
	if err != nil {
		return res
	}
	var doc struct {
		Nftables []struct {
			Rule *struct {
				Comment string            `json:"comment"`
				Expr    []json.RawMessage `json:"expr"`
			} `json:"rule"`
		} `json:"nftables"`
	}
	if json.Unmarshal(out, &doc) != nil {
		return res
	}
	for _, item := range doc.Nftables {
		if item.Rule == nil || !strings.HasPrefix(item.Rule.Comment, "fwos:") {
			continue
		}
		id := strings.TrimPrefix(item.Rule.Comment, "fwos:")
		for _, e := range item.Rule.Expr {
			var c struct {
				Counter *counter `json:"counter"`
			}
			if json.Unmarshal(e, &c) == nil && c.Counter != nil {
				cur := res[id]
				cur.Packets += c.Counter.Packets
				cur.Bytes += c.Counter.Bytes
				res[id] = cur
			}
		}
	}
	return res
}

type diffLine struct {
	Op   string // " ", "+", "-"
	Text string
}

// lineDiff is a plain LCS line diff; rulesets are small enough for O(n*m).
func lineDiff(a, b string) []diffLine {
	x, y := strings.Split(a, "\n"), strings.Split(b, "\n")
	n, m := len(x), len(y)
	lcs := make([][]int, n+1)
	for i := range lcs {
		lcs[i] = make([]int, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if x[i] == y[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else {
				lcs[i][j] = max(lcs[i+1][j], lcs[i][j+1])
			}
		}
	}
	var out []diffLine
	i, j := 0, 0
	for i < n || j < m {
		switch {
		case i < n && j < m && x[i] == y[j]:
			out = append(out, diffLine{" ", x[i]})
			i++
			j++
		case j < m && (i == n || lcs[i][j+1] >= lcs[i+1][j]):
			out = append(out, diffLine{"+", y[j]})
			j++
		default:
			out = append(out, diffLine{"-", x[i]})
			i++
		}
	}
	return out
}

func humanBytes(n uint64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := uint64(unit), 0
	for v := n / unit; v >= unit; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}
