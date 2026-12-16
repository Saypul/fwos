// Package netinfo lists the machine's physical network interfaces.
package netinfo

import (
	"encoding/json"
	"os/exec"
)

type NIC struct {
	Dev string
	MAC string
	Up  bool
}

// Physical returns ethernet links that have no kind (vlan, wireguard,
// bridge, veth ... all report one), i.e. real or virtio NICs.
func Physical() []NIC {
	out, err := exec.Command("ip", "-j", "-d", "link", "show").Output()
	if err != nil {
		return nil
	}
	return parse(out)
}

func parse(out []byte) []NIC {
	var links []struct {
		Ifname    string          `json:"ifname"`
		Address   string          `json:"address"`
		Operstate string          `json:"operstate"`
		LinkType  string          `json:"link_type"`
		Linkinfo  json.RawMessage `json:"linkinfo"`
	}
	if json.Unmarshal(out, &links) != nil {
		return nil
	}
	var res []NIC
	for _, l := range links {
		if l.LinkType != "ether" || len(l.Linkinfo) > 0 {
			continue
		}
		res = append(res, NIC{Dev: l.Ifname, MAC: l.Address, Up: l.Operstate == "UP"})
	}
	return res
}
