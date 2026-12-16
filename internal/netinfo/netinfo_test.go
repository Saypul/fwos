package netinfo

import "testing"

func TestParse(t *testing.T) {
	out := `[{"ifname":"lo","link_type":"loopback","operstate":"UNKNOWN"},
{"ifname":"ens18","address":"bc:24:11:00:00:01","link_type":"ether","operstate":"UP"},
{"ifname":"ens19","address":"bc:24:11:00:00:02","link_type":"ether","operstate":"DOWN"},
{"ifname":"ens18.100","link_type":"ether","operstate":"UP","linkinfo":{"info_kind":"vlan"}},
{"ifname":"wg0","link_type":"none","linkinfo":{"info_kind":"wireguard"}}]`
	nics := parse([]byte(out))
	if len(nics) != 2 || nics[0] != (NIC{"ens18", "bc:24:11:00:00:01", true}) || nics[1].Up {
		t.Errorf("nics = %+v", nics)
	}
}
