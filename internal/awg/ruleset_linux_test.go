package awg

import (
	"strings"
	"testing"

	"github.com/AppsGanin/rospanel/internal/model"
)

func TestRulesetDropsPrivateRangesBeforeProxying(t *testing.T) {
	rs := Ruleset()
	proxy := strings.Index(rs, "tproxy ip to ")
	if proxy < 0 {
		t.Fatalf("no transparent proxy for the tunnel:\n%s", rs)
	}
	for _, c := range model.PrivateEgressCIDRs {
		if strings.Contains(c, ":") {
			continue // the whole IPv6 family is rejected
		}
		i := strings.Index(rs, c)
		if i < 0 {
			t.Errorf("%s not dropped", c)
		} else if i > proxy {
			t.Errorf("%s dropped after the proxy", c)
		}
	}
	if !strings.Contains(rs, "meta nfproto != ipv4 drop") {
		t.Error("AWG IPv6 is not blocked")
	}
}

func TestRulesetBlocksForwardingAndKeepsTheTunnelAddressLocal(t *testing.T) {
	rs := Ruleset()
	_, forward, ok := strings.Cut(rs, "chain forward {")
	if !ok || !strings.Contains(forward, `iifname "`+Iface+`" drop`) || strings.Contains(rs, "masquerade") {
		t.Fatalf("tunnel can bypass the transparent socket:\n%s", rs)
	}
	if !strings.Contains(rs, "ip daddr "+ServerAddr.String()+" accept") {
		t.Error("services on the tunnel address must remain reachable without the transparent socket")
	}
}
