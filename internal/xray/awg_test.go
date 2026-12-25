package xray

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/AppsGanin/rospanel/internal/model"
)

func TestAWGAppliesScopedCascadeInRuleOrder(t *testing.T) {
	set := baseSettings()
	set.AWGEnabled, set.AWGPort = true, 40000
	set.Routing = model.RoutingConfig{
		RoutingOrder: []string{"nl", "warp", "opera", "direct"},
		Lanes: []model.EgressLane{{
			ID: "nl", Enabled: true, Via: []model.CascadeExit{{Server: 2}},
			Groups: []int64{3}, Domains: []string{"full:cascade.example"}, IPs: []string{"8.8.8.8/32"},
		}},
	}
	cfg, err := Generate(set, nil, Options{
		PanelDest: "127.0.0.1:8080", GroupMembers: map[int64][]int64{3: {1}},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	in := findInbound(cfg, awgInboundTag)
	if in == nil || in.Listen != "127.0.0.1" || !in.Sniffing.RouteOnly {
		t.Fatalf("AWG inbound is not transparent and loopback-only: %+v", in)
	}
	peers := make(AWGPeerSources)
	peers.Add("u1", netip.MustParseAddr("10.66.0.8"))
	peers.Add("u1", netip.MustParseAddr("10.66.0.9"))
	peers.Add("u2", netip.MustParseAddr("10.66.0.10"))
	RouteAWGPeers(cfg, peers)

	matches := 0
	for i, r := range cfg.Routing.Rules {
		if !strings.HasPrefix(r.RuleTag, awgScopePrefix) {
			continue
		}
		matches++
		prev := cfg.Routing.Rules[i-1]
		if r.OutboundTag != "block" || !slices.Equal(r.Domain, prev.Domain) || !slices.Equal(r.IP, prev.IP) {
			t.Errorf("AWG does not follow the preceding scoped rule for the unavailable cascade: %+v, previous %+v", r, prev)
		}
		if len(r.User) != 0 || !slices.Equal(r.InboundTag, []string{awgInboundTag}) ||
			!slices.Equal(r.Source, []string{"10.66.0.8/32", "10.66.0.9/32"}) {
			t.Errorf("AWG rule does not match exactly the group's peer addresses: %+v", r)
		}
	}
	if matches != 2 {
		t.Errorf("got %d AWG rules, want a domain rule and an IP rule", matches)
	}
}

func TestAWGGroupUpdatesAreLiveRoutingChanges(t *testing.T) {
	old := []byte(`{"inbounds":[],"routing":{"rules":[{"type":"field","ruleTag":"scope-nl-0","user":["u1"],"network":"tcp,udp","outboundTag":"block"}]}}`)
	empty, err := RouteAWGPeersRaw(old, nil)
	if err != nil {
		t.Fatal(err)
	}
	peers := AWGPeerSources{"u1": {"10.66.0.8/32"}}
	joined, err := RouteAWGPeersRaw(old, peers)
	if err != nil {
		t.Fatal(err)
	}
	next, changed, ok := relayRulesChanged(empty, joined)
	if !changed || !ok || len(next) != 2 {
		t.Fatalf("peer changes did not produce live routing rules: changed=%v, ok=%v, rules=%v", changed, ok, next)
	}
	var before Config
	if err := json.Unmarshal(empty, &before); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(before.Routing.Rules[1].Source, []string{"0.0.0.0/32"}) {
		t.Errorf("empty group does not exclude every AWG client: %+v", before.Routing.Rules[1])
	}
}
