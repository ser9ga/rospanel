package xray

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strings"

	"github.com/AppsGanin/rospanel/internal/awg"
)

const (
	awgInboundTag  = "awg-in"
	awgScopePrefix = scopeRulePrefix + "awg-"
)

func awgInbound() Inbound {
	// Match the sniffed domain but still dial the IP the client sent.
	inspect := &Sniffing{Enabled: true, DestOverride: []string{"http", "tls", "quic"}, RouteOnly: true}
	return Inbound{
		Tag:      awgInboundTag,
		Listen:   "127.0.0.1",
		Port:     awg.TransparentPort,
		Protocol: "dokodemo-door",
		Settings: DokodemoSettings{Network: "tcp,udp", FollowRedirect: true},
		StreamSettings: &StreamSettings{
			Sockopt: json.RawMessage(`{"tproxy":"tproxy"}`),
		},
		Sniffing: inspect,
	}
}

// AWGPeerSources groups the addresses of the active tunnel peers by their Xray
// user email. A user can have more than one device.
type AWGPeerSources map[string][]string

// Add records one source CIDR per valid IPv4 peer.
func (s AWGPeerSources) Add(email string, addr netip.Addr) {
	if email != "" && addr.Is4() && awg.Subnet.Contains(addr) && addr != awg.ServerAddr {
		s[email] = append(s[email], netip.PrefixFrom(addr, 32).String())
	}
}

// RouteAWGPeers adds a source-address match beside each group-scoped rule.
// The original user match still applies to authenticated Xray inbounds.
func RouteAWGPeers(cfg *Config, peers AWGPeerSources) {
	if cfg.Routing == nil {
		return
	}
	rules := cfg.Routing.Rules
	out := make([]RouteRule, 0, len(rules))
	for _, rule := range rules {
		out = append(out, rule)
		if scoped, ok := awgScopedRule(rule, peers); ok {
			out = append(out, scoped)
		}
	}
	cfg.Routing.Rules = out
}

func awgScopedRule(rule RouteRule, peers AWGPeerSources) (RouteRule, bool) {
	if !strings.HasPrefix(rule.RuleTag, scopeRulePrefix) || strings.HasPrefix(rule.RuleTag, awgScopePrefix) {
		return RouteRule{}, false
	}
	var sources []string
	for _, user := range rule.User {
		sources = append(sources, peers[user]...)
	}
	if len(sources) == 0 {
		// A stable, impossible source keeps empty groups from matching all
		// peers and lets membership changes replace rules live.
		sources = []string{"0.0.0.0/32"}
	}
	slices.Sort(sources)
	rule.Source = slices.Compact(sources)
	rule.User = nil
	rule.InboundTag = []string{awgInboundTag}
	rule.RuleTag = awgScopePrefix + strings.TrimPrefix(rule.RuleTag, scopeRulePrefix)
	return rule, true
}

// RouteAWGPeersRaw installs the node's transparent inbound and group matches
// after the agent reconstructs the peers from the split state.
func RouteAWGPeersRaw(data []byte, peers AWGPeerSources) ([]byte, error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	if err := ensureAWGInbound(doc); err != nil {
		return nil, err
	}
	var routing map[string]json.RawMessage
	if raw := doc["routing"]; len(raw) != 0 {
		if err := json.Unmarshal(raw, &routing); err != nil {
			return nil, err
		}
	}
	if len(routing["rules"]) == 0 {
		return json.Marshal(doc)
	}
	var rules []json.RawMessage
	if err := json.Unmarshal(routing["rules"], &rules); err != nil {
		return nil, err
	}
	out := make([]json.RawMessage, 0, len(rules))
	for _, raw := range rules {
		out = append(out, raw)
		var rule RouteRule
		if err := json.Unmarshal(raw, &rule); err != nil {
			return nil, err
		}
		if scoped, ok := awgScopedRule(rule, peers); ok {
			encoded, err := json.Marshal(scoped)
			if err != nil {
				return nil, err
			}
			out = append(out, encoded)
		}
	}
	var err error
	if routing["rules"], err = json.Marshal(out); err != nil {
		return nil, err
	}
	if doc["routing"], err = json.Marshal(routing); err != nil {
		return nil, err
	}
	return json.Marshal(doc)
}

func ensureAWGInbound(doc map[string]json.RawMessage) error {
	var inbounds []json.RawMessage
	if err := json.Unmarshal(doc["inbounds"], &inbounds); err != nil {
		return err
	}
	for _, raw := range inbounds {
		var inbound struct {
			Tag string `json:"tag"`
		}
		if err := json.Unmarshal(raw, &inbound); err != nil {
			return err
		}
		if inbound.Tag == awgInboundTag {
			return nil
		}
	}
	inbound, err := json.Marshal(awgInbound())
	if err != nil {
		return err
	}
	doc["inbounds"], err = json.Marshal(append(inbounds, inbound))
	return err
}
