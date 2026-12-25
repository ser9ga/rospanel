//go:build linux

package awg

import (
	"fmt"
	"os/exec"
	"strings"

	"github.com/AppsGanin/rospanel/internal/model"
)

const (
	nftTable      = "rospanel_awg"
	routeTable    = "10866"
	routePriority = "10866"
	blockPriority = "10867"
)

func installTransparentRouting() error {
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(Ruleset())
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("awg: load transparent firewall rules: %w: %s", err, strings.TrimSpace(string(out)))
	}
	if out, err := exec.Command("ip", "-4", "route", "replace", "local", "default", "dev", "lo", "table", routeTable).CombinedOutput(); err != nil {
		return fmt.Errorf("awg: set transparent route: %w: %s", err, strings.TrimSpace(string(out)))
	}
	if err := ensurePolicyRule(transparentPolicyRule(), ""); err != nil {
		return err
	}
	// Keep forwarding disabled even if another service flushes nftables.
	return ensurePolicyRule(blockPolicyRule(), "prohibit")
}

func ensurePolicyRule(selector []string, action string) error {
	out, err := exec.Command("ip", append([]string{"-4", "rule", "show"}, selector...)...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("awg: inspect policy rule: %w: %s", err, strings.TrimSpace(string(out)))
	}
	if existing := strings.TrimSpace(string(out)); existing != "" {
		if action == "" || strings.HasSuffix(existing, " "+action) {
			return nil
		}
		return fmt.Errorf("awg: unexpected policy rule for %s: %s", Iface, existing)
	}
	args := append([]string{"-4", "rule", "add"}, selector...)
	if action != "" {
		args = append(args, action)
	}
	if out, err = exec.Command("ip", args...).CombinedOutput(); err != nil {
		return fmt.Errorf("awg: add policy rule: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func transparentPolicyRule() []string {
	return []string{"pref", routePriority, "iif", Iface, "fwmark", TransparentMark + "/" + TransparentMark, "lookup", routeTable}
}

func blockPolicyRule() []string {
	return []string{"pref", blockPriority, "iif", Iface}
}

func removeTransparentRouting() {
	_ = exec.Command("ip", append([]string{"-4", "rule", "del"}, transparentPolicyRule()...)...).Run()
	args := append([]string{"-4", "rule", "del"}, blockPolicyRule()...)
	_ = exec.Command("ip", append(args, "prohibit")...).Run()
	_ = exec.Command("ip", "-4", "route", "del", "local", "default", "dev", "lo", "table", routeTable).Run()
	_ = exec.Command("nft", "delete", "table", "inet", nftTable).Run()
}

// Ruleset atomically replaces the old masquerade table. No packet from the
// tunnel may reach FORWARD, even if Xray is down or the policy route is absent.
func Ruleset() string {
	var privateIPv4 []string
	for _, c := range model.PrivateEgressCIDRs {
		if !strings.Contains(c, ":") {
			privateIPv4 = append(privateIPv4, c)
		}
	}
	return fmt.Sprintf(`add table inet %[1]s
delete table inet %[1]s
table inet %[1]s {
	chain awg_ingress {
		meta nfproto != ipv4 drop
		ip saddr != %[3]s drop
		ip daddr %[4]s accept
		ip daddr { %[5]s } drop
		fib daddr type local drop
		meta l4proto { tcp, udp } tproxy ip to 127.0.0.1:%[6]d meta mark set meta mark | %[7]s accept
		drop
	}
	chain prerouting {
		type filter hook prerouting priority mangle; policy accept;
		iifname "%[2]s" jump awg_ingress
	}
	chain input {
		type filter hook input priority filter; policy accept;
		iifname "%[2]s" ct status dnat drop
		iifname "%[2]s" ip daddr %[4]s accept
		iifname "%[2]s" meta mark & %[7]s == %[7]s accept
		iifname "%[2]s" drop
	}
	chain forward {
		type filter hook forward priority filter; policy accept;
		iifname "%[2]s" drop
	}
}
`, nftTable, Iface, Subnet, ServerAddr, strings.Join(privateIPv4, ", "), TransparentPort, TransparentMark)
}
