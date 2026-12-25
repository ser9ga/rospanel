//go:build linux

package awg

import (
	"bytes"
	"fmt"
	"log/slog"
	"os/exec"
	"slices"
	"sync"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
)

// linuxDevice is the tunnel on a real server: a TUN handed to amneziawg-go, the
// interface addressed with iproute2 and redirected into Xray by nftables.
type linuxDevice struct {
	mu      sync.Mutex
	dev     *device.Device
	tun     tun.Device
	port    int
	privKey string
	lastErr string
	last    *Config // what the last Apply asked for; nil after Close
	applied *Config // last successful apply; retained peers keep their live sessions
}

// New returns the tunnel driver for this platform.
func New() Device { return &linuxDevice{} }

func (d *linuxDevice) Apply(cfg Config) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	cfg.Peers = slices.Clone(cfg.Peers)
	d.last = &cfg
	return d.applyLast()
}

func (d *linuxDevice) Retry() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.lastErr == "" || d.last == nil {
		return nil
	}
	return d.applyLast()
}

func (d *linuxDevice) applyLast() error {
	err := d.apply(*d.last)
	if err != nil {
		d.lastErr = err.Error()
	} else {
		d.lastErr = ""
	}
	return err
}

func (d *linuxDevice) apply(cfg Config) error {
	uapi, err := cfg.UAPI()
	if err != nil {
		return err
	}
	mtu := cfg.MTU
	if mtu <= 0 {
		mtu = DefaultMTU
	}
	oldMTU := DefaultMTU
	if d.applied != nil && d.applied.MTU > 0 {
		oldMTU = d.applied.MTU
	}
	// Changing wire parameters requires new client profiles anyway. Recreate the
	// device so optional fields removed from the config are actually cleared.
	if d.dev != nil && (d.port != cfg.ListenPort || d.privKey != cfg.PrivateKey ||
		d.applied != nil && (!d.applied.Params.wireEqual(cfg.Params) || oldMTU != mtu)) {
		d.closeLocked()
	}
	if d.dev == nil {
		t, err := tun.CreateTUN(Iface, mtu)
		if err != nil {
			return fmt.Errorf("awg: create tun %s: %w (the service needs CAP_NET_ADMIN and /dev/net/tun)", Iface, err)
		}
		if err := installTransparentRouting(); err != nil {
			_ = t.Close()
			removeTransparentRouting()
			return err
		}
		logger := device.NewLogger(device.LogLevelError, "awg: ")
		dev := device.NewDevice(t, conn.NewDefaultBind(), logger)
		if err := dev.IpcSet(uapi); err != nil {
			dev.Close()
			removeTransparentRouting()
			return fmt.Errorf("awg: configure device: %w", err)
		}
		if err := dev.Up(); err != nil {
			dev.Close()
			removeTransparentRouting()
			return fmt.Errorf("awg: bring device up: %w", err)
		}
		if err := configureInterface(); err != nil {
			dev.Close()
			removeTransparentRouting()
			return err
		}
		d.dev, d.tun, d.port, d.privKey = dev, t, cfg.ListenPort, cfg.PrivateKey
		d.applied = &cfg
		slog.Info("awg: tunnel up", "iface", Iface, "port", cfg.ListenPort, "peers", len(cfg.Peers))
		return nil
	}
	if d.applied != nil {
		uapi, err = peerUpdates(d.applied.Peers, cfg.Peers)
		if err != nil {
			return err
		}
	}
	if uapi != "" {
		if err := d.dev.IpcSet(uapi); err != nil {
			return fmt.Errorf("awg: update peers: %w", err)
		}
	}
	d.applied = &cfg
	return nil
}

// configureInterface addresses and raises the TUN after the guard is installed.
func configureInterface() error {
	addr := fmt.Sprintf("%s/%d", ServerAddr, Subnet.Bits())
	if out, err := exec.Command("ip", "addr", "replace", addr, "dev", Iface).CombinedOutput(); err != nil {
		return fmt.Errorf("awg: ip addr replace: %w: %s", err, bytes.TrimSpace(out))
	}
	if out, err := exec.Command("ip", "link", "set", "up", "dev", Iface).CombinedOutput(); err != nil {
		return fmt.Errorf("awg: ip link up: %w: %s", err, bytes.TrimSpace(out))
	}
	return nil
}

func (d *linuxDevice) Stats() (map[string]PeerStat, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.dev == nil {
		return nil, nil
	}
	dump, err := d.dev.IpcGet()
	if err != nil {
		return nil, err
	}
	return ParseStats(dump), nil
}

func (d *linuxDevice) Running() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.dev != nil
}

func (d *linuxDevice) LastError() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.lastErr
}

func (d *linuxDevice) Close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.closeLocked()
	d.last, d.lastErr = nil, "" // switched off: nothing to retry
}

func (d *linuxDevice) closeLocked() {
	if d.dev == nil {
		return
	}
	d.dev.Close() // closes the TUN too
	d.dev, d.tun, d.applied = nil, nil, nil
	removeTransparentRouting()
	slog.Info("awg: tunnel down", "iface", Iface)
}
