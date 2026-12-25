package config

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SBKubric/sane-3x-ui-monitoring/internal/client/proto"
	"github.com/SBKubric/sane-3x-ui-monitoring/internal/client/xray/xraytest"
)

// TestIntegrationXrayAcceptsGeneratedConfig feeds generated configs to the real
// `xray -test`, the same check spec §4 step 3 runs before every restart: if the
// core rejects what this package generates, mon-client would sit on the old
// revision forever with a configError.
//
// CI requires the real binary from the same pinned image as mon-client.
func TestIntegrationXrayAcceptsGeneratedConfig(t *testing.T) {
	bin := xraytest.RealBinary(t)
	cases := []struct {
		name    string
		targets []proto.Target
	}{
		// The two-target golden: what a mon-client with one inbound and
		// both paths actually runs.
		{"two targets", twoTargets(t)},
		// One target per supported protocol, so every branch of ParseLink
		// is validated by the core and not only by a golden.
		// Two of them are on hop paths (decision #61): their tags carry
		// the path's own ':' and must be ones the core accepts.
		{"every protocol", []proto.Target{
			{TargetKey: proto.TargetKey{InboundKind: "xray", InboundID: 1, Path: "proxy"}, Protocol: "vless", Link: vlessRealityLink},
			{TargetKey: proto.TargetKey{InboundKind: "xray", InboundID: 2, Path: "edge:ams-1"}, Protocol: "vless", Link: vlessTLSWSLink},
			{TargetKey: proto.TargetKey{InboundKind: "xray", InboundID: 3, Path: "inner:core-1"}, Protocol: "trojan", Link: trojanGRPCLink},
			{TargetKey: proto.TargetKey{InboundKind: "xray", InboundID: 4, Path: "proxy"}, Protocol: "shadowsocks", Link: ssLink},
			{TargetKey: proto.TargetKey{InboundKind: "xray", InboundID: 5, Path: "proxy"}, Protocol: "vmess", Link: vmessLink()},
		}},
		// A mon-client whose config has no xray-targets still writes a
		// config file, and the core has to accept it (spec §4 step 4).
		{"no targets", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, _, err := BuildXray(tc.targets, FirstSocksPort)
			if err != nil {
				t.Fatalf("BuildXray: %v", err)
			}
			runXrayTest(t, bin, cfg)
		})
	}
}

// runXrayTest writes cfg to a temp file and runs `xray -test -c` on it.
func runXrayTest(t *testing.T, bin string, cfg []byte) {
	t.Helper()

	path := filepath.Join(t.TempDir(), "xray.json")
	if err := os.WriteFile(path, cfg, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	cmd := exec.CommandContext(ctx, bin, "-test", "-c", path)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s failed: %v\n%s", strings.Join(cmd.Args, " "), err, out)
	}
	if !strings.Contains(string(out), "Configuration OK") {
		t.Errorf("xray -test did not report Configuration OK:\n%s", out)
	}
}
