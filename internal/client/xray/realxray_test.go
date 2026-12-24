package xray

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/SBKubric/sane-3x-ui-monitoring/internal/client/xray/xraytest"
)

// TestRealXrayTest runs Process.Test against the real xray binary in its
// official image: the fake in testdata reproduces the contract (exit 23 plus
// an error line, "Configuration OK." otherwise, research §2.2) and this test
// is what proves the contract is real. CI requires the pinned core.
func TestRealXrayTest(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping real Xray integration in -short mode")
	}
	bin := xraytest.RealBinary(t)

	dir := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	write("good.json", goodConfig)
	write("bad.json", badConfig)

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	p := New(bin, logger)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	if err := p.Test(ctx, filepath.Join(dir, "good.json")); err != nil {
		t.Errorf("Test(good) = %v, want nil", err)
	}
	badPath := filepath.Join(dir, "bad.json")
	out, err := exec.CommandContext(ctx, bin, "-test", "-c", badPath).CombinedOutput()
	if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 23 || !strings.Contains(string(out), `"encryption":"none"`) {
		t.Fatalf("core must reject bad.json for missing encryption with exit 23: %v\n%s", err, out)
	}
	err = p.Test(ctx, badPath)
	if err == nil {
		t.Fatalf("Test(bad) = nil, want an error")
	}
	if strings.TrimSpace(err.Error()) == "" {
		t.Errorf("Test(bad) returned an empty message")
	}
	if len([]rune(err.Error())) > maxDetail {
		t.Errorf("Test(bad) message is %d runes, want ≤ %d", len([]rune(err.Error())), maxDetail)
	}
	t.Logf("real xray rejected the config with: %s", err)

	v, err := p.Version(ctx)
	if err != nil {
		t.Fatalf("Version: %v", err)
	}
	if v != xraytest.RealVersion {
		t.Errorf("Version = %q, want %q", v, xraytest.RealVersion)
	}
	t.Logf("real xray version: %s", v)
}

// TestRealXrayDetourNamesTheOutbound pins the stderr line Diagnose
// attributes sessions by (decision #53 п. 6) against the real binary: two
// targets whose outbounds dial the same real server are told apart only by
// the dispatcher's `taking detour [<outbound tag>] for [...]` line, written
// under each session's id. If a future xray renamed or dropped that line,
// this is the test that says so — Diagnose would silently fall back to
// addr:port, and two targets on one server would share each other's
// diagnoses again.
func TestRealXrayDetourNamesTheOutbound(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping real Xray integration in -short mode")
	}
	bin := xraytest.RealBinary(t)

	dir := t.TempDir()
	// Keep both sessions open against a synthetic, silent loopback peer.
	// It never forwards traffic and the test needs no host-network container.
	const serverAddr = "127.0.0.1"
	peer, err := net.Listen("tcp4", serverAddr+":0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = peer.Close() })
	serverPort := peer.Addr().(*net.TCPAddr).Port
	portA, portB := freePort(t), freePort(t)
	cfg := fmt.Sprintf(`{
  "log": {"loglevel": "info", "access": "none"},
  "inbounds": [
    {"tag": "in-a", "listen": "127.0.0.1", "port": %d, "protocol": "socks", "settings": {"auth": "noauth", "udp": false}},
    {"tag": "in-b", "listen": "127.0.0.1", "port": %d, "protocol": "socks", "settings": {"auth": "noauth", "udp": false}}
  ],
  "outbounds": [
    {"tag": "out-xray-12-proxy", "protocol": "vless", "settings": {"address": %q, "port": %d,
      "id": "6f3a2b1c-8d4e-4f5a-9b6c-7d8e9f0a1b2c", "encryption": "none"}},
    {"tag": "out-xray-13-proxy", "protocol": "vless", "settings": {"address": %q, "port": %d,
      "id": "6f3a2b1c-8d4e-4f5a-9b6c-7d8e9f0a1b2d", "encryption": "none"}},
    {"tag": "block", "protocol": "blackhole"}
  ],
  "routing": {"domainStrategy": "AsIs", "rules": [
    {"type": "field", "inboundTag": ["in-a"], "outboundTag": "out-xray-12-proxy"},
    {"type": "field", "inboundTag": ["in-b"], "outboundTag": "out-xray-13-proxy"}]}
}`, portA, portB, serverAddr, serverPort, serverAddr, serverPort)
	path := filepath.Join(dir, "x.json")
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	p := New(bin, slog.New(slog.NewTextHandler(io.Discard, nil)))
	since := time.Now()
	if err := p.Start(ctxT(t, 2*time.Minute), path, []int{portA, portB}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = p.Stop(ctxT(t, 20*time.Second)) })

	// One socks CONNECT per inbound, to the same destination, the way two
	// probes of one cycle would arrive.
	for _, port := range []int{portA, portB} {
		socksConnect(t, port, net.IPv4(127, 0, 0, 1), 443)
	}

	deadline := time.Now().Add(20 * time.Second)
	var snap []Line
	for time.Now().Before(deadline) {
		snap = p.Log().Snapshot()
		if countContaining(snap, detourMarker) >= 2 && countContaining(snap, dialMarker) >= 2 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	for _, l := range snap {
		t.Logf("xray: %s", l.Text)
	}
	if countContaining(snap, detourMarker) < 2 || countContaining(snap, dialMarker) < 2 {
		t.Fatal("expected both detour and dial lines for each probe")
	}

	until := time.Now()
	a := targetSessions(snap, Target{OutboundTag: "out-xray-12-proxy", Addr: serverAddr, Port: serverPort}, since, until)
	b := targetSessions(snap, Target{OutboundTag: "out-xray-13-proxy", Addr: serverAddr, Port: serverPort}, since, until)
	if len(a) != 1 || len(b) != 1 {
		t.Fatalf("sessions: A=%v B=%v, want exactly one each (is `%s<tag>]` still in xray's output?)", a, b, detourMarker)
	}
	for id := range a {
		if b[id] {
			t.Fatalf("both targets were given session %s", id)
		}
	}
}

// socksConnect opens a SOCKS5 CONNECT (no auth) through 127.0.0.1:port to
// ip:dstPort without waiting for the reply. The connection stays open until
// test cleanup: the test only needs xray to route and dial, not to succeed.
func socksConnect(t *testing.T, port int, ip net.IP, dstPort int) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 5*time.Second)
	if err != nil {
		t.Fatalf("dial socks %d: %v", port, err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		t.Fatalf("socks greeting: %v", err)
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil || reply[1] != 0 {
		t.Fatalf("socks method reply %v: %v", reply, err)
	}
	req := append([]byte{5, 1, 0, 1}, ip.To4()...)
	req = append(req, byte(dstPort>>8), byte(dstPort))
	if _, err := conn.Write(req); err != nil {
		t.Fatalf("socks connect: %v", err)
	}
}

// goodConfig is the minimal one-target config of research §2.1.
const goodConfig = `{
  "log": {"loglevel": "info", "access": "none"},
  "inbounds": [
    {"tag": "in-xray-12-proxy", "listen": "127.0.0.1", "port": 10801, "protocol": "socks",
     "settings": {"auth": "noauth", "udp": false}}
  ],
  "outbounds": [
    {"tag": "out-xray-12-proxy", "protocol": "vless",
     "settings": {"address": "203.0.113.10", "port": 443,
       "id": "6f3a2b1c-8d4e-4f5a-9b6c-7d8e9f0a1b2c", "encryption": "none", "flow": "xtls-rprx-vision"},
     "streamSettings": {"network": "tcp", "security": "reality",
       "realitySettings": {"serverName": "www.cloudflare.com", "fingerprint": "chrome",
         "publicKey": "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0", "shortId": "0123456789abcdef",
         "spiderX": "/", "show": false}}},
    {"tag": "block", "protocol": "blackhole"}
  ],
  "routing": {"domainStrategy": "AsIs",
    "rules": [{"type": "field", "inboundTag": ["in-xray-12-proxy"], "outboundTag": "out-xray-12-proxy"}]}
}`

// badConfig omits the mandatory "encryption":"none" from VLESS outbound
// settings (research §2.1), the error mon-client is most likely to make
// when a share link omits it.
const badConfig = `{
  "log": {"loglevel": "info", "access": "none"},
  "inbounds": [
    {"tag": "in-xray-12-proxy", "listen": "127.0.0.1", "port": 10801, "protocol": "socks",
     "settings": {"auth": "noauth", "udp": false}}
  ],
  "outbounds": [
    {"tag": "out-xray-12-proxy", "protocol": "vless",
     "settings": {"address": "203.0.113.10", "port": 443,
       "id": "6f3a2b1c-8d4e-4f5a-9b6c-7d8e9f0a1b2c"},
     "streamSettings": {"network": "tcp", "security": "reality",
       "realitySettings": {"serverName": "www.cloudflare.com", "fingerprint": "chrome",
         "publicKey": "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0", "shortId": "0123456789abcdef"}}},
    {"tag": "block", "protocol": "blackhole"}
  ],
  "routing": {"domainStrategy": "AsIs",
    "rules": [{"type": "field", "inboundTag": ["in-xray-12-proxy"], "outboundTag": "out-xray-12-proxy"}]}
}`
