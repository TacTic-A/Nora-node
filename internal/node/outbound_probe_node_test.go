package node

import (
	"context"
	"strings"
	"testing"

	appconfig "github.com/norapanel/nora-node/internal/config"
	"github.com/norapanel/nora-node/internal/xray"
)

const (
	nodeTestWGKeyA = "iJ2cBkrSGqRwIfYIDIxk7hr5RXfdR93MfJUL7yqkkH8="
	nodeTestWGPub  = "DGSYIcEKAUkA7HhzGSjxLZuV67BR3LeyU0BMLJzNVHQ="
)

func TestUserSpeedLimitPreservesWireGuardProbeRuleWithoutCloning(t *testing.T) {
	raw := `{
		"inbounds": [{"tag": "vless-in", "settings": {"clients": [{"email": "42.alice"}]}}],
		"outbounds": [
			{"tag": "direct", "protocol": "freedom"},
			{"tag": "wg-main", "protocol": "wireguard", "settings": {"secretKey": "` + nodeTestWGKeyA + `", "peers": [{"publicKey": "` + nodeTestWGPub + `", "endpoint": "1.1.1.1:2408"}]}}
		],
		"routing": {"rules": [{"type": "field", "domain": ["geosite:google"], "outboundTag": "direct"}]}
	}`
	cfg, err := xray.NewConfig(raw, "127.0.0.1", appconfig.Settings{XrayAPIHost: "127.0.0.1", XrayAPIPort: 62051})
	if err != nil {
		t.Fatal(err)
	}
	cfg.ApplyLiveOutboundProbeRules()

	plan, err := buildUserSpeedLimitPlan(cfg.Document(), []userSpeedLimit{{UserID: 42, SpeedLimitKbps: 5000}}, nil)
	if err != nil {
		t.Fatalf("buildUserSpeedLimitPlan failed: %v", err)
	}
	// Only "direct" should be cloned; "wg-main" is referenced solely by the internal probe rule.
	for _, clone := range plan.Clones {
		if strings.Contains(asString(clone["tag"]), "wg-main") {
			t.Fatalf("wireguard outbound must not be cloned for internal probe rule: %#v", clone)
		}
	}
	foundProbe := false
	for _, rawRule := range plan.Overlay {
		rule, _ := rawRule.(map[string]any)
		if xray.IsInternalProbeRule(rule) {
			if rule["user"] != nil {
				t.Fatalf("internal probe rule must never be copied per-user: %#v", rule)
			}
			foundProbe = true
		}
	}
	if !foundProbe {
		t.Fatal("internal WireGuard probe rule was dropped from speed-limit overlay")
	}
}

func TestCanonicalRuntimeInboundTagSkipsInternalProbeInbound(t *testing.T) {
	if got := canonicalRuntimeInboundTag(xray.WireGuardProbeInboundTag("wg-main")); got != "" {
		t.Fatalf("expected empty tag for internal probe inbound, got %q", got)
	}
}

func TestRuntimeTopologyDeltaAddsWireGuardProbeRuleOnHotOutboundAdd(t *testing.T) {
	baseRaw := `{
		"inbounds": [{"tag": "vless-in", "protocol": "vless", "port": 443, "settings": {"clients": []}}],
		"outbounds": [{"tag": "direct", "protocol": "freedom"}],
		"routing": {"rules": [{"type": "field", "inboundTag": ["vless-in"], "outboundTag": "direct"}]}
	}`
	nextRaw := `{
		"inbounds": [{"tag": "vless-in", "protocol": "vless", "port": 443, "settings": {"clients": []}}],
		"outbounds": [
			{"tag": "direct", "protocol": "freedom"},
			{"tag": "wg-eu", "protocol": "wireguard", "settings": {"secretKey": "` + nodeTestWGKeyA + `", "peers": [{"publicKey": "` + nodeTestWGPub + `", "endpoint": "1.1.1.1:2408"}]}}
		],
		"routing": {"rules": [{"type": "field", "inboundTag": ["vless-in"], "outboundTag": "direct"}]}
	}`
	settings := appconfig.Settings{XrayAPIHost: "127.0.0.1", XrayAPIPort: 62051}
	cachedCfg, err := xray.NewConfig(baseRaw, "127.0.0.1", settings)
	if err != nil {
		t.Fatal(err)
	}
	cachedCfg.ApplyLiveOutboundProbeRules()
	incomingCfg, err := xray.NewConfig(nextRaw, "127.0.0.1", settings)
	if err != nil {
		t.Fatal(err)
	}
	incomingCfg.ApplyLiveOutboundProbeRules()

	delta, ok := runtimeTopologyDeltaFor(cachedCfg.Document(), incomingCfg.Document())
	if !ok {
		t.Fatal("adding a WireGuard outbound must apply through hot topology delta")
	}
	if len(delta.addOutbounds) != 1 || delta.addOutbounds[0]["tag"] != "wg-eu" {
		t.Fatalf("unexpected added outbounds: %#v", delta.addOutbounds)
	}
	if delta.routing == nil {
		t.Fatal("routing delta must be applied so the new WireGuard outbound receives its live probe rule")
	}
	if !xray.ConfigHasProbeRule(map[string]any{"routing": delta.routing}, "wg-eu") {
		t.Fatalf("routing delta did not include probe rule for wg-eu: %#v", delta.routing)
	}
}

func TestServerTestOutboundRefusesUnsafeWireGuardCollision(t *testing.T) {
	liveRaw := `{
		"inbounds": [],
		"outbounds": [
			{"tag": "direct", "protocol": "freedom"},
			{
				"tag": "wg-main",
				"protocol": "wireguard",
				"settings": {
					"secretKey": "` + nodeTestWGKeyA + `",
					"mtu": 1280,
					"peers": [{"publicKey": "` + nodeTestWGPub + `", "endpoint": "162.159.192.1:2408"}]
				}
			}
		],
		"routing": {"rules": []}
	}`
	liveCfg, err := xray.NewConfig(liveRaw, "127.0.0.1", appconfig.Settings{XrayAPIHost: "127.0.0.1", XrayAPIPort: 62051})
	if err != nil {
		t.Fatal(err)
	}
	liveCfg.ApplyLiveOutboundProbeRules()

	prevRunning := serverCoreRunning
	serverCoreRunning = func(*Server) bool { return true }
	t.Cleanup(func() { serverCoreRunning = prevRunning })

	apiCalls := 0
	prevFactory := liveOutboundProbeAPIFactory
	liveOutboundProbeAPIFactory = func(int) (xray.LiveInboundAPI, error) {
		apiCalls++
		return nil, context.DeadlineExceeded
	}
	t.Cleanup(func() { liveOutboundProbeAPIFactory = prevFactory })

	server := &Server{
		core:       &xray.Core{},
		lastConfig: liveCfg,
	}

	// 1. Modified WireGuard outbound sharing live key must be rejected safely without starting a second Xray.
	modified := []map[string]any{{
		"tag":      "wg-main",
		"protocol": "wireguard",
		"settings": map[string]any{
			"secretKey": nodeTestWGKeyA,
			"mtu":       1420,
			"peers":     []any{map[string]any{"publicKey": nodeTestWGPub, "endpoint": "162.159.192.1:2408"}},
		},
	}}
	res := server.testOutbound(context.Background(), "wg-main", "wireguard", modified, "https://www.google.com/generate_204", "latency")
	if res.Success || !strings.Contains(res.Error, "Save and apply") {
		t.Fatalf("expected collision refusal for modified live WireGuard outbound, got %+v", res)
	}
	if apiCalls != 0 {
		t.Fatalf("live probe API must not be invoked when config differs, got %d calls", apiCalls)
	}

	// 2. Identical live WireGuard outbound routes through the live probe API (and fails closed if API is unreachable, never spawning a duplicate Xray).
	matching := []map[string]any{{
		"tag":      "wg-main",
		"protocol": "wireguard",
		"settings": map[string]any{
			"secretKey": nodeTestWGKeyA,
			"mtu":       1280,
			"peers":     []any{map[string]any{"publicKey": nodeTestWGPub, "endpoint": "162.159.192.1:2408"}},
		},
	}}
	res = server.testOutbound(context.Background(), "wg-main", "wireguard", matching, "https://www.google.com/generate_204", "latency")
	if res.Success || !strings.Contains(res.Error, "running Xray API") || apiCalls != 1 {
		t.Fatalf("expected matching live WireGuard to attempt live API probe and fail closed, got res=%+v apiCalls=%d", res, apiCalls)
	}

	// 3. Disallowed SSRF URL is rejected cleanly.
	serverCoreRunning = func(*Server) bool { return false }
	res = server.testOutbound(context.Background(), "wg-main", "wireguard", matching, "http://127.0.0.1:8080/", "latency")
	if res.Success || !strings.Contains(res.Error, "private, loopback, or reserved") {
		t.Fatalf("expected SSRF URL rejection, got %+v", res)
	}
}
