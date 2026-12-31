package xray

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	appconfig "github.com/norapanel/nora-node/internal/config"
	statscommand "github.com/xtls/xray-core/app/stats/command"
)

const (
	testWGSecretKeyA = "iJ2cBkrSGqRwIfYIDIxk7hr5RXfdR93MfJUL7yqkkH8="
	testWGSecretKeyB = "yKNLEZptPjtokXP4OFYjhMG28rdTvJguduKABhGf4Hc="
	testWGPubKey     = "DGSYIcEKAUkA7HhzGSjxLZuV67BR3LeyU0BMLJzNVHQ="
)

func TestApplyLiveOutboundProbeRulesInjectsRulesForWireGuardAndChains(t *testing.T) {
	spoofInboundTag := WireGuardProbeInboundTag("wg-main")
	raw := `{
		"inbounds": [
			{"tag": "vless-in", "protocol": "vless", "port": 443},
			{"tag": "` + spoofInboundTag + `", "protocol": "socks", "port": 1080}
		],
		"outbounds": [
			{"tag": "direct", "protocol": "freedom"},
			{"tag": "wg-main", "protocol": "wireguard", "settings": {"secretKey": "` + testWGSecretKeyA + `", "peers": [{"publicKey": "` + testWGPubKey + `", "endpoint": "1.1.1.1:2408"}]}},
			{"tag": "vless-over-wg", "protocol": "vless", "streamSettings": {"sockopt": {"dialerProxy": "wg-main"}}, "settings": {}},
			{"tag": "blocked", "protocol": "blackhole"}
		],
		"routing": {
			"rules": [
				{"type": "field", "inboundTag": ["` + spoofInboundTag + `"], "outboundTag": "direct"},
				{"type": "field", "network": "tcp,udp", "outboundTag": "direct"}
			]
		}
	}`

	cfg, err := NewConfig(raw, "127.0.0.1", appconfig.Settings{XrayAPIHost: "127.0.0.1", XrayAPIPort: 62051})
	if err != nil {
		t.Fatalf("NewConfig failed: %v", err)
	}
	cfg.ApplyLiveOutboundProbeRules()
	doc := cfg.Document()

	inbounds := doc["inbounds"].([]any)
	for _, rawIn := range inbounds {
		in := rawIn.(map[string]any)
		if IsInternalProbeInboundTag(stringFromMap(in, "tag")) {
			t.Fatalf("spoofed probe inbound was not stripped: %#v", in)
		}
	}

	rules := doc["routing"].(map[string]any)["rules"].([]any)
	// Expected order: [0] API_INBOUND, [1] probe(wg-main), [2] probe(vless-over-wg), [3] user catch-all
	if len(rules) != 4 {
		t.Fatalf("len(rules) = %d, want 4: %#v", len(rules), rules)
	}
	if rules[0].(map[string]any)["outboundTag"] != "API" {
		t.Fatalf("rule 0 must remain API, got %#v", rules[0])
	}
	if rules[1].(map[string]any)["outboundTag"] != "wg-main" || rules[1].(map[string]any)["ruleTag"] != WireGuardProbeRuleTag("wg-main") {
		t.Fatalf("rule 1 must probe wg-main before catch-all, got %#v", rules[1])
	}
	if rules[2].(map[string]any)["outboundTag"] != "vless-over-wg" || rules[2].(map[string]any)["ruleTag"] != WireGuardProbeRuleTag("vless-over-wg") {
		t.Fatalf("rule 2 must probe vless-over-wg before catch-all, got %#v", rules[2])
	}
	if rules[3].(map[string]any)["outboundTag"] != "direct" {
		t.Fatalf("rule 3 must remain user catch-all rule, got %#v", rules[3])
	}
	if !ConfigHasProbeRule(doc, "wg-main") || !ConfigHasProbeRule(doc, "vless-over-wg") {
		t.Fatal("ConfigHasProbeRule must report true for WireGuard and chained outbound")
	}
	if ConfigHasProbeRule(doc, "direct") {
		t.Fatal("ConfigHasProbeRule must report false for non-WireGuard outbound")
	}
}

func TestPlanWireGuardOutboundTestScenarios(t *testing.T) {
	liveRaw := `{
		"inbounds": [],
		"outbounds": [
			{"tag": "direct", "protocol": "freedom"},
			{
				"tag": "wg-main",
				"protocol": "wireguard",
				"settings": {
					"secretKey": "` + testWGSecretKeyA + `",
					"mtu": 1280,
					"address": ["172.16.0.2/32"],
					"peers": [{"publicKey": "` + testWGPubKey + `", "endpoint": "162.159.192.1:2408", "allowedIPs": ["0.0.0.0/0"]}]
				}
			},
			{
				"tag": "vless-via-wg",
				"protocol": "vless",
				"streamSettings": {"sockopt": {"dialerProxy": "wg-main"}},
				"settings": {"address": "example.com", "port": 443}
			}
		],
		"routing": {"rules": []}
	}`
	liveCfg, err := NewConfig(liveRaw, "127.0.0.1", appconfig.Settings{XrayAPIHost: "127.0.0.1", XrayAPIPort: 62051})
	if err != nil {
		t.Fatal(err)
	}
	liveCfg.ApplyLiveOutboundProbeRules()
	liveDoc := liveCfg.Document()

	t.Run("exact live WireGuard matches with formatting normalization", func(t *testing.T) {
		requested := []map[string]any{{
			"tag":      "wg-main",
			"protocol": "wireguard",
			"settings": map[string]any{
				"secretKey":   "PrivateKey = " + testWGSecretKeyA + " ",
				"mtu":         1280,
				"noKernelTun": false,
				"workers":     0,
				"address":     []any{"172.16.0.2/32"},
				"peers": []any{map[string]any{
					"publicKey":    "PublicKey = " + testWGPubKey,
					"preSharedKey": "",
					"endpoint":     " 162.159.192.1:2408 ",
					"allowedIPs":   []any{"0.0.0.0/0"},
					"keepAlive":    0,
				}},
			},
		}}
		plan, err := PlanWireGuardOutboundTest("wg-main", requested, liveDoc, true)
		if err != nil {
			t.Fatal(err)
		}
		if !plan.UsesWireGuard || plan.LiveProbeTag != "wg-main" || !plan.KeyCollision {
			t.Fatalf("unexpected plan: %+v", plan)
		}
	})

	t.Run("renamed WireGuard with identical tunnel settings reuses live tag", func(t *testing.T) {
		requested := []map[string]any{{
			"tag":      "wg-renamed",
			"protocol": "wireguard",
			"settings": map[string]any{
				"secretKey": testWGSecretKeyA,
				"mtu":       1280,
				"address":   []any{"172.16.0.2/32"},
				"peers":     []any{map[string]any{"publicKey": testWGPubKey, "endpoint": "162.159.192.1:2408", "allowedIPs": []any{"0.0.0.0/0"}}},
			},
		}}
		plan, err := PlanWireGuardOutboundTest("wg-renamed", requested, liveDoc, true)
		if err != nil {
			t.Fatal(err)
		}
		if plan.LiveProbeTag != "wg-main" || !plan.KeyCollision {
			t.Fatalf("expected live tag reuse for identical renamed WG, got %+v", plan)
		}
	})

	t.Run("modified WireGuard with active key refuses unsafe duplicate session", func(t *testing.T) {
		requested := []map[string]any{{
			"tag":      "wg-main",
			"protocol": "wireguard",
			"settings": map[string]any{
				"secretKey": testWGSecretKeyA,
				"mtu":       1420, // changed from 1280
				"address":   []any{"172.16.0.2/32"},
				"peers":     []any{map[string]any{"publicKey": testWGPubKey, "endpoint": "162.159.192.1:2408", "allowedIPs": []any{"0.0.0.0/0"}}},
			},
		}}
		plan, err := PlanWireGuardOutboundTest("wg-main", requested, liveDoc, true)
		if err != nil {
			t.Fatal(err)
		}
		if !plan.UsesWireGuard || plan.LiveProbeTag != "" || !plan.KeyCollision {
			t.Fatalf("expected key collision without live probe, got %+v", plan)
		}
	})

	t.Run("outbound chained via legacy proxySettings matches live dialerProxy chain", func(t *testing.T) {
		requested := []map[string]any{
			{
				"tag":           "vless-via-wg",
				"protocol":      "vless",
				"proxySettings": map[string]any{"tag": "wg-main"},
				"settings":      map[string]any{"address": "example.com", "port": 443},
			},
			{
				"tag":      "wg-main",
				"protocol": "wireguard",
				"settings": map[string]any{
					"secretKey": testWGSecretKeyA,
					"mtu":       1280,
					"address":   []any{"172.16.0.2/32"},
					"peers":     []any{map[string]any{"publicKey": testWGPubKey, "endpoint": "162.159.192.1:2408", "allowedIPs": []any{"0.0.0.0/0"}}},
				},
			},
		}
		plan, err := PlanWireGuardOutboundTest("vless-via-wg", requested, liveDoc, true)
		if err != nil {
			t.Fatal(err)
		}
		if !plan.UsesWireGuard || plan.LiveProbeTag != "vless-via-wg" {
			t.Fatalf("expected chained live probe, got %+v", plan)
		}
	})

	t.Run("distinct unsaved WireGuard key has no collision", func(t *testing.T) {
		requested := []map[string]any{{
			"tag":      "wg-draft",
			"protocol": "wireguard",
			"settings": map[string]any{
				"secretKey": testWGSecretKeyB,
				"peers":     []any{map[string]any{"publicKey": testWGPubKey, "endpoint": "162.159.192.1:2408"}},
			},
		}}
		plan, err := PlanWireGuardOutboundTest("wg-draft", requested, liveDoc, true)
		if err != nil {
			t.Fatal(err)
		}
		if !plan.UsesWireGuard || plan.LiveProbeTag != "" || plan.KeyCollision || len(plan.KeyHashes) != 1 {
			t.Fatalf("expected isolated safe plan, got %+v", plan)
		}
	})

	t.Run("live config with routing script prevents live probe", func(t *testing.T) {
		scriptedCfg, err := NewConfig(liveRaw, "127.0.0.1", appconfig.Settings{XrayAPIHost: "127.0.0.1", XrayAPIPort: 62051})
		if err != nil {
			t.Fatal(err)
		}
		scriptedCfg.ApplyLiveOutboundProbeRules()
		scriptedCfg.Document()["routing"].(map[string]any)["script"] = "return 'direct'"
		requested := []map[string]any{{
			"tag":      "wg-main",
			"protocol": "wireguard",
			"settings": map[string]any{
				"secretKey": testWGSecretKeyA,
				"mtu":       1280,
				"address":   []any{"172.16.0.2/32"},
				"peers":     []any{map[string]any{"publicKey": testWGPubKey, "endpoint": "162.159.192.1:2408", "allowedIPs": []any{"0.0.0.0/0"}}},
			},
		}}
		plan, err := PlanWireGuardOutboundTest("wg-main", requested, scriptedCfg.Document(), true)
		if err != nil {
			t.Fatal(err)
		}
		if plan.LiveProbeTag != "" || !plan.KeyCollision || !plan.HasRoutingScript {
			t.Fatalf("expected scripted collision refusal, got %+v", plan)
		}
	})
}

func TestValidateOutboundTestURL(t *testing.T) {
	valid := []string{
		"https://www.google.com/generate_204",
		"http://cp.cloudflare.com/",
		"https://1.1.1.1/cdn-cgi/trace",
		"https://[2606:4700:4700::1111]/",
	}
	for _, raw := range valid {
		if err := ValidateOutboundTestURL(raw); err != nil {
			t.Errorf("ValidateOutboundTestURL(%q) unexpected error: %v", raw, err)
		}
	}

	invalid := []string{
		"",
		"file:///etc/passwd",
		"ftp://example.com",
		"http://user:pass@example.com/generate_204",
		"http://localhost:8080/",
		"http://api.localhost/test",
		"http://service.local/",
		"http://metadata.internal/",
		"http://127.0.0.1:10085/",
		"http://169.254.169.254/latest/meta-data/",
		"http://10.0.0.1/",
		"http://172.16.0.5/",
		"http://192.168.1.1/",
		"http://100.64.0.1/",
		"http://0.0.0.0/",
		"http://[::1]:8080/",
		"http://[fe80::1]/",
		"http://[fc00::1]/",
		"http://[::ffff:127.0.0.1]/",
		"https://example.com:0/",
	}
	for _, raw := range invalid {
		if err := ValidateOutboundTestURL(raw); err == nil {
			t.Errorf("ValidateOutboundTestURL(%q) expected error, got nil", raw)
		}
	}
}

func TestAcquireKeyLocksSerializesSameKeyAndAllowsDistinctKeys(t *testing.T) {
	core := &Core{}

	releaseA, ok := core.acquireKeyLocks(context.Background(), []string{"wgkey:aaa", "wgkey:aaa"})
	if !ok {
		t.Fatal("failed to acquire initial key lock")
	}
	// Distinct key must not block.
	releaseB, ok := core.acquireKeyLocks(context.Background(), []string{"wgkey:bbb"})
	if !ok {
		t.Fatal("distinct key should not block")
	}
	releaseB()

	// Same key must block until released.
	shortCtx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	if _, ok := core.acquireKeyLocks(shortCtx, []string{"wgkey:aaa"}); ok {
		t.Fatal("same key lock should block while held")
	}

	releaseA()
	// After release, map must be clean (no memory leak) and re-acquisition must succeed.
	core.keyLocksMu.Lock()
	remaining := len(core.keyLocks)
	core.keyLocksMu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected 0 remaining keyLocks after release, got %d", remaining)
	}
	releaseA2, ok := core.acquireKeyLocks(context.Background(), []string{"wgkey:aaa"})
	if !ok {
		t.Fatal("expected re-acquisition after release to succeed")
	}
	releaseA2()
}

type fakeLiveSocksAPI struct {
	mu            sync.Mutex
	addCount      int
	delTags       []string
	lastInbound   map[string]any
	authVerified  atomic.Bool
	listener      net.Listener
	wg            sync.WaitGroup
}

func (f *fakeLiveSocksAPI) AddInbound(raw []byte) error {
	var inbound map[string]any
	if err := json.Unmarshal(raw, &inbound); err != nil {
		return err
	}
	port := int(inbound["port"].(float64))
	settings := inbound["settings"].(map[string]any)
	accounts := settings["accounts"].([]any)
	account := accounts[0].(map[string]any)
	wantUser := account["user"].(string)
	wantPass := account["pass"].(string)

	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return err
	}
	f.mu.Lock()
	f.addCount++
	f.lastInbound = inbound
	f.listener = ln
	f.mu.Unlock()

	f.wg.Add(1)
	go func() {
		defer f.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go f.handleSocksConn(conn, wantUser, wantPass)
		}
	}()
	return nil
}

func (f *fakeLiveSocksAPI) DelInbound(tag string) error {
	f.mu.Lock()
	f.delTags = append(f.delTags, tag)
	ln := f.listener
	f.listener = nil
	f.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
		f.wg.Wait()
	}
	return nil
}

func (f *fakeLiveSocksAPI) handleSocksConn(conn net.Conn, wantUser, wantPass string) {
	defer conn.Close()
	header := make([]byte, 2)
	if _, err := io.ReadFull(conn, header); err != nil || header[0] != 0x05 {
		return
	}
	methods := make([]byte, int(header[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	// Require username/password auth (method 0x02).
	hasAuth := false
	for _, m := range methods {
		if m == 0x02 {
			hasAuth = true
			break
		}
	}
	if !hasAuth {
		_, _ = conn.Write([]byte{0x05, 0xFF})
		return
	}
	_, _ = conn.Write([]byte{0x05, 0x02})

	authHead := make([]byte, 2)
	if _, err := io.ReadFull(conn, authHead); err != nil || authHead[0] != 0x01 {
		return
	}
	userBytes := make([]byte, int(authHead[1]))
	if _, err := io.ReadFull(conn, userBytes); err != nil {
		return
	}
	passLen := make([]byte, 1)
	if _, err := io.ReadFull(conn, passLen); err != nil {
		return
	}
	passBytes := make([]byte, int(passLen[0]))
	if _, err := io.ReadFull(conn, passBytes); err != nil {
		return
	}
	if string(userBytes) != wantUser || string(passBytes) != wantPass {
		_, _ = conn.Write([]byte{0x01, 0x01})
		return
	}
	f.authVerified.Store(true)
	_, _ = conn.Write([]byte{0x01, 0x00})

	reqHead := make([]byte, 4)
	if _, err := io.ReadFull(conn, reqHead); err != nil || reqHead[0] != 0x05 || reqHead[1] != 0x01 {
		return
	}
	var host string
	switch reqHead[3] {
	case 0x01:
		ip := make([]byte, 4)
		if _, err := io.ReadFull(conn, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(conn, l); err != nil {
			return
		}
		dom := make([]byte, int(l[0]))
		if _, err := io.ReadFull(conn, dom); err != nil {
			return
		}
		host = string(dom)
	case 0x04:
		ip := make([]byte, 16)
		if _, err := io.ReadFull(conn, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	default:
		return
	}
	portBytes := make([]byte, 2)
	if _, err := io.ReadFull(conn, portBytes); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBytes)
	target, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(int(port))), 3*time.Second)
	if err != nil {
		_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer target.Close()
	_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(target, conn)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(conn, target)
		done <- struct{}{}
	}()
	<-done
}

func TestLiveOutboundProbeEndToEndWithAuthAndNoRedirect(t *testing.T) {
	var redirectTargetHits atomic.Int32
	redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectTargetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer redirectTarget.Close()

	probeServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, redirectTarget.URL, http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer probeServer.Close()

	prevValidator := validateOutboundTestURLFunc
	validateOutboundTestURLFunc = func(string) error { return nil }
	t.Cleanup(func() { validateOutboundTestURLFunc = prevValidator })

	fakeAPI := &fakeLiveSocksAPI{}
	core := &Core{}

	result := core.TestLiveOutbound(context.Background(), fakeAPI, "wg-main", probeServer.URL+"/generate_204")
	if !result.Success || result.StatusCode != http.StatusNoContent || result.TestType != "latency" {
		t.Fatalf("unexpected live probe result: %+v", result)
	}
	if !fakeAPI.authVerified.Load() {
		t.Fatal("SOCKS5 password authentication was not verified")
	}
	fakeAPI.mu.Lock()
	inbound := fakeAPI.lastInbound
	delTags := append([]string(nil), fakeAPI.delTags...)
	fakeAPI.mu.Unlock()

	wantTag := WireGuardProbeInboundTag("wg-main")
	if inbound["tag"] != wantTag || inbound["listen"] != "127.0.0.1" {
		t.Fatalf("unexpected probe inbound metadata: %#v", inbound)
	}
	settings := inbound["settings"].(map[string]any)
	if settings["auth"] != "password" || settings["udp"] != false || int(settings["userLevel"].(float64)) != outboundProbeUserLevel {
		t.Fatalf("unexpected probe inbound security settings: %#v", settings)
	}
	accounts := settings["accounts"].([]any)
	user := accounts[0].(map[string]any)["user"].(string)
	pass := accounts[0].(map[string]any)["pass"].(string)
	if !strings.HasPrefix(user, OutboundProbeUserPrefix) || len(pass) < 32 {
		t.Fatalf("weak probe credentials: user=%q passLen=%d", user, len(pass))
	}
	if len(delTags) != 1 || delTags[0] != wantTag {
		t.Fatalf("expected ephemeral inbound cleanup for %q, got %v", wantTag, delTags)
	}

	// Verify redirects are NOT followed (prevents redirect-based SSRF).
	redirResult := core.TestLiveOutbound(context.Background(), fakeAPI, "wg-main", probeServer.URL+"/redirect")
	if !redirResult.Success || redirResult.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 without following redirect, got %+v", redirResult)
	}
	if redirectTargetHits.Load() != 0 {
		t.Fatalf("redirect target was contacted %d times; redirects must not be followed", redirectTargetHits.Load())
	}
}

func TestLiveOutboundProbeRejectsDisallowedURLWithoutTouchingAPI(t *testing.T) {
	fakeAPI := &fakeLiveSocksAPI{}
	core := &Core{}
	result := core.TestLiveOutbound(context.Background(), fakeAPI, "wg-main", "http://169.254.169.254/latest/meta-data/")
	if result.Success || !strings.Contains(result.Error, "private, loopback, or reserved") {
		t.Fatalf("expected SSRF rejection, got %+v", result)
	}
	if fakeAPI.addCount != 0 {
		t.Fatalf("AddInbound must not be called for invalid test URL, got %d", fakeAPI.addCount)
	}
}

func TestStatsExcludeInternalProbeInboundAndUser(t *testing.T) {
	probeTag := WireGuardProbeInboundTag("wg-main")
	inStats := inboundStatsFromCounters([]*statscommand.Stat{
		{Name: "inbound>>>" + probeTag + ">>>traffic>>>uplink", Value: 1024},
		{Name: "inbound>>>vless-in>>>traffic>>>uplink", Value: 2048},
	})
	if len(inStats) != 1 || inStats[0].Tag != "vless-in" || inStats[0].Up != 2048 {
		t.Fatalf("internal probe inbound leaked into inbound stats: %+v", inStats)
	}

	userStats := userStatsFromCounters([]*statscommand.Stat{
		{Name: "user>>>" + OutboundProbeUserPrefix + "abc>>>traffic>>>uplink", Value: 512},
		{Name: "user>>>1.alice>>>traffic>>>uplink", Value: 4096},
	})
	if len(userStats) != 1 || userStats[0].UID != "1" {
		t.Fatalf("internal probe user leaked into user stats: %+v", userStats)
	}
}

var _ = errors.New
