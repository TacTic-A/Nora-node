package xray

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/proxy"
)

const (
	OutboundProbeInboundPrefix = "__nora_wg_probe_"
	OutboundProbeRulePrefix    = "__nora_wg_probe_rule_"
	OutboundProbeUserPrefix    = "__nora_probe_user_"

	outboundProbeUserLevel     = 999999
	outboundProbeMaxBodyBytes  = 64 << 10
	outboundProbeHTTPTimeout   = 10 * time.Second
	outboundProbeReadyTimeout  = 2 * time.Second
	outboundProbeAddMaxRetries = 2
)

// LiveInboundAPI is the minimal Xray HandlerService surface needed to manage
// ephemeral loopback probe inbounds on the running Xray instance.
type LiveInboundAPI interface {
	AddInbound(inbound []byte) error
	DelInbound(tag string) error
}

// WireGuardProbeInboundTag returns the deterministic, collision-free internal
// inbound tag reserved for probing a live outbound tag through the running Xray.
func WireGuardProbeInboundTag(outboundTag string) string {
	return OutboundProbeInboundPrefix + probeTagDigest(outboundTag)
}

// WireGuardProbeRuleTag returns the deterministic ruleTag for the routing rule
// associated with probing outboundTag.
func WireGuardProbeRuleTag(outboundTag string) string {
	return OutboundProbeRulePrefix + probeTagDigest(outboundTag)
}

func probeTagDigest(outboundTag string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(outboundTag)))
	return hex.EncodeToString(sum[:12])
}

// IsInternalProbeInboundTag reports whether tag is reserved for internal
// ephemeral outbound probes.
func IsInternalProbeInboundTag(tag string) bool {
	return strings.HasPrefix(strings.TrimSpace(tag), OutboundProbeInboundPrefix)
}

// IsInternalProbeUser reports whether a user/email identifier belongs to an
// ephemeral outbound probe account.
func IsInternalProbeUser(name string) bool {
	return strings.HasPrefix(strings.TrimSpace(name), OutboundProbeUserPrefix)
}

// IsInternalProbeRule reports whether a routing rule is an internal probe rule
// injected by Nora-node.
func IsInternalProbeRule(rule map[string]any) bool {
	if rule == nil {
		return false
	}
	if ruleTag, _ := rule["ruleTag"].(string); strings.HasPrefix(strings.TrimSpace(ruleTag), OutboundProbeRulePrefix) {
		return true
	}
	switch inboundTags := rule["inboundTag"].(type) {
	case []any:
		for _, item := range inboundTags {
			if tag, _ := item.(string); IsInternalProbeInboundTag(tag) {
				return true
			}
		}
	case []string:
		for _, tag := range inboundTags {
			if IsInternalProbeInboundTag(tag) {
				return true
			}
		}
	case string:
		if IsInternalProbeInboundTag(inboundTags) {
			return true
		}
	}
	return false
}

// ApplyLiveOutboundProbeRules inserts high-priority routing rules right after
// the API_INBOUND rule for every live outbound that is WireGuard or chains
// through a WireGuard outbound. No inbound listens on those tags until a test
// is actively running.
func (c *Config) ApplyLiveOutboundProbeRules() {
	if c == nil || c.data == nil {
		return
	}
	c.filterProbeInboundsAndRoutes()

	outbounds := outboundsSliceFromDoc(c.data)
	probeTags := wireGuardDependentOutboundTags(outbounds)
	if len(probeTags) == 0 {
		return
	}

	probeRules := make([]any, 0, len(probeTags))
	for _, tag := range probeTags {
		probeRules = append(probeRules, map[string]any{
			"type":        "field",
			"inboundTag":  []any{WireGuardProbeInboundTag(tag)},
			"outboundTag": tag,
			"ruleTag":     WireGuardProbeRuleTag(tag),
		})
	}

	routing, _ := c.data["routing"].(map[string]any)
	if routing == nil {
		routing = map[string]any{}
	}
	rules, _ := routing["rules"].([]any)
	insertAt := 0
	if len(rules) > 0 {
		if first, ok := rules[0].(map[string]any); ok && isAPIInboundRule(first) {
			insertAt = 1
		}
	}
	updated := make([]any, 0, len(rules)+len(probeRules))
	updated = append(updated, rules[:insertAt]...)
	updated = append(updated, probeRules...)
	updated = append(updated, rules[insertAt:]...)
	routing["rules"] = updated
	c.data["routing"] = routing
}

func (c *Config) filterProbeInboundsAndRoutes() {
	inbounds, _ := c.data["inbounds"].([]any)
	if len(inbounds) > 0 {
		filtered := make([]any, 0, len(inbounds))
		for _, item := range inbounds {
			inbound, ok := item.(map[string]any)
			if ok {
				if tag, _ := inbound["tag"].(string); IsInternalProbeInboundTag(tag) {
					continue
				}
			}
			filtered = append(filtered, item)
		}
		c.data["inbounds"] = filtered
	}
	routing, _ := c.data["routing"].(map[string]any)
	if routing == nil {
		return
	}
	rules, _ := routing["rules"].([]any)
	if len(rules) == 0 {
		return
	}
	filteredRules := make([]any, 0, len(rules))
	for _, item := range rules {
		rule, ok := item.(map[string]any)
		if ok && IsInternalProbeRule(rule) {
			continue
		}
		filteredRules = append(filteredRules, item)
	}
	routing["rules"] = filteredRules
	c.data["routing"] = routing
}

func isAPIInboundRule(rule map[string]any) bool {
	if rule == nil {
		return false
	}
	if outTag, _ := rule["outboundTag"].(string); outTag == "API" {
		return true
	}
	if tags, ok := rule["inboundTag"].([]any); ok {
		for _, item := range tags {
			if tag, _ := item.(string); tag == "API_INBOUND" {
				return true
			}
		}
	}
	return false
}

// ConfigHasProbeRule reports whether doc contains the live routing rule for
// probing outboundTag and does not have a custom routing script overriding rules.
func ConfigHasProbeRule(doc map[string]any, outboundTag string) bool {
	if doc == nil || HasRoutingScript(doc) {
		return false
	}
	outboundTag = strings.TrimSpace(outboundTag)
	if outboundTag == "" {
		return false
	}
	wantInbound := WireGuardProbeInboundTag(outboundTag)
	wantRuleTag := WireGuardProbeRuleTag(outboundTag)
	routing, _ := doc["routing"].(map[string]any)
	rules, _ := routing["rules"].([]any)
	for _, item := range rules {
		rule, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if strings.TrimSpace(stringFromMap(rule, "outboundTag")) != outboundTag {
			continue
		}
		if strings.TrimSpace(stringFromMap(rule, "ruleTag")) == wantRuleTag {
			return true
		}
		if inboundTags, ok := rule["inboundTag"].([]any); ok {
			for _, candidate := range inboundTags {
				if strings.TrimSpace(fmt.Sprint(candidate)) == wantInbound {
					return true
				}
			}
		}
	}
	return false
}

// HasRoutingScript reports whether the Xray config enables a custom routing
// script, which bypasses static routing rules inside Xray's Router.
func HasRoutingScript(doc map[string]any) bool {
	if doc == nil {
		return false
	}
	routing, _ := doc["routing"].(map[string]any)
	if routing == nil {
		return false
	}
	return strings.TrimSpace(stringFromMap(routing, "script")) != ""
}

func outboundsSliceFromDoc(doc map[string]any) []map[string]any {
	if doc == nil {
		return nil
	}
	switch raw := doc["outbounds"].(type) {
	case []map[string]any:
		return raw
	case []any:
		out := make([]map[string]any, 0, len(raw))
		for _, item := range raw {
			if m, ok := item.(map[string]any); ok && m != nil {
				out = append(out, m)
			}
		}
		return out
	default:
		return nil
	}
}

func outboundNextHopTag(outbound map[string]any) string {
	if outbound == nil {
		return ""
	}
	if proxySettings, ok := outbound["proxySettings"].(map[string]any); ok {
		if tag := strings.TrimSpace(stringFromMap(proxySettings, "tag")); tag != "" {
			return tag
		}
	}
	if streamSettings, ok := outbound["streamSettings"].(map[string]any); ok {
		if sockopt, ok := streamSettings["sockopt"].(map[string]any); ok {
			if tag := strings.TrimSpace(stringFromMap(sockopt, "dialerProxy")); tag != "" {
				return tag
			}
		}
	}
	return ""
}

func isWireGuardOutbound(outbound map[string]any) bool {
	if outbound == nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(stringFromMap(outbound, "protocol")), "wireguard")
}

func wireGuardDependentOutboundTags(outbounds []map[string]any) []string {
	byTag := make(map[string]map[string]any, len(outbounds))
	order := make([]string, 0, len(outbounds))
	for _, outbound := range outbounds {
		tag := strings.TrimSpace(stringFromMap(outbound, "tag"))
		if tag == "" || strings.EqualFold(tag, "API") {
			continue
		}
		if _, dup := byTag[tag]; dup {
			continue
		}
		byTag[tag] = outbound
		order = append(order, tag)
	}
	tags := make([]string, 0)
	for _, tag := range order {
		outbound := byTag[tag]
		if strings.EqualFold(strings.TrimSpace(stringFromMap(outbound, "protocol")), "blackhole") {
			continue
		}
		if outboundChainUsesWireGuard(tag, byTag) {
			tags = append(tags, tag)
		}
	}
	return tags
}

func outboundChainUsesWireGuard(startTag string, byTag map[string]map[string]any) bool {
	seen := make(map[string]struct{}, 4)
	for tag := strings.TrimSpace(startTag); tag != ""; {
		if _, ok := seen[tag]; ok {
			return false
		}
		seen[tag] = struct{}{}
		outbound, ok := byTag[tag]
		if !ok {
			return false
		}
		if isWireGuardOutbound(outbound) {
			return true
		}
		tag = outboundNextHopTag(outbound)
	}
	return false
}

// cleanWireGuardKey normalizes a WireGuard key string (stripping optional
// "PrivateKey ="/"PublicKey =" labels, whitespace, and base64 padding
// differences) so identical keys hash identically without exposing key bytes.
func cleanWireGuardKey(raw string) string {
	cleaned := strings.TrimSpace(raw)
	if cleaned == "" {
		return ""
	}
	if idx := strings.Index(cleaned, "="); idx > 0 {
		prefix := strings.ToLower(strings.TrimSpace(cleaned[:idx]))
		if prefix == "privatekey" || prefix == "secretkey" || prefix == "publickey" || prefix == "presharedkey" {
			cleaned = strings.TrimSpace(cleaned[idx+1:])
		}
	}
	cleaned = strings.Join(strings.Fields(cleaned), "")
	if cleaned == "" {
		return ""
	}
	if decoded, err := decodeWireGuardKeyBytes(cleaned); err == nil && len(decoded) == 32 {
		return base64.StdEncoding.EncodeToString(decoded)
	}
	return cleaned
}

func decodeWireGuardKeyBytes(encoded string) ([]byte, error) {
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if decoded, err := enc.DecodeString(encoded); err == nil && len(decoded) == 32 {
			return decoded, nil
		}
	}
	return nil, errors.New("not a 32-byte base64 key")
}

func wireGuardSecretKeyHash(outbound map[string]any) string {
	if !isWireGuardOutbound(outbound) {
		return ""
	}
	settings, _ := outbound["settings"].(map[string]any)
	key := cleanWireGuardKey(stringFromMap(settings, "secretKey"))
	if key == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

// WireGuardKeyHashesInOutbounds returns the sorted unique SHA-256 hashes of
// every WireGuard secretKey present in outbounds.
func WireGuardKeyHashesInOutbounds(outbounds []map[string]any) []string {
	seen := make(map[string]struct{}, len(outbounds))
	hashes := make([]string, 0, len(outbounds))
	for _, outbound := range outbounds {
		if h := wireGuardSecretKeyHash(outbound); h != "" {
			if _, ok := seen[h]; !ok {
				seen[h] = struct{}{}
				hashes = append(hashes, h)
			}
		}
	}
	sort.Strings(hashes)
	return hashes
}

// LiveWireGuardPlan describes how a latency test involving WireGuard should run
// relative to the live running Xray instance.
type LiveWireGuardPlan struct {
	UsesWireGuard    bool
	LiveProbeTag     string
	KeyCollision     bool
	HasRoutingScript bool
	KeyHashes        []string
}

// PlanWireGuardOutboundTest determines whether testing targetTag (with chain
// selected from allOutbounds) should route through the live Xray instance,
// refuse due to a WireGuard private-key collision with modified settings, or
// safely run in an isolated temporary Xray process serialized by WireGuard key.
func PlanWireGuardOutboundTest(targetTag string, allOutbounds []map[string]any, liveDoc map[string]any, liveRunning bool) (LiveWireGuardPlan, error) {
	selected, err := selectOutboundTestOutbounds(targetTag, allOutbounds)
	if err != nil {
		return LiveWireGuardPlan{}, err
	}
	usesWG := false
	for _, item := range selected {
		if isWireGuardOutbound(item) {
			usesWG = true
			break
		}
	}
	keyHashes := WireGuardKeyHashesInOutbounds(selected)
	plan := LiveWireGuardPlan{
		UsesWireGuard: usesWG,
		KeyHashes:     keyHashes,
	}
	if !usesWG {
		return plan, nil
	}
	if !liveRunning || liveDoc == nil {
		return plan, nil
	}

	plan.HasRoutingScript = HasRoutingScript(liveDoc)
	liveOutbounds := outboundsSliceFromDoc(liveDoc)
	liveKeySet := make(map[string]struct{}, len(liveOutbounds))
	for _, ob := range liveOutbounds {
		if h := wireGuardSecretKeyHash(ob); h != "" {
			liveKeySet[h] = struct{}{}
		}
	}
	for _, h := range keyHashes {
		if _, exists := liveKeySet[h]; exists {
			plan.KeyCollision = true
			break
		}
	}

	requestedChain := canonicalOutboundChain(selected)
	// First check exact tag match in the live config.
	if liveChain, err := selectOutboundTestOutbounds(targetTag, liveOutbounds); err == nil {
		if reflect.DeepEqual(requestedChain, canonicalOutboundChain(liveChain)) && ConfigHasProbeRule(liveDoc, targetTag) {
			plan.LiveProbeTag = strings.TrimSpace(targetTag)
			return plan, nil
		}
	}

	// If the outbound was renamed (or duplicated with identical tunnel settings)
	// while still referencing an active live WireGuard key, safely reuse the
	// matching live outbound for probing rather than spawning a second session.
	if plan.KeyCollision {
		for _, candidate := range liveOutbounds {
			candidateTag := strings.TrimSpace(stringFromMap(candidate, "tag"))
			if candidateTag == "" || !ConfigHasProbeRule(liveDoc, candidateTag) {
				continue
			}
			liveChain, err := selectOutboundTestOutbounds(candidateTag, liveOutbounds)
			if err != nil {
				continue
			}
			if reflect.DeepEqual(requestedChain, canonicalOutboundChain(liveChain)) {
				plan.LiveProbeTag = candidateTag
				return plan, nil
			}
		}
	}

	return plan, nil
}

func canonicalOutboundChain(chain []map[string]any) []map[string]any {
	out := make([]map[string]any, 0, len(chain))
	for _, item := range chain {
		out = append(out, canonicalizeOutboundForCompare(item))
	}
	return out
}

func canonicalizeOutboundForCompare(outbound map[string]any) map[string]any {
	if outbound == nil {
		return nil
	}
	raw, err := json.Marshal(outbound)
	if err != nil {
		return outbound
	}
	var cloned map[string]any
	if err := json.Unmarshal(raw, &cloned); err != nil {
		return outbound
	}
	delete(cloned, "tag")
	if protocol, ok := cloned["protocol"].(string); ok {
		cloned["protocol"] = strings.ToLower(strings.TrimSpace(protocol))
	}
	if sendThrough, ok := cloned["sendThrough"].(string); ok && strings.TrimSpace(sendThrough) == "" {
		delete(cloned, "sendThrough")
	}

	// Normalize chaining link (legacy proxySettings.tag vs modern
	// streamSettings.sockopt.dialerProxy) into a single canonical boolean marker;
	// the actual next-hop outbound is compared in the next chain element.
	hasNextHop := false
	if proxySettings, ok := cloned["proxySettings"].(map[string]any); ok {
		if strings.TrimSpace(stringFromMap(proxySettings, "tag")) != "" {
			hasNextHop = true
			delete(proxySettings, "tag")
		}
		if len(proxySettings) == 0 {
			delete(cloned, "proxySettings")
		}
	}
	if streamSettings, ok := cloned["streamSettings"].(map[string]any); ok {
		if sockopt, ok := streamSettings["sockopt"].(map[string]any); ok {
			if strings.TrimSpace(stringFromMap(sockopt, "dialerProxy")) != "" {
				hasNextHop = true
				delete(sockopt, "dialerProxy")
			}
			if len(sockopt) == 0 {
				delete(streamSettings, "sockopt")
			}
		}
		if len(streamSettings) == 0 {
			delete(cloned, "streamSettings")
		}
	}
	if hasNextHop {
		cloned["__chained"] = true
	}

	if cloned["protocol"] == "wireguard" {
		if settings, ok := cloned["settings"].(map[string]any); ok {
			canonicalizeWireGuardSettings(settings)
		}
	}
	return cloned
}

func canonicalizeWireGuardSettings(settings map[string]any) {
	if secretKey, ok := settings["secretKey"].(string); ok {
		settings["secretKey"] = cleanWireGuardKey(secretKey)
	}
	if v, ok := settings["noKernelTun"].(bool); ok && !v {
		delete(settings, "noKernelTun")
	}
	if v, ok := settings["workers"].(float64); ok && v == 0 {
		delete(settings, "workers")
	}
	if v, ok := settings["domainStrategy"].(string); ok && strings.TrimSpace(v) == "" {
		delete(settings, "domainStrategy")
	}
	if v, ok := settings["reserved"].([]any); ok && len(v) == 0 {
		delete(settings, "reserved")
	}
	if v, ok := settings["remoteDNS"].([]any); ok && len(v) == 0 {
		delete(settings, "remoteDNS")
	}
	if peers, ok := settings["peers"].([]any); ok {
		for _, item := range peers {
			peer, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if pub, ok := peer["publicKey"].(string); ok {
				peer["publicKey"] = cleanWireGuardKey(pub)
			}
			if psk, ok := peer["preSharedKey"].(string); ok {
				cleaned := cleanWireGuardKey(psk)
				if cleaned == "" {
					delete(peer, "preSharedKey")
				} else {
					peer["preSharedKey"] = cleaned
				}
			}
			if ep, ok := peer["endpoint"].(string); ok {
				peer["endpoint"] = strings.TrimSpace(ep)
			}
			if ka, ok := peer["keepAlive"].(float64); ok && ka == 0 {
				delete(peer, "keepAlive")
			}
		}
	}
}

// ValidateOutboundTestURL ensures an outbound latency test URL is a safe
// http(s) URL that does not target loopback, link-local/metadata, private, or
// reserved IP literals or localhost domains. Domain names are intentionally
// not resolved locally because proxied/WireGuard tests resolve DNS inside the
// tunnel (vital on censored networks with local DNS poisoning).
func ValidateOutboundTestURL(raw string) error {
	parsed, err := parseBasicHTTPTestURL(raw)
	if err != nil {
		return err
	}
	host := strings.TrimSpace(parsed.Hostname())
	lowerHost := strings.TrimSuffix(strings.ToLower(host), ".")
	if lowerHost == "localhost" ||
		strings.HasSuffix(lowerHost, ".localhost") ||
		strings.HasSuffix(lowerHost, ".local") ||
		strings.HasSuffix(lowerHost, ".internal") {
		return errors.New("test URL cannot target local or internal hosts")
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if isDisallowedTestAddr(addr) {
			return errors.New("test URL cannot target private, loopback, or reserved IP addresses")
		}
	}
	return nil
}

// validateRouteTestURL validates scheme, credentials, host, and port for the
// route tester while still allowing private IP literals so admins can test
// routing rules such as geoip:private -> BLOCK.
func validateRouteTestURL(raw string) error {
	_, err := parseBasicHTTPTestURL(raw)
	return err
}

func parseBasicHTTPTestURL(raw string) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("test URL is required")
	}
	parsed, err := url.ParseRequestURI(trimmed)
	if err != nil || parsed == nil {
		return nil, errors.New("test URL must be a valid HTTP or HTTPS URL")
	}
	scheme := strings.ToLower(strings.TrimSpace(parsed.Scheme))
	if scheme != "http" && scheme != "https" {
		return nil, errors.New("test URL must use http or https")
	}
	if parsed.User != nil {
		return nil, errors.New("test URL must not contain credentials")
	}
	host := strings.TrimSpace(parsed.Hostname())
	if host == "" {
		return nil, errors.New("test URL must include a host")
	}
	if rawPort := parsed.Port(); rawPort != "" {
		port, err := strconv.ParseUint(rawPort, 10, 16)
		if err != nil || port == 0 {
			return nil, errors.New("test URL contains an invalid port")
		}
	}
	return parsed, nil
}

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

func isDisallowedTestAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	return addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() ||
		cgnatPrefix.Contains(addr)
}

func isDisallowedDirectDialAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	return addr.IsLoopback() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified()
}

func generateProbeCredentials() (string, string, error) {
	userBytes := make([]byte, 12)
	passBytes := make([]byte, 24)
	if _, err := rand.Read(userBytes); err != nil {
		return "", "", err
	}
	if _, err := rand.Read(passBytes); err != nil {
		return "", "", err
	}
	return OutboundProbeUserPrefix + hex.EncodeToString(userBytes), hex.EncodeToString(passBytes), nil
}

func buildProbeSocksInboundJSON(tag string, port int, username string, password string) ([]byte, error) {
	inbound := map[string]any{
		"tag":      tag,
		"listen":   "127.0.0.1",
		"port":     port,
		"protocol": "socks",
		"settings": map[string]any{
			"auth": "password",
			"accounts": []map[string]any{
				{
					"user": username,
					"pass": password,
				},
			},
			"udp":       false,
			"userLevel": outboundProbeUserLevel,
		},
	}
	return json.Marshal(inbound)
}

var validateOutboundTestURLFunc = ValidateOutboundTestURL

// TestLiveOutbound routes an HTTP latency probe through an already-running
// outbound inside the live Xray process using a short-lived authenticated
// loopback SOCKS5 inbound and the pre-wired probe routing rule. It never starts
// a second WireGuard session and always removes the ephemeral inbound on exit.
func (c *Core) TestLiveOutbound(ctx context.Context, api LiveInboundAPI, liveTag string, testURL string) OutboundTestResult {
	if ctx == nil {
		ctx = context.Background()
	}
	liveTag = strings.TrimSpace(liveTag)
	testURL = strings.TrimSpace(testURL)
	if testURL == "" {
		testURL = DefaultOutboundTestURL
	}
	if err := validateOutboundTestURLFunc(testURL); err != nil {
		return OutboundTestResult{Success: false, Error: err.Error(), TestType: "latency"}
	}
	if liveTag == "" || api == nil {
		return OutboundTestResult{Success: false, Error: "Live outbound probe is unavailable", TestType: "latency"}
	}

	releaseSlot, ok := c.acquireTestRuntime(ctx)
	if !ok {
		return OutboundTestResult{Success: false, Error: "Outbound test queue timed out", TestType: "latency"}
	}
	defer releaseSlot()

	probeTag := WireGuardProbeInboundTag(liveTag)
	releaseKey, ok := c.acquireKeyLocks(ctx, []string{"probe:" + probeTag})
	if !ok {
		return OutboundTestResult{Success: false, Error: "Outbound test queue timed out", TestType: "latency"}
	}
	defer releaseKey()

	username, password, err := generateProbeCredentials()
	if err != nil {
		return OutboundTestResult{Success: false, Error: "Failed to prepare outbound test credentials", TestType: "latency"}
	}

	var (
		port  int
		added bool
	)
	for attempt := 0; attempt <= outboundProbeAddMaxRetries; attempt++ {
		candidatePort, listener, portErr := findAvailablePort()
		if portErr != nil {
			return OutboundTestResult{Success: false, Error: "Failed to find available test port", TestType: "latency"}
		}
		_ = listener.Close()

		inboundJSON, marshalErr := buildProbeSocksInboundJSON(probeTag, candidatePort, username, password)
		if marshalErr != nil {
			return OutboundTestResult{Success: false, Error: "Failed to build live probe inbound", TestType: "latency"}
		}

		addErr := api.AddInbound(inboundJSON)
		if addErr != nil && IsExistingTagErr(addErr) {
			_ = api.DelInbound(probeTag)
			addErr = api.AddInbound(inboundJSON)
		}
		if addErr == nil {
			port = candidatePort
			added = true
			break
		}
		lowerErr := strings.ToLower(addErr.Error())
		if attempt < outboundProbeAddMaxRetries && (strings.Contains(lowerErr, "address already in use") || strings.Contains(lowerErr, "bind")) {
			continue
		}
		return OutboundTestResult{Success: false, Error: "Failed to attach live outbound probe", TestType: "latency"}
	}
	if !added {
		return OutboundTestResult{Success: false, Error: "Failed to attach live outbound probe", TestType: "latency"}
	}
	defer func() {
		_ = api.DelInbound(probeTag)
	}()

	if ready, errText := waitForPortContext(ctx, nil, port, outboundProbeReadyTimeout); !ready {
		return OutboundTestResult{Success: false, Error: errText, TestType: "latency"}
	}

	delay, statusCode, err := measureSocksDelayWithAuth(ctx, port, username, password, testURL)
	if err != nil {
		return OutboundTestResult{Success: false, Error: "Request failed", TestType: "latency"}
	}
	return OutboundTestResult{
		Success:    true,
		Delay:      delay,
		StatusCode: statusCode,
		TestType:   "latency",
	}
}

func measureDirectDelay(ctx context.Context, testURL string) (int64, int, error) {
	baseDialer := &net.Dialer{Timeout: 8 * time.Second}
	transport := &http.Transport{
		DialContext: func(dialCtx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupNetIP(dialCtx, "ip", host)
			if err != nil {
				return nil, err
			}
			var allowedIP netip.Addr
			for _, ip := range ips {
				if !isDisallowedDirectDialAddr(ip) {
					allowedIP = ip
					break
				}
			}
			if !allowedIP.IsValid() {
				return nil, errors.New("destination resolves to a disallowed local or reserved address")
			}
			return baseDialer.DialContext(dialCtx, network, net.JoinHostPort(allowedIP.String(), port))
		},
	}
	defer transport.CloseIdleConnections()
	client := newProbeHTTPClient(transport)
	return measureHTTPDelay(ctx, client, testURL)
}

func measureSocksDelayWithAuth(ctx context.Context, port int, username string, password string, testURL string) (int64, int, error) {
	var auth *proxy.Auth
	if username != "" || password != "" {
		auth = &proxy.Auth{User: username, Password: password}
	}
	dialer, err := proxy.SOCKS5("tcp", net.JoinHostPort("127.0.0.1", fmt.Sprint(port)), auth, proxy.Direct)
	if err != nil {
		return 0, 0, err
	}
	contextDialer, ok := dialer.(proxy.ContextDialer)
	if !ok {
		return 0, 0, errors.New("SOCKS5 dialer does not support contexts")
	}
	transport := &http.Transport{
		DialContext: contextDialer.DialContext,
	}
	defer transport.CloseIdleConnections()
	client := newProbeHTTPClient(transport)
	return measureHTTPDelay(ctx, client, testURL)
}

func newProbeHTTPClient(transport *http.Transport) *http.Client {
	return &http.Client{
		Timeout:   outboundProbeHTTPTimeout,
		Transport: transport,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func measureHTTPDelay(ctx context.Context, client *http.Client, testURL string) (int64, int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	warmupReq, err := http.NewRequestWithContext(ctx, http.MethodGet, testURL, nil)
	if err != nil {
		return 0, 0, err
	}
	warmup, err := client.Do(warmupReq)
	if err != nil {
		return 0, 0, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(warmup.Body, outboundProbeMaxBodyBytes))
	_ = warmup.Body.Close()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, testURL, nil)
	if err != nil {
		return 0, 0, err
	}
	start := time.Now()
	response, err := client.Do(req)
	if err != nil {
		return 0, 0, err
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, outboundProbeMaxBodyBytes))
	return time.Since(start).Milliseconds(), response.StatusCode, nil
}
