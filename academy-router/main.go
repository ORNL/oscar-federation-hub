package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"hash/fnv"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	defaultListenAddr         = ":8095"
	defaultConfigFile         = "/run/academy-router/pool.json"
	defaultInternalSecretFile = "/run/academy-router/internal-secret.txt"
	defaultCookieKeyFile      = "/run/academy-router/cookie-key.txt"
	defaultSocks5Addr         = "hub-tailscale:1055"

	stickyCookieName  = "OSCAR_ACADEMY_NODE"
	stickyCookieTTL   = 5 * time.Hour
	defaultPollEvery  = 5 * time.Second
	pollTimeout       = 2500 * time.Millisecond
	statusProbeBudget = 1500 * time.Millisecond
	statusCacheTTL    = 5 * time.Second
	burstCreditTTL    = 15 * time.Second
	maxJSONRespBytes  = 64 * 1024
)

var (
	nodeIDRe       = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	tunnelHostRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	upstreamHostRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)

	blockedUpstreamHosts = map[string]struct{}{
		"headscale":                {},
		"authentik-server":         {},
		"authentik-worker":         {},
		"authentik-postgres":       {},
		"hub-console":              {},
		"hub-tailscale":            {},
		"caddy":                    {},
		"academy-router":           {},
		"169.254.169.254":          {},
		"metadata.google.internal": {},
		"metadata.goog":            {},
		"fd00:ec2::254":            {},
	}
)

type poolConfigFile struct {
	Version int             `json:"version"`
	Slug    string          `json:"slug"`
	Nodes   []nodeConfigRaw `json:"nodes"`
}

type nodeConfigRaw struct {
	ID            string `json:"id"`
	DisplayName   string `json:"displayName"`
	Mode          string `json:"mode"`
	NodeName      string `json:"nodeName"`
	LocalUpstream string `json:"localUpstream"`
	SecretFile    string `json:"secretFile"`
}

type poolNode struct {
	ID            string
	DisplayName   string
	Mode          string
	NodeName      string
	LocalUpstream string
	TargetAddr    string
	SecretFile    string
	Secret        string
	Transport     *http.Transport
	ProbeClient   *http.Client
	Proxy         *httputil.ReverseProxy
}

type nodeSnapshot struct {
	Reachable             bool
	PoolAware             bool
	ActiveSessions        int
	EffectiveMaxSessions  int
	ConfiguredMaxSessions int
	WaitingCount          int
	Draining              bool
	DrainReason           string
	Version               string
	LastChecked           time.Time
}

type poolAPIResponse struct {
	ActiveSessions        *int   `json:"activeSessions"`
	EffectiveMaxSessions  *int   `json:"effectiveMaxSessions"`
	MaxSessions           *int   `json:"maxSessions"`
	ConfiguredMaxSessions *int   `json:"configuredMaxSessions"`
	WaitingCount          *int   `json:"waitingCount"`
	Draining              bool   `json:"draining"`
	DrainReason           string `json:"drainReason"`
	Version               string `json:"version"`
}

type userStatusResponse struct {
	State  string `json:"state"`
	Status string `json:"status"`
}

type cachedUserStatus struct {
	Active    bool
	ExpiresAt time.Time
}

type fileFingerprint struct {
	ModTime time.Time
	Size    int64
	Ino     uint64
}

type runtimeConfig struct {
	Slug           string
	InternalSecret string
	CookieKey      string
	Nodes          []*poolNode
	NodeByID       map[string]*poolNode
	WatchFiles     map[string]fileFingerprint
}

type routerOptions struct {
	ListenAddr         string
	ConfigFile         string
	InternalSecretFile string
	CookieKeyFile      string
	Socks5Addr         string
	PollInterval       time.Duration
	Now                func() time.Time
}

type academyRouter struct {
	opts routerOptions
	now  func() time.Time

	cfgMu sync.RWMutex
	cfg   *runtimeConfig

	snapMu sync.RWMutex
	snaps  map[string]nodeSnapshot

	burstMu sync.Mutex
	bursts  map[string]map[string]time.Time // nodeID -> userTag -> placedAt

	statusCacheMu sync.Mutex
	statusCache   map[string]cachedUserStatus // nodeID|userTag -> status

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

type proxyCtxKey struct{}

type proxyDecision struct {
	Node       *poolNode
	UserTag    string
	SetCookie  *http.Cookie
	SessionEnd bool
}

func newAcademyRouter(opts routerOptions) *academyRouter {
	if opts.ListenAddr == "" {
		opts.ListenAddr = defaultListenAddr
	}
	if opts.ConfigFile == "" {
		opts.ConfigFile = defaultConfigFile
	}
	if opts.InternalSecretFile == "" {
		opts.InternalSecretFile = defaultInternalSecretFile
	}
	if opts.CookieKeyFile == "" {
		opts.CookieKeyFile = defaultCookieKeyFile
	}
	if opts.Socks5Addr == "" {
		opts.Socks5Addr = defaultSocks5Addr
	}
	if opts.PollInterval <= 0 {
		opts.PollInterval = defaultPollEvery
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &academyRouter{
		opts:        opts,
		now:         nowFn,
		snaps:       make(map[string]nodeSnapshot),
		bursts:      make(map[string]map[string]time.Time),
		statusCache: make(map[string]cachedUserStatus),
		ctx:         ctx,
		cancel:      cancel,
	}
}

func (ar *academyRouter) Start() error {
	if err := ar.Reload(); err != nil {
		log.Printf("[academy-router] initial config load failed: %v", err)
	}
	ar.pollAll(ar.ctx)
	ar.wg.Add(1)
	go ar.backgroundLoop()
	return nil
}

func (ar *academyRouter) Stop() {
	ar.cancel()
	ar.wg.Wait()
}

func (ar *academyRouter) backgroundLoop() {
	defer ar.wg.Done()
	ticker := time.NewTicker(ar.opts.PollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ar.ctx.Done():
			return
		case <-ticker.C:
			if ar.watchedFilesChanged() {
				if err := ar.Reload(); err != nil {
					log.Printf("[academy-router] hot-reload rejected (keeping active config): %v", err)
				} else {
					log.Printf("[academy-router] hot-reloaded pool configuration")
				}
			}
			ar.pollAll(ar.ctx)
		}
	}
}

func (ar *academyRouter) watchedFilesChanged() bool {
	ar.cfgMu.RLock()
	cfg := ar.cfg
	ar.cfgMu.RUnlock()

	if cfg == nil {
		_, err := os.Stat(ar.opts.ConfigFile)
		return err == nil
	}
	for path, prev := range cfg.WatchFiles {
		st, err := os.Stat(path)
		if err != nil {
			return true
		}
		var ino uint64
		if sys, ok := st.Sys().(*syscall.Stat_t); ok {
			ino = sys.Ino
		}
		if !st.ModTime().Equal(prev.ModTime) || st.Size() != prev.Size || ino != prev.Ino {
			return true
		}
	}
	return false
}

func statFingerprint(path string) (fileFingerprint, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return fileFingerprint{}, err
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return fileFingerprint{}, fmt.Errorf("symlink not allowed: %s", filepath.Base(path))
	}
	if !st.Mode().IsRegular() {
		return fileFingerprint{}, fmt.Errorf("non-regular file: %s", filepath.Base(path))
	}
	var ino uint64
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		ino = sys.Ino
	}
	return fileFingerprint{ModTime: st.ModTime(), Size: st.Size(), Ino: ino}, nil
}

func readSecretFile(path string) (string, fileFingerprint, error) {
	fp, err := statFingerprint(path)
	if err != nil {
		return "", fileFingerprint{}, err
	}
	if fp.Size > 8192 {
		return "", fileFingerprint{}, fmt.Errorf("secret file too large: %s", filepath.Base(path))
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", fileFingerprint{}, err
	}
	val := strings.TrimSpace(string(raw))
	if val == "" || strings.ContainsAny(val, "\r\n") {
		return "", fileFingerprint{}, fmt.Errorf("invalid secret content in %s", filepath.Base(path))
	}
	return val, fp, nil
}

func validateNodeTarget(mode, nodeName, localUpstream string, selfPort int) (string, error) {
	switch mode {
	case "tunnel":
		n := strings.ToLower(strings.TrimSpace(nodeName))
		if !tunnelHostRe.MatchString(n) || strings.HasSuffix(n, "-") || n == "oscar-hub-gateway" || n == "hub-gateway" {
			return "", fmt.Errorf("invalid tunnel nodeName %q", nodeName)
		}
		return net.JoinHostPort(n+".oscar.internal", "18445"), nil

	case "local-upstream":
		u := strings.TrimSpace(localUpstream)
		if u == "" || strings.ContainsAny(u, " \t\r\n\"'`{};/?#@\\") {
			return "", fmt.Errorf("invalid localUpstream %q", localUpstream)
		}
		host, portStr, err := net.SplitHostPort(u)
		if err != nil {
			return "", fmt.Errorf("invalid localUpstream host:port %q", localUpstream)
		}
		if portStr == "" || strings.HasPrefix(portStr, "0") {
			return "", fmt.Errorf("invalid localUpstream port %q", portStr)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return "", fmt.Errorf("localUpstream port out of range: %q", portStr)
		}
		hostClean := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
		if hostClean == "" {
			return "", fmt.Errorf("empty localUpstream host")
		}
		if _, blocked := blockedUpstreamHosts[hostClean]; blocked {
			return "", fmt.Errorf("blocked localUpstream host %q", hostClean)
		}
		if ip := net.ParseIP(hostClean); ip != nil {
			if ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
				return "", fmt.Errorf("blocked localUpstream IP %q", hostClean)
			}
			if ip.IsLoopback() && (port == 2019 || (selfPort > 0 && port == selfPort)) {
				return "", fmt.Errorf("blocked localUpstream loopback port %d", port)
			}
			return net.JoinHostPort(ip.String(), portStr), nil
		}
		if hostClean == "localhost" && (port == 2019 || (selfPort > 0 && port == selfPort)) {
			return "", fmt.Errorf("blocked localhost port %d", port)
		}
		if !upstreamHostRe.MatchString(hostClean) || strings.Contains(hostClean, "..") {
			return "", fmt.Errorf("invalid localUpstream hostname %q", hostClean)
		}
		return net.JoinHostPort(hostClean, portStr), nil

	default:
		return "", fmt.Errorf("unsupported node mode %q", mode)
	}
}

func parseListenPort(addr string) int {
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return 0
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 1 || p > 65535 {
		return 0
	}
	return p
}

func (ar *academyRouter) Reload() error {
	watch := make(map[string]fileFingerprint)

	cfgFP, err := statFingerprint(ar.opts.ConfigFile)
	if err != nil {
		return fmt.Errorf("stat config: %w", err)
	}
	watch[ar.opts.ConfigFile] = cfgFP
	rawCfg, err := os.ReadFile(ar.opts.ConfigFile)
	if err != nil {
		return fmt.Errorf("read config: %w", err)
	}

	var parsed poolConfigFile
	if err := json.Unmarshal(rawCfg, &parsed); err != nil {
		return fmt.Errorf("parse config JSON: %w", err)
	}
	if len(parsed.Nodes) == 0 {
		return errors.New("pool.json contains zero nodes")
	}

	internalSecret, isFP, err := readSecretFile(ar.opts.InternalSecretFile)
	if err != nil {
		return fmt.Errorf("read internal secret: %w", err)
	}
	watch[ar.opts.InternalSecretFile] = isFP

	cookieKey, ckFP, err := readSecretFile(ar.opts.CookieKeyFile)
	if err != nil {
		return fmt.Errorf("read cookie key: %w", err)
	}
	watch[ar.opts.CookieKeyFile] = ckFP

	cfgBaseDir, err := filepath.Abs(filepath.Dir(ar.opts.ConfigFile))
	if err != nil {
		return fmt.Errorf("resolve config dir: %w", err)
	}
	selfPort := parseListenPort(ar.opts.ListenAddr)

	nodes := make([]*poolNode, 0, len(parsed.Nodes))
	nodeByID := make(map[string]*poolNode, len(parsed.Nodes))

	for _, raw := range parsed.Nodes {
		id := strings.ToLower(strings.TrimSpace(raw.ID))
		if !nodeIDRe.MatchString(id) {
			return fmt.Errorf("invalid node id %q", raw.ID)
		}
		if _, dup := nodeByID[id]; dup {
			return fmt.Errorf("duplicate node id %q", id)
		}
		mode := strings.ToLower(strings.TrimSpace(raw.Mode))
		if mode == "" {
			mode = "tunnel"
		}
		targetAddr, err := validateNodeTarget(mode, raw.NodeName, raw.LocalUpstream, selfPort)
		if err != nil {
			return fmt.Errorf("node %q: %w", id, err)
		}

		secPath := strings.TrimSpace(raw.SecretFile)
		if secPath == "" {
			return fmt.Errorf("node %q missing secretFile", id)
		}
		if !filepath.IsAbs(secPath) {
			secPath = filepath.Join(cfgBaseDir, secPath)
		}
		secAbs, err := filepath.Abs(secPath)
		if err != nil {
			return fmt.Errorf("node %q invalid secretFile path", id)
		}
		rel, err := filepath.Rel(cfgBaseDir, secAbs)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			return fmt.Errorf("node %q secretFile escapes config directory", id)
		}
		secVal, secFP, err := readSecretFile(secAbs)
		if err != nil {
			return fmt.Errorf("node %q secret: %w", id, err)
		}
		watch[secAbs] = secFP

		node := &poolNode{
			ID:            id,
			DisplayName:   strings.TrimSpace(raw.DisplayName),
			Mode:          mode,
			NodeName:      strings.ToLower(strings.TrimSpace(raw.NodeName)),
			LocalUpstream: strings.TrimSpace(raw.LocalUpstream),
			TargetAddr:    targetAddr,
			SecretFile:    secAbs,
			Secret:        secVal,
		}
		node.Transport = ar.buildTransport(node)
		node.ProbeClient = &http.Client{
			Transport: node.Transport,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		node.Proxy = ar.buildReverseProxy(node)

		nodes = append(nodes, node)
		nodeByID[id] = node
	}

	nextCfg := &runtimeConfig{
		Slug:           strings.ToLower(strings.TrimSpace(parsed.Slug)),
		InternalSecret: internalSecret,
		CookieKey:      cookieKey,
		Nodes:          nodes,
		NodeByID:       nodeByID,
		WatchFiles:     watch,
	}

	ar.cfgMu.Lock()
	ar.cfg = nextCfg
	ar.cfgMu.Unlock()

	ar.snapMu.Lock()
	for id := range ar.snaps {
		if _, ok := nodeByID[id]; !ok {
			delete(ar.snaps, id)
		}
	}
	ar.snapMu.Unlock()

	return nil
}

func (ar *academyRouter) buildTransport(node *poolNode) *http.Transport {
	baseDialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	var dialFn func(ctx context.Context, network, addr string) (net.Conn, error)
	if node.Mode == "tunnel" {
		proxyAddr := ar.opts.Socks5Addr
		dialFn = func(ctx context.Context, network, addr string) (net.Conn, error) {
			return socks5DialContext(ctx, proxyAddr, network, addr)
		}
	} else {
		dialFn = baseDialer.DialContext
	}
	return &http.Transport{
		DialContext:           dialFn,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       90 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
}

func (ar *academyRouter) buildReverseProxy(node *poolNode) *httputil.ReverseProxy {
	return &httputil.ReverseProxy{
		Transport:     node.Transport,
		FlushInterval: -1,
		Director: func(req *http.Request) {
			req.URL.Scheme = "http"
			req.URL.Host = node.TargetAddr
			req.Header.Del("X-Hub-Academy-Router-Secret")
			req.Header.Del("X-Hub-Internal-Secret")
			req.Header.Del("X-Oscar-Tunnel-Secret")
			req.Header.Set("X-Oscar-Academy-Secret", node.Secret)
			if req.Header.Get("X-Forwarded-Proto") == "" {
				req.Header.Set("X-Forwarded-Proto", "https")
			}
			stripCookieFromHeader(req.Header, stickyCookieName)
		},
		ModifyResponse: func(resp *http.Response) error {
			dec, _ := resp.Request.Context().Value(proxyCtxKey{}).(*proxyDecision)
			if dec == nil {
				return nil
			}
			if dec.SessionEnd && resp.StatusCode == http.StatusOK {
				ar.clearUserState(dec.UserTag)
				resp.Header.Add("Set-Cookie", expiredStickyCookie().String())
				return nil
			}
			if dec.SetCookie != nil {
				resp.Header.Add("Set-Cookie", dec.SetCookie.String())
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, _ error) {
			writeJSONOrHTML(w, r, http.StatusBadGateway, "Academy node temporarily unavailable. Please retry in a moment.")
		},
	}
}

// socks5DialContext implements RFC 1928 SOCKS5 CONNECT using ATYP=0x03 (remote DOMAINNAME)
// so Headscale/Tailscale MagicDNS hostnames (*.oscar.internal) resolve inside hub-tailscale.
func socks5DialContext(ctx context.Context, proxyAddr, network, targetAddr string) (net.Conn, error) {
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, fmt.Errorf("socks5 unsupported network %q", network)
	}
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return nil, fmt.Errorf("socks5 invalid target %q: %w", targetAddr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("socks5 invalid port %q", portStr)
	}
	if len(host) == 0 || len(host) > 255 {
		return nil, fmt.Errorf("socks5 invalid target host length: %d", len(host))
	}

	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, err
	}

	handshakeDeadline := time.Now().Add(5 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(handshakeDeadline) {
		handshakeDeadline = d
	}
	if err := conn.SetDeadline(handshakeDeadline); err != nil {
		_ = conn.Close()
		return nil, err
	}

	// 1. Greeting: VER=5, NMETHODS=1, METHOD=0x00 (No Authentication)
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		_ = conn.Close()
		return nil, err
	}
	var methodResp [2]byte
	if _, err := io.ReadFull(conn, methodResp[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if methodResp[0] != 0x05 || methodResp[1] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 auth negotiation rejected: %x %x", methodResp[0], methodResp[1])
	}

	// 2. CONNECT with ATYP=0x03 (DOMAINNAME)
	req := make([]byte, 0, 7+len(host))
	req = append(req, 0x05, 0x01, 0x00, 0x03, byte(len(host)))
	req = append(req, host...)
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], uint16(port))
	req = append(req, portBuf[:]...)
	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		return nil, err
	}

	// 3. Reply header: VER, REP, RSV, ATYP
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if hdr[0] != 0x05 || hdr[1] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 connect failed with reply code 0x%02x", hdr[1])
	}

	var drainLen int
	switch hdr[3] {
	case 0x01: // IPv4 + port
		drainLen = 4 + 2
	case 0x03: // DOMAINNAME length + domain + port
		var nBuf [1]byte
		if _, err := io.ReadFull(conn, nBuf[:]); err != nil {
			_ = conn.Close()
			return nil, err
		}
		drainLen = int(nBuf[0]) + 2
	case 0x04: // IPv6 + port
		drainLen = 16 + 2
	default:
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 unsupported reply atyp 0x%02x", hdr[3])
	}
	if drainLen > 0 {
		drain := make([]byte, drainLen)
		if _, err := io.ReadFull(conn, drain); err != nil {
			_ = conn.Close()
			return nil, err
		}
	}

	// Clear handshake deadline so streaming/WebSocket connections remain open.
	if err := conn.SetDeadline(time.Time{}); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

func (ar *academyRouter) pollAll(parentCtx context.Context) {
	ar.cfgMu.RLock()
	cfg := ar.cfg
	ar.cfgMu.RUnlock()
	if cfg == nil || len(cfg.Nodes) == 0 {
		return
	}

	var wg sync.WaitGroup
	for _, n := range cfg.Nodes {
		wg.Add(1)
		go func(node *poolNode) {
			defer wg.Done()
			snap := ar.pollNode(parentCtx, node)
			ar.snapMu.Lock()
			ar.snaps[node.ID] = snap
			ar.snapMu.Unlock()
		}(n)
	}
	wg.Wait()
}

func (ar *academyRouter) pollNode(parentCtx context.Context, node *poolNode) nodeSnapshot {
	checked := ar.now()
	ctx, cancel := context.WithTimeout(parentCtx, pollTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+node.TargetAddr+"/_academy/api/pool", nil)
	if err != nil {
		return nodeSnapshot{Reachable: false, LastChecked: checked}
	}
	req.Header.Set("X-Oscar-Academy-Secret", node.Secret)
	req.Header.Set("Accept", "application/json")

	resp, err := node.ProbeClient.Do(req)
	if err != nil {
		return nodeSnapshot{Reachable: false, LastChecked: checked}
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxJSONRespBytes))
	_ = resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return ar.pollLegacyHealthz(parentCtx, node, checked)
	}
	if readErr != nil || resp.StatusCode != http.StatusOK {
		return nodeSnapshot{Reachable: false, LastChecked: checked}
	}

	var parsed poolAPIResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nodeSnapshot{Reachable: false, LastChecked: checked}
	}
	if parsed.ActiveSessions == nil || *parsed.ActiveSessions < 0 {
		return nodeSnapshot{Reachable: false, LastChecked: checked}
	}
	effMax := -1
	if parsed.EffectiveMaxSessions != nil {
		effMax = *parsed.EffectiveMaxSessions
	} else if parsed.MaxSessions != nil {
		effMax = *parsed.MaxSessions
	}
	if effMax < 1 {
		return nodeSnapshot{Reachable: false, LastChecked: checked}
	}
	cfgMax := effMax
	if parsed.ConfiguredMaxSessions != nil && *parsed.ConfiguredMaxSessions >= 1 {
		cfgMax = *parsed.ConfiguredMaxSessions
	}
	waiting := 0
	if parsed.WaitingCount != nil && *parsed.WaitingCount >= 0 {
		waiting = *parsed.WaitingCount
	}
	return nodeSnapshot{
		Reachable:             true,
		PoolAware:             true,
		ActiveSessions:        *parsed.ActiveSessions,
		EffectiveMaxSessions:  effMax,
		ConfiguredMaxSessions: cfgMax,
		WaitingCount:          waiting,
		Draining:              parsed.Draining,
		DrainReason:           sanitizeText(parsed.DrainReason, 160),
		Version:               sanitizeText(parsed.Version, 32),
		LastChecked:           checked,
	}
}

func (ar *academyRouter) pollLegacyHealthz(parentCtx context.Context, node *poolNode, checked time.Time) nodeSnapshot {
	ctx, cancel := context.WithTimeout(parentCtx, pollTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+node.TargetAddr+"/_academy/healthz", nil)
	if err != nil {
		return nodeSnapshot{Reachable: false, LastChecked: checked}
	}
	req.Header.Set("X-Oscar-Academy-Secret", node.Secret)
	resp, err := node.ProbeClient.Do(req)
	if err != nil {
		return nodeSnapshot{Reachable: false, LastChecked: checked}
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nodeSnapshot{Reachable: false, LastChecked: checked}
	}
	return nodeSnapshot{
		Reachable:             true,
		PoolAware:             false,
		ActiveSessions:        0,
		EffectiveMaxSessions:  1,
		ConfiguredMaxSessions: 1,
		WaitingCount:          0,
		Draining:              false,
		LastChecked:           checked,
	}
}

func sanitizeText(s string, maxLen int) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 32 && r != 127 {
			b.WriteRune(r)
		}
	}
	out := strings.TrimSpace(b.String())
	if len(out) > maxLen {
		out = out[:maxLen]
	}
	return out
}

func deriveUserIdentity(r *http.Request) (canonical string, userTag string) {
	uid := strings.TrimSpace(r.Header.Get("X-Authentik-Uid"))
	if uid != "" {
		canonical = uid
	} else {
		uname := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Authentik-Username")))
		if uname != "" {
			canonical = uname
		} else {
			canonical = strings.ToLower(strings.TrimSpace(r.Header.Get("X-Oscar-Academy-User")))
		}
	}
	if canonical == "" {
		return "", ""
	}
	sum := sha256.Sum256([]byte("hub:" + canonical))
	return canonical, hex.EncodeToString(sum[:])[:16]
}

func signStickyCookie(cookieKey, nodeID, userTag string, now time.Time) *http.Cookie {
	exp := now.Add(stickyCookieTTL).Unix()
	payload := nodeID + "." + userTag + "." + strconv.FormatInt(exp, 10)
	mac := hmac.New(sha256.New, []byte(cookieKey))
	mac.Write([]byte(payload))
	sig := hex.EncodeToString(mac.Sum(nil))
	return &http.Cookie{
		Name:     stickyCookieName,
		Value:    payload + "." + sig,
		Path:     "/",
		MaxAge:   int(stickyCookieTTL / time.Second),
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	}
}

func expiredStickyCookie() *http.Cookie {
	return &http.Cookie{
		Name:     stickyCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Expires:  time.Unix(0, 0).UTC(),
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	}
}

func verifyStickyCookie(cookieKey, rawVal, expectedUserTag string, now time.Time, validNodes map[string]*poolNode) (string, bool) {
	if cookieKey == "" || rawVal == "" || expectedUserTag == "" {
		return "", false
	}
	parts := strings.Split(rawVal, ".")
	if len(parts) != 4 {
		return "", false
	}
	nodeID, tag, expStr, sigHex := parts[0], parts[1], parts[2], parts[3]
	if _, exists := validNodes[nodeID]; !exists {
		return "", false
	}
	if subtle.ConstantTimeCompare([]byte(tag), []byte(expectedUserTag)) != 1 {
		return "", false
	}
	expUnix, err := strconv.ParseInt(expStr, 10, 64)
	if err != nil || expUnix <= now.Unix() {
		return "", false
	}
	gotSig, err := hex.DecodeString(sigHex)
	if err != nil || len(gotSig) != sha256.Size {
		return "", false
	}
	mac := hmac.New(sha256.New, []byte(cookieKey))
	mac.Write([]byte(nodeID + "." + tag + "." + expStr))
	if !hmac.Equal(gotSig, mac.Sum(nil)) {
		return "", false
	}
	return nodeID, true
}

func stripCookieFromHeader(h http.Header, cookieName string) {
	rawVals := h.Values("Cookie")
	if len(rawVals) == 0 {
		return
	}
	var kept []string
	for _, raw := range rawVals {
		for _, part := range strings.Split(raw, ";") {
			p := strings.TrimSpace(part)
			if p == "" {
				continue
			}
			eq := strings.IndexByte(p, '=')
			name := p
			if eq >= 0 {
				name = strings.TrimSpace(p[:eq])
			}
			if name == cookieName {
				continue
			}
			kept = append(kept, p)
		}
	}
	if len(kept) == 0 {
		h.Del("Cookie")
	} else {
		h.Set("Cookie", strings.Join(kept, "; "))
	}
}

func isTopLevelNavigation(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	p := r.URL.Path
	if p == "/_academy/starting" {
		return true
	}
	if strings.HasPrefix(p, "/_academy/api/") || strings.HasPrefix(p, "/sensorhub/") || strings.HasPrefix(p, "/_next/") {
		return false
	}
	accept := strings.ToLower(r.Header.Get("Accept"))
	if strings.Contains(accept, "text/html") {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("Sec-Fetch-Mode")), "navigate")
}

func (ar *academyRouter) recordBurstCredit(nodeID, userTag string) {
	if userTag == "" {
		return
	}
	now := ar.now()
	ar.burstMu.Lock()
	defer ar.burstMu.Unlock()
	m := ar.bursts[nodeID]
	if m == nil {
		m = make(map[string]time.Time)
		ar.bursts[nodeID] = m
	}
	m[userTag] = now
}

func (ar *academyRouter) pendingBurstCount(nodeID, excludeUserTag string, now time.Time) int {
	ar.burstMu.Lock()
	defer ar.burstMu.Unlock()
	m := ar.bursts[nodeID]
	if len(m) == 0 {
		return 0
	}
	count := 0
	for tag, ts := range m {
		if now.Sub(ts) > burstCreditTTL {
			delete(m, tag)
			continue
		}
		if tag == excludeUserTag {
			continue
		}
		count++
	}
	return count
}

func (ar *academyRouter) clearUserState(userTag string) {
	if userTag == "" {
		return
	}
	ar.burstMu.Lock()
	for _, m := range ar.bursts {
		delete(m, userTag)
	}
	ar.burstMu.Unlock()

	ar.statusCacheMu.Lock()
	suffix := "|" + userTag
	for k := range ar.statusCache {
		if strings.HasSuffix(k, suffix) {
			delete(ar.statusCache, k)
		}
	}
	ar.statusCacheMu.Unlock()
}

func (ar *academyRouter) probeUserStatus(ctx context.Context, node *poolNode, origReq *http.Request, userTag string, useCache bool) bool {
	if userTag == "" {
		return false
	}
	cacheKey := node.ID + "|" + userTag
	now := ar.now()
	if useCache {
		ar.statusCacheMu.Lock()
		if entry, ok := ar.statusCache[cacheKey]; ok && now.Before(entry.ExpiresAt) {
			ar.statusCacheMu.Unlock()
			return entry.Active
		}
		ar.statusCacheMu.Unlock()
	}

	probeCtx, cancel := context.WithTimeout(ctx, statusProbeBudget)
	defer cancel()

	// Strictly read-only GET /_academy/api/status (NEVER ?ensure=1).
	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, "http://"+node.TargetAddr+"/_academy/api/status", nil)
	if err != nil {
		return false
	}
	req.Header.Set("X-Oscar-Academy-Secret", node.Secret)
	req.Header.Set("Accept", "application/json")
	for _, hdr := range []string{
		"X-Authentik-Username",
		"X-Authentik-Uid",
		"X-Authentik-Groups",
		"X-Oscar-Academy-User",
		"X-Oscar-Academy-Groups",
	} {
		if v := origReq.Header.Get(hdr); v != "" {
			req.Header.Set(hdr, v)
		}
	}

	resp, err := node.ProbeClient.Do(req)
	if err != nil {
		return false
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxJSONRespBytes))
	_ = resp.Body.Close()

	active := false
	if readErr == nil && resp.StatusCode == http.StatusOK {
		var st userStatusResponse
		if json.Unmarshal(body, &st) == nil {
			s := strings.ToLower(strings.TrimSpace(st.State))
			if s == "" {
				s = strings.ToLower(strings.TrimSpace(st.Status))
			}
			active = (s == "ready" || s == "starting")
		}
	}

	if useCache {
		ar.statusCacheMu.Lock()
		ar.statusCache[cacheKey] = cachedUserStatus{
			Active:    active,
			ExpiresAt: ar.now().Add(statusCacheTTL),
		}
		ar.statusCacheMu.Unlock()
	}
	return active
}

func (ar *academyRouter) findActiveSessionNode(ctx context.Context, cfg *runtimeConfig, r *http.Request, userTag string, snaps map[string]nodeSnapshot) *poolNode {
	if userTag == "" {
		return nil
	}
	var reachable []*poolNode
	for _, n := range cfg.Nodes {
		if snaps[n.ID].Reachable {
			reachable = append(reachable, n)
		}
	}
	if len(reachable) == 0 {
		return nil
	}

	type probeRes struct {
		node   *poolNode
		active bool
	}
	results := make([]probeRes, len(reachable))
	var wg sync.WaitGroup
	for i, n := range reachable {
		wg.Add(1)
		go func(idx int, node *poolNode) {
			defer wg.Done()
			results[idx] = probeRes{
				node:   node,
				active: ar.probeUserStatus(ctx, node, r, userTag, false),
			}
		}(i, n)
	}
	wg.Wait()

	var matches []*poolNode
	for _, res := range results {
		if res.active {
			matches = append(matches, res.node)
		}
	}
	if len(matches) == 0 {
		return nil
	}
	sort.Slice(matches, func(i, j int) bool { return matches[i].ID < matches[j].ID })
	return matches[0]
}

func fnvTieBreak(userTag, nodeID string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(userTag))
	_, _ = h.Write([]byte("|"))
	_, _ = h.Write([]byte(nodeID))
	return h.Sum64()
}

func (ar *academyRouter) selectBestOpenNode(cfg *runtimeConfig, snaps map[string]nodeSnapshot, userTag string) (*poolNode, bool) {
	now := ar.now()
	type candidate struct {
		node          *poolNode
		snap          nodeSnapshot
		effActive     int
		effFree       int
		tieHash       uint64
		hasFreeSeats  bool
	}

	var open []candidate
	for _, n := range cfg.Nodes {
		s := snaps[n.ID]
		if !s.Reachable || s.Draining {
			continue
		}
		effMax := s.EffectiveMaxSessions
		if effMax < 1 {
			effMax = 1
		}
		pending := ar.pendingBurstCount(n.ID, userTag, now)
		effActive := s.ActiveSessions + pending
		effFree := effMax - effActive - s.WaitingCount
		open = append(open, candidate{
			node:         n,
			snap:         s,
			effActive:    effActive,
			effFree:      effFree,
			tieHash:      fnvTieBreak(userTag, n.ID),
			hasFreeSeats: effFree > 0,
		})
	}
	if len(open) == 0 {
		return nil, false
	}

	// Check whether any open node has free seats.
	anyFree := false
	for _, c := range open {
		if c.hasFreeSeats {
			anyFree = true
			break
		}
	}

	sort.Slice(open, func(i, j int) bool {
		a, b := open[i], open[j]
		if anyFree {
			if a.hasFreeSeats != b.hasFreeSeats {
				return a.hasFreeSeats
			}
			// Prefer pool-aware nodes over legacy /_academy/healthz-only nodes.
			if a.snap.PoolAware != b.snap.PoolAware {
				return a.snap.PoolAware
			}
			// Maximize effective free seats.
			if a.effFree != b.effFree {
				return a.effFree > b.effFree
			}
		} else {
			// All open nodes are full: pick lowest waitingCount first.
			if a.snap.WaitingCount != b.snap.WaitingCount {
				return a.snap.WaitingCount < b.snap.WaitingCount
			}
			if a.snap.PoolAware != b.snap.PoolAware {
				return a.snap.PoolAware
			}
		}
		// Tie-break by lowest utilization ratio (effActive / effMax) using exact integer cross-product.
		lhs := a.effActive * maxInt(1, b.snap.EffectiveMaxSessions)
		rhs := b.effActive * maxInt(1, a.snap.EffectiveMaxSessions)
		if lhs != rhs {
			return lhs < rhs
		}
		if a.tieHash != b.tieHash {
			return a.tieHash < b.tieHash
		}
		return a.node.ID < b.node.ID
	})

	return open[0].node, true
}

func (ar *academyRouter) selectAnyReachableDraining(cfg *runtimeConfig, snaps map[string]nodeSnapshot, userTag string) *poolNode {
	var draining []*poolNode
	for _, n := range cfg.Nodes {
		s := snaps[n.ID]
		if s.Reachable && s.Draining {
			draining = append(draining, n)
		}
	}
	if len(draining) == 0 {
		return nil
	}
	sort.Slice(draining, func(i, j int) bool {
		hi := fnvTieBreak(userTag, draining[i].ID)
		hj := fnvTieBreak(userTag, draining[j].ID)
		if hi != hj {
			return hi < hj
		}
		return draining[i].ID < draining[j].ID
	})
	return draining[0]
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func (ar *academyRouter) snapshotCopy() map[string]nodeSnapshot {
	ar.snapMu.RLock()
	defer ar.snapMu.RUnlock()
	out := make(map[string]nodeSnapshot, len(ar.snaps))
	for k, v := range ar.snaps {
		out[k] = v
	}
	return out
}

func (ar *academyRouter) chooseNode(r *http.Request, cfg *runtimeConfig, userTag string) (*poolNode, *http.Cookie) {
	now := ar.now()
	snaps := ar.snapshotCopy()
	isNav := isTopLevelNavigation(r)

	var pinnedNode *poolNode
	if c, err := r.Cookie(stickyCookieName); err == nil && c != nil {
		if id, ok := verifyStickyCookie(cfg.CookieKey, c.Value, userTag, now, cfg.NodeByID); ok {
			pinnedNode = cfg.NodeByID[id]
		}
	}

	if pinnedNode != nil {
		ps := snaps[pinnedNode.ID]
		if ps.Reachable && !ps.Draining {
			if !isNav {
				return pinnedNode, nil
			}
			freeSeats := ps.EffectiveMaxSessions - ps.ActiveSessions - ps.WaitingCount
			if freeSeats > 0 {
				return pinnedNode, nil
			}
			// Pinned node has 0 free seats on top-level navigation: check if user already has an active session there.
			if ar.probeUserStatus(r.Context(), pinnedNode, r, userTag, false) {
				return pinnedNode, nil
			}
			if best, ok := ar.selectBestOpenNode(cfg, snaps, userTag); ok && best.ID != pinnedNode.ID {
				bestSnap := snaps[best.ID]
				bestPending := ar.pendingBurstCount(best.ID, userTag, now)
				if bestSnap.EffectiveMaxSessions-(bestSnap.ActiveSessions+bestPending)-bestSnap.WaitingCount > 0 {
					ar.recordBurstCredit(best.ID, userTag)
					var cookie *http.Cookie
					if userTag != "" {
						cookie = signStickyCookie(cfg.CookieKey, best.ID, userTag, now)
					}
					return best, cookie
				}
			}
			return pinnedNode, nil
		}

		if ps.Reachable && ps.Draining {
			// Zero-downtime drain: preserve pin for users with an existing ready/starting session.
			if ar.probeUserStatus(r.Context(), pinnedNode, r, userTag, true) {
				return pinnedNode, nil
			}
			if best, ok := ar.selectBestOpenNode(cfg, snaps, userTag); ok {
				ar.recordBurstCredit(best.ID, userTag)
				var cookie *http.Cookie
				if userTag != "" {
					cookie = signStickyCookie(cfg.CookieKey, best.ID, userTag, now)
				}
				return best, cookie
			}
			// All nodes draining: let native 11-language draining page render from pinned node.
			return pinnedNode, nil
		}

		// Pinned node is unreachable: rebalance immediately.
		if best, ok := ar.selectBestOpenNode(cfg, snaps, userTag); ok {
			ar.recordBurstCredit(best.ID, userTag)
			var cookie *http.Cookie
			if userTag != "" {
				cookie = signStickyCookie(cfg.CookieKey, best.ID, userTag, now)
			}
			return best, cookie
		}
		if draining := ar.selectAnyReachableDraining(cfg, snaps, userTag); draining != nil {
			return draining, nil
		}
		return nil, nil
	}

	// Cookieless or invalid/expired/other-user cookie.
	if isNav && userTag != "" {
		if existing := ar.findActiveSessionNode(r.Context(), cfg, r, userTag, snaps); existing != nil {
			return existing, signStickyCookie(cfg.CookieKey, existing.ID, userTag, now)
		}
	}

	if best, ok := ar.selectBestOpenNode(cfg, snaps, userTag); ok {
		ar.recordBurstCredit(best.ID, userTag)
		var cookie *http.Cookie
		if userTag != "" {
			cookie = signStickyCookie(cfg.CookieKey, best.ID, userTag, now)
		}
		return best, cookie
	}

	if draining := ar.selectAnyReachableDraining(cfg, snaps, userTag); draining != nil {
		return draining, nil
	}
	return nil, nil
}

func (ar *academyRouter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/healthz" {
		ar.handleHealthz(w)
		return
	}

	ar.cfgMu.RLock()
	cfg := ar.cfg
	ar.cfgMu.RUnlock()

	if cfg == nil || cfg.InternalSecret == "" {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{
			"error": "Academy router internal secret or pool configuration is not loaded.",
		})
		return
	}

	provided := strings.TrimSpace(r.Header.Get("X-Hub-Academy-Router-Secret"))
	if subtle.ConstantTimeCompare([]byte(provided), []byte(cfg.InternalSecret)) != 1 {
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error": "Direct access bypassing Caddy forward-auth is forbidden.",
		})
		return
	}

	_, userTag := deriveUserIdentity(r)
	chosen, setCookie := ar.chooseNode(r, cfg, userTag)
	if chosen == nil {
		writeJSONOrHTML(w, r, http.StatusServiceUnavailable, "All OSCAR Academy nodes are currently unreachable. Please try again shortly.")
		return
	}

	dec := &proxyDecision{
		Node:       chosen,
		UserTag:    userTag,
		SetCookie:  setCookie,
		SessionEnd: r.Method == http.MethodPost && r.URL.Path == "/_academy/api/session/end",
	}
	reqWithCtx := r.WithContext(context.WithValue(r.Context(), proxyCtxKey{}, dec))
	chosen.Proxy.ServeHTTP(w, reqWithCtx)
}

func (ar *academyRouter) handleHealthz(w http.ResponseWriter) {
	ar.cfgMu.RLock()
	cfg := ar.cfg
	ar.cfgMu.RUnlock()

	total := 0
	healthy := 0
	open := 0
	if cfg != nil {
		total = len(cfg.Nodes)
		snaps := ar.snapshotCopy()
		for _, n := range cfg.Nodes {
			s := snaps[n.ID]
			if s.Reachable {
				healthy++
				if !s.Draining {
					open++
				}
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"service":      "academy-router",
		"nodes":        total,
		"healthyNodes": healthy,
		"openNodes":    open,
	})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	b, _ := json.Marshal(payload)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

func writeJSONOrHTML(w http.ResponseWriter, r *http.Request, status int, msg string) {
	accept := strings.ToLower(r.Header.Get("Accept"))
	if strings.HasPrefix(r.URL.Path, "/_academy/api/") || strings.HasPrefix(r.URL.Path, "/sensorhub/") ||
		(strings.Contains(accept, "application/json") && !strings.Contains(accept, "text/html")) {
		writeJSON(w, status, map[string]string{"error": msg})
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Retry-After", "15")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w,
		"<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta http-equiv=\"refresh\" content=\"15\"><title>OSCAR Academy Temporarily Unavailable</title></head>"+
			"<body style=\"font-family:system-ui,sans-serif;background:#0b1220;color:#e2e8f0;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:24px\">"+
			"<main style=\"max-width:520px;background:#111c32;border:1px solid #334155;border-radius:12px;padding:24px\">"+
			"<h1 style=\"margin-top:0;font-size:20px\">OSCAR Academy Temporarily Unavailable</h1>"+
			"<p>%s</p></main></body></html>",
		html.EscapeString(msg),
	)
}

func runHealthcheck(listenAddr string) int {
	port := parseListenPort(listenAddr)
	if port == 0 {
		port = 8095
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/healthz", port))
	if err != nil {
		return 1
	}
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		return 0
	}
	return 1
}

func envOrDefault(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func main() {
	healthcheck := flag.Bool("healthcheck", false, "Probe local /healthz and exit 0/1")
	flag.Parse()

	listenAddr := envOrDefault("ACADEMY_ROUTER_LISTEN_ADDR", defaultListenAddr)
	if *healthcheck {
		os.Exit(runHealthcheck(listenAddr))
	}

	pollInterval := defaultPollEvery
	if raw := strings.TrimSpace(os.Getenv("ACADEMY_ROUTER_POLL_INTERVAL")); raw != "" {
		if d, err := time.ParseDuration(raw); err == nil && d >= 500*time.Millisecond {
			pollInterval = d
		}
	}

	router := newAcademyRouter(routerOptions{
		ListenAddr:         listenAddr,
		ConfigFile:         envOrDefault("ACADEMY_ROUTER_CONFIG_FILE", defaultConfigFile),
		InternalSecretFile: envOrDefault("ACADEMY_ROUTER_INTERNAL_SECRET_FILE", defaultInternalSecretFile),
		CookieKeyFile:      envOrDefault("ACADEMY_ROUTER_COOKIE_KEY_FILE", defaultCookieKeyFile),
		Socks5Addr:         envOrDefault("ACADEMY_ROUTER_SOCKS5_ADDR", defaultSocks5Addr),
		PollInterval:       pollInterval,
	})
	_ = router.Start()
	defer router.Stop()

	srv := &http.Server{
		Addr:              listenAddr,
		Handler:           router,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)

	errCh := make(chan error, 1)
	go func() {
		log.Printf("[academy-router] listening on %s", listenAddr)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	for {
		select {
		case err := <-errCh:
			log.Fatalf("[academy-router] server error: %v", err)
		case sig := <-sigCh:
			if sig == syscall.SIGHUP {
				if err := router.Reload(); err != nil {
					log.Printf("[academy-router] SIGHUP reload failed: %v", err)
				} else {
					log.Printf("[academy-router] SIGHUP reloaded pool configuration")
					router.pollAll(context.Background())
				}
				continue
			}
			log.Printf("[academy-router] shutting down on signal %v", sig)
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			_ = srv.Shutdown(shutdownCtx)
			cancel()
			return
		}
	}
}
