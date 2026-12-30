package main

import (
	"bufio"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type mockAcademyNode struct {
	id     string
	secret string

	mu           sync.RWMutex
	active       int
	effMax       int
	cfgMax       int
	waiting      int
	draining     bool
	drainReason  string
	legacyOnly   bool
	userStates   map[string]string // canonical user -> "ready" | "starting" | "stopped"
	lastHeaders  http.Header
	lastPath     string
	requestCount atomic.Int64
	server       *httptest.Server
}

func newMockAcademyNode(t *testing.T, id, secret string, active, effMax, waiting int, draining bool) *mockAcademyNode {
	t.Helper()
	m := &mockAcademyNode{
		id:         id,
		secret:     secret,
		active:     active,
		effMax:     effMax,
		cfgMax:     effMax,
		waiting:    waiting,
		draining:   draining,
		userStates: make(map[string]string),
	}
	m.server = httptest.NewServer(http.HandlerFunc(m.serveHTTP))
	t.Cleanup(m.server.Close)
	return m
}

func (m *mockAcademyNode) hostPort() string {
	return strings.TrimPrefix(m.server.URL, "http://")
}

func (m *mockAcademyNode) setPool(active, effMax, waiting int, draining bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.active = active
	m.effMax = effMax
	m.waiting = waiting
	m.draining = draining
}

func (m *mockAcademyNode) setUserState(user, state string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.userStates[strings.ToLower(user)] = state
}

func (m *mockAcademyNode) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Oscar-Academy-Secret") != m.secret {
		http.Error(w, "forbidden secret", http.StatusForbidden)
		return
	}

	if r.URL.Path == "/_academy/api/pool" {
		m.mu.RLock()
		legacy := m.legacyOnly
		resp := map[string]any{
			"activeSessions":        m.active,
			"effectiveMaxSessions":  m.effMax,
			"configuredMaxSessions": m.cfgMax,
			"waitingCount":          m.waiting,
			"draining":              m.draining,
			"drainReason":           m.drainReason,
			"version":               "4.6.5",
		}
		m.mu.RUnlock()
		if legacy {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
		return
	}

	if r.URL.Path == "/_academy/healthz" {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
		return
	}

	if r.URL.Path == "/_academy/api/status" {
		if r.URL.Query().Get("ensure") != "" {
			http.Error(w, "probe must never pass ensure", http.StatusBadRequest)
			return
		}
		uid := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Authentik-Uid")))
		uname := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Authentik-Username")))
		m.mu.RLock()
		st := m.userStates[uid]
		if st == "" {
			st = m.userStates[uname]
		}
		m.mu.RUnlock()
		if st == "" {
			st = "stopped"
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"state": st})
		return
	}

	// Raw HTTP/1.1 WebSocket echo upgrade for WebSocket proxy verification.
	if r.URL.Path == "/ws-echo" && strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "no hijack", http.StatusInternalServerError)
			return
		}
		key := r.Header.Get("Sec-WebSocket-Key")
		h := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		accept := base64.StdEncoding.EncodeToString(h[:])

		conn, rw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = fmt.Fprintf(rw,
			"HTTP/1.1 101 Switching Protocols\r\n"+
				"Upgrade: websocket\r\n"+
				"Connection: Upgrade\r\n"+
				"Sec-WebSocket-Accept: %s\r\n"+
				"X-Served-By-Node: %s\r\n\r\n",
			accept, m.id,
		)
		_ = rw.Flush()
		line, err := rw.ReadString('\n')
		if err == nil {
			_, _ = rw.WriteString("echo:" + m.id + ":" + line)
			_ = rw.Flush()
		}
		return
	}

	m.requestCount.Add(1)
	m.mu.Lock()
	m.lastHeaders = r.Header.Clone()
	m.lastPath = r.URL.Path
	m.mu.Unlock()

	if r.Method == http.MethodPost && r.URL.Path == "/_academy/api/session/end" {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Served-By-Node", m.id)
		_, _ = w.Write([]byte(`{"ended":true}`))
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Served-By-Node", m.id)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"node":             m.id,
		"path":             r.URL.Path,
		"cookie":           r.Header.Get("Cookie"),
		"routerSecretSeen": r.Header.Get("X-Hub-Academy-Router-Secret"),
		"academySecretOk":  true,
		"user":             r.Header.Get("X-Authentik-Username"),
		"uid":              r.Header.Get("X-Authentik-Uid"),
	})
}

type routerFixture struct {
	dir            string
	configFile     string
	internalFile   string
	cookieKeyFile  string
	internalSecret string
	cookieKey      string
	router         *academyRouter
	server         *httptest.Server
}

func setupRouterFixture(t *testing.T, nodes []nodeConfigRaw, nodeSecrets map[string]string, nowFn func() time.Time) *routerFixture {
	t.Helper()
	dir := t.TempDir()
	secDir := filepath.Join(dir, "secrets")
	if err := os.MkdirAll(secDir, 0o700); err != nil {
		t.Fatal(err)
	}
	internalSecret := "internal-router-secret-0123456789abcdef"
	cookieKey := "cookie-hmac-signing-key-0123456789abcdef"
	internalFile := filepath.Join(dir, "internal-secret.txt")
	cookieKeyFile := filepath.Join(dir, "cookie-key.txt")
	if err := os.WriteFile(internalFile, []byte(internalSecret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cookieKeyFile, []byte(cookieKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	for i := range nodes {
		if nodes[i].SecretFile == "" {
			sf := filepath.Join(secDir, nodes[i].ID+".txt")
			nodes[i].SecretFile = sf
		}
		if sec, ok := nodeSecrets[nodes[i].ID]; ok {
			if err := os.WriteFile(nodes[i].SecretFile, []byte(sec+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}

	cfgFile := filepath.Join(dir, "pool.json")
	cfgBytes, err := json.MarshalIndent(poolConfigFile{
		Version: 2,
		Slug:    "academy",
		Nodes:   nodes,
	}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgFile, cfgBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	r := newAcademyRouter(routerOptions{
		ListenAddr:         "127.0.0.1:0",
		ConfigFile:         cfgFile,
		InternalSecretFile: internalFile,
		CookieKeyFile:      cookieKeyFile,
		Socks5Addr:         "127.0.0.1:1",
		PollInterval:       50 * time.Millisecond,
		Now:                nowFn,
	})
	if err := r.Reload(); err != nil {
		t.Fatalf("Reload failed: %v", err)
	}
	r.pollAll(context.Background())

	srv := httptest.NewServer(r)
	t.Cleanup(func() {
		srv.Close()
		r.Stop()
	})
	return &routerFixture{
		dir:            dir,
		configFile:     cfgFile,
		internalFile:   internalFile,
		cookieKeyFile:  cookieKeyFile,
		internalSecret: internalSecret,
		cookieKey:      cookieKey,
		router:         r,
		server:         srv,
	}
}

func (f *routerFixture) doReq(t *testing.T, method, path string, headers map[string]string, cookies []*http.Cookie) (*http.Response, map[string]any) {
	t.Helper()
	req, err := http.NewRequest(method, f.server.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Hub-Academy-Router-Secret", f.internalSecret)
	req.Header.Set("Accept", "text/html")
	for k, v := range headers {
		if v == "" {
			req.Header.Del(k)
		} else {
			req.Header.Set(k, v)
		}
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	client := &http.Client{
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	var parsed map[string]any
	_ = json.Unmarshal(body, &parsed)
	return resp, parsed
}

func findCookie(cookies []*http.Cookie, name string) *http.Cookie {
	for _, c := range cookies {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func TestFailClosedInternalSecretAndStrippedUpstream(t *testing.T) {
	nodeA := newMockAcademyNode(t, "node-a", "sec-a", 0, 4, 0, false)
	fx := setupRouterFixture(t, []nodeConfigRaw{
		{ID: "node-a", Mode: "local-upstream", LocalUpstream: nodeA.hostPort()},
	}, map[string]string{"node-a": "sec-a"}, nil)

	// /healthz always open locally without secret
	respH, bodyH := fx.doReq(t, http.MethodGet, "/healthz", map[string]string{"X-Hub-Academy-Router-Secret": ""}, nil)
	if respH.StatusCode != http.StatusOK || bodyH["ok"] != true {
		t.Fatalf("expected 200 /healthz, got %d %v", respH.StatusCode, bodyH)
	}

	// Wrong secret -> 403
	resp403, _ := fx.doReq(t, http.MethodGet, "/", map[string]string{
		"X-Hub-Academy-Router-Secret": "wrong-secret",
		"X-Authentik-Username":        "alice",
	}, nil)
	if resp403.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on wrong secret, got %d", resp403.StatusCode)
	}

	// Missing secret -> 403
	respMissing, _ := fx.doReq(t, http.MethodGet, "/", map[string]string{
		"X-Hub-Academy-Router-Secret": "",
		"X-Authentik-Username":        "alice",
	}, nil)
	if respMissing.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on missing secret, got %d", respMissing.StatusCode)
	}

	// Valid secret -> 200 and secret MUST be stripped upstream!
	respOK, bodyOK := fx.doReq(t, http.MethodGet, "/", map[string]string{
		"X-Authentik-Username": "alice",
		"X-Authentik-Uid":      "uid-alice",
	}, nil)
	if respOK.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", respOK.StatusCode)
	}
	if bodyOK["routerSecretSeen"] != "" {
		t.Fatalf("X-Hub-Academy-Router-Secret leaked upstream: %v", bodyOK["routerSecretSeen"])
	}

	// Unloaded/unset internal secret -> 503 fail closed
	emptyRouter := newAcademyRouter(routerOptions{ConfigFile: filepath.Join(t.TempDir(), "missing.json")})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-Hub-Academy-Router-Secret", "anything")
	emptyRouter.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when internal secret unset, got %d", rec.Code)
	}
}

func TestLoadAwarePlacementAndConcurrentBurstCredit(t *testing.T) {
	nodeA := newMockAcademyNode(t, "node-a", "sec-a", 3, 4, 0, false) // 1 free seat
	nodeB := newMockAcademyNode(t, "node-b", "sec-b", 1, 6, 0, false) // 5 free seats

	fx := setupRouterFixture(t, []nodeConfigRaw{
		{ID: "node-a", Mode: "local-upstream", LocalUpstream: nodeA.hostPort()},
		{ID: "node-b", Mode: "local-upstream", LocalUpstream: nodeB.hostPort()},
	}, map[string]string{"node-a": "sec-a", "node-b": "sec-b"}, nil)

	// New user routes to node-b (5 free seats vs 1 free seat)
	resp, body := fx.doReq(t, http.MethodGet, "/", map[string]string{"X-Authentik-Username": "user1"}, nil)
	if resp.StatusCode != http.StatusOK || body["node"] != "node-b" {
		t.Fatalf("expected node-b, got %d %v", resp.StatusCode, body)
	}

	// Reset both nodes to identical 0/4 idle capacity and verify 15s burst credit spreads 6 logins evenly (3 + 3)
	nodeA.setPool(0, 4, 0, false)
	nodeB.setPool(0, 4, 0, false)
	fx.router.clearUserState("")
	fx.router.burstMu.Lock()
	fx.router.bursts = make(map[string]map[string]time.Time)
	fx.router.burstMu.Unlock()
	fx.router.pollAll(context.Background())

	counts := map[string]int{}
	for i := 0; i < 6; i++ {
		_, b := fx.doReq(t, http.MethodGet, "/", map[string]string{
			"X-Authentik-Username": fmt.Sprintf("trainee-%d", i),
		}, nil)
		counts[fmt.Sprint(b["node"])]++
	}
	if counts["node-a"] != 3 || counts["node-b"] != 3 {
		t.Fatalf("expected even 3/3 burst spread across identical nodes, got %v", counts)
	}
}

func TestUserBoundHMACStickyCookieVerificationAndStripping(t *testing.T) {
	nodeA := newMockAcademyNode(t, "node-a", "sec-a", 4, 4, 0, false) // full
	nodeB := newMockAcademyNode(t, "node-b", "sec-b", 0, 4, 0, false) // empty

	now := time.Unix(1_800_000_000, 0)
	fx := setupRouterFixture(t, []nodeConfigRaw{
		{ID: "node-a", Mode: "local-upstream", LocalUpstream: nodeA.hostPort()},
		{ID: "node-b", Mode: "local-upstream", LocalUpstream: nodeB.hostPort()},
	}, map[string]string{"node-a": "sec-a", "node-b": "sec-b"}, func() time.Time { return now })

	// Sign a valid cookie pinning alice -> node-a
	_, aliceTag := deriveUserIdentity(&http.Request{Header: http.Header{"X-Authentik-Username": []string{"alice"}}})
	aliceCookie := signStickyCookie(fx.cookieKey, "node-a", aliceTag, now)

	// 1. Alice non-nav request with cookie + extra app cookie stays on node-a, strips ONLY OSCAR_ACADEMY_NODE upstream
	respA, bodyA := fx.doReq(t, http.MethodGet, "/_academy/api/keepalive", map[string]string{
		"X-Authentik-Username": "alice",
		"Accept":               "application/json",
	}, []*http.Cookie{aliceCookie, {Name: "other_session", Value: "keep-me"}})
	if respA.StatusCode != http.StatusOK || bodyA["node"] != "node-a" {
		t.Fatalf("expected alice pinned to node-a, got %d %v", respA.StatusCode, bodyA)
	}
	if gotCookie := fmt.Sprint(bodyA["cookie"]); gotCookie != "other_session=keep-me" {
		t.Fatalf("expected OSCAR_ACADEMY_NODE stripped and other_session preserved, got %q", gotCookie)
	}

	// 2. Bob on shared browser presenting Alice's cookie MUST NOT inherit node-a -> placed on node-b + gets new cookie
	respB, bodyB := fx.doReq(t, http.MethodGet, "/", map[string]string{
		"X-Authentik-Username": "bob",
	}, []*http.Cookie{aliceCookie})
	if respB.StatusCode != http.StatusOK || bodyB["node"] != "node-b" {
		t.Fatalf("expected bob rejected from alice's cookie and placed on node-b, got %d %v", respB.StatusCode, bodyB)
	}
	bobSetCookie := findCookie(respB.Cookies(), stickyCookieName)
	if bobSetCookie == nil || !bobSetCookie.HttpOnly || !bobSetCookie.Secure || bobSetCookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("expected hardened Set-Cookie for bob, got %+v", bobSetCookie)
	}

	// 3. Tampered cookie rejected -> placed on node-b
	tampered := *aliceCookie
	tampered.Value = aliceCookie.Value[:len(aliceCookie.Value)-2] + "ff"
	_, bodyT := fx.doReq(t, http.MethodGet, "/", map[string]string{
		"X-Authentik-Username": "alice",
	}, []*http.Cookie{&tampered})
	if bodyT["node"] != "node-b" {
		t.Fatalf("expected tampered cookie ignored and rebalanced to node-b, got %v", bodyT)
	}

	// 4. Expired cookie rejected -> placed on node-b
	expiredCookie := signStickyCookie(fx.cookieKey, "node-a", aliceTag, now.Add(-6*time.Hour))
	_, bodyE := fx.doReq(t, http.MethodGet, "/", map[string]string{
		"X-Authentik-Username": "alice",
	}, []*http.Cookie{expiredCookie})
	if bodyE["node"] != "node-b" {
		t.Fatalf("expected expired cookie ignored and rebalanced to node-b, got %v", bodyE)
	}
}

func TestZeroDowntimeDrainingKeepsActiveUserAndSteersNewUsers(t *testing.T) {
	nodeA := newMockAcademyNode(t, "node-a", "sec-a", 1, 4, 0, true)  // draining!
	nodeB := newMockAcademyNode(t, "node-b", "sec-b", 0, 4, 0, false) // open
	nodeA.setUserState("alice", "ready")
	nodeA.setUserState("charlie", "stopped")

	now := time.Unix(1_800_000_000, 0)
	fx := setupRouterFixture(t, []nodeConfigRaw{
		{ID: "node-a", Mode: "local-upstream", LocalUpstream: nodeA.hostPort()},
		{ID: "node-b", Mode: "local-upstream", LocalUpstream: nodeB.hostPort()},
	}, map[string]string{"node-a": "sec-a", "node-b": "sec-b"}, func() time.Time { return now })

	_, aliceTag := deriveUserIdentity(&http.Request{Header: http.Header{"X-Authentik-Username": []string{"alice"}}})
	_, charlieTag := deriveUserIdentity(&http.Request{Header: http.Header{"X-Authentik-Username": []string{"charlie"}}})
	aliceCookie := signStickyCookie(fx.cookieKey, "node-a", aliceTag, now)
	charlieCookie := signStickyCookie(fx.cookieKey, "node-a", charlieTag, now)

	// Alice has a ready session on draining node-a -> stays pinned on node-a!
	respA, bodyA := fx.doReq(t, http.MethodGet, "/", map[string]string{"X-Authentik-Username": "alice"}, []*http.Cookie{aliceCookie})
	if respA.StatusCode != http.StatusOK || bodyA["node"] != "node-a" {
		t.Fatalf("expected active alice to remain on draining node-a, got %d %v", respA.StatusCode, bodyA)
	}

	// Charlie has a sticky cookie to draining node-a but state="stopped" -> rebalanced to open node-b + reissued cookie!
	respC, bodyC := fx.doReq(t, http.MethodGet, "/", map[string]string{"X-Authentik-Username": "charlie"}, []*http.Cookie{charlieCookie})
	if respC.StatusCode != http.StatusOK || bodyC["node"] != "node-b" {
		t.Fatalf("expected stopped charlie steered away from draining node-a to node-b, got %d %v", respC.StatusCode, bodyC)
	}
	if c := findCookie(respC.Cookies(), stickyCookieName); c == nil || !strings.HasPrefix(c.Value, "node-b.") {
		t.Fatalf("expected reissued sticky cookie for node-b, got %+v", c)
	}

	// Brand-new cookieless user dave -> steered to open node-b
	_, bodyD := fx.doReq(t, http.MethodGet, "/", map[string]string{"X-Authentik-Username": "dave"}, nil)
	if bodyD["node"] != "node-b" {
		t.Fatalf("expected new user dave placed on open node-b, got %v", bodyD)
	}
}

func TestCookielessReconnectFindsExistingSessionOnDrainingOrBusyNode(t *testing.T) {
	nodeA := newMockAcademyNode(t, "node-a", "sec-a", 4, 4, 0, true)  // draining & full
	nodeB := newMockAcademyNode(t, "node-b", "sec-b", 0, 4, 0, false) // open & empty
	nodeA.setUserState("alice", "ready")

	fx := setupRouterFixture(t, []nodeConfigRaw{
		{ID: "node-a", Mode: "local-upstream", LocalUpstream: nodeA.hostPort()},
		{ID: "node-b", Mode: "local-upstream", LocalUpstream: nodeB.hostPort()},
	}, map[string]string{"node-a": "sec-a", "node-b": "sec-b"}, nil)

	// Alice opens fresh browser without cookie -> parallel /_academy/api/status finds ready session on node-a!
	resp, body := fx.doReq(t, http.MethodGet, "/", map[string]string{"X-Authentik-Username": "alice"}, nil)
	if resp.StatusCode != http.StatusOK || body["node"] != "node-a" {
		t.Fatalf("expected cookieless alice reconnected to node-a, got %d %v", resp.StatusCode, body)
	}
	if c := findCookie(resp.Cookies(), stickyCookieName); c == nil || !strings.HasPrefix(c.Value, "node-a.") {
		t.Fatalf("expected sticky cookie pinned back to node-a, got %+v", c)
	}
}

func TestSessionEndExpiresStickyCookieAndClearsState(t *testing.T) {
	nodeA := newMockAcademyNode(t, "node-a", "sec-a", 0, 4, 0, false)
	fx := setupRouterFixture(t, []nodeConfigRaw{
		{ID: "node-a", Mode: "local-upstream", LocalUpstream: nodeA.hostPort()},
	}, map[string]string{"node-a": "sec-a"}, nil)

	resp1, _ := fx.doReq(t, http.MethodGet, "/", map[string]string{"X-Authentik-Username": "alice"}, nil)
	sticky := findCookie(resp1.Cookies(), stickyCookieName)
	if sticky == nil {
		t.Fatalf("expected sticky cookie on initial visit")
	}

	respEnd, _ := fx.doReq(t, http.MethodPost, "/_academy/api/session/end", map[string]string{
		"X-Authentik-Username": "alice",
		"Accept":               "application/json",
	}, []*http.Cookie{sticky})
	if respEnd.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on session/end, got %d", respEnd.StatusCode)
	}
	expCookie := findCookie(respEnd.Cookies(), stickyCookieName)
	if expCookie == nil || expCookie.MaxAge >= 0 {
		// Go serializes MaxAge=-1 as Max-Age=0, which resp.Cookies() parses as MaxAge=-1.
		t.Fatalf("expected expired OSCAR_ACADEMY_NODE cookie (Max-Age=0), got %+v (raw=%v)", expCookie, respEnd.Header.Values("Set-Cookie"))
	}
	rawSetCookie := strings.Join(respEnd.Header.Values("Set-Cookie"), "; ")
	if !strings.Contains(rawSetCookie, "Max-Age=0") {
		t.Fatalf("expected Set-Cookie header to contain Max-Age=0, got %q", rawSetCookie)
	}
}

func TestWebSocketUpgradeEchoThroughReverseProxy(t *testing.T) {
	nodeA := newMockAcademyNode(t, "node-a", "sec-a", 0, 4, 0, false)
	fx := setupRouterFixture(t, []nodeConfigRaw{
		{ID: "node-a", Mode: "local-upstream", LocalUpstream: nodeA.hostPort()},
	}, map[string]string{"node-a": "sec-a"}, nil)

	addr := strings.TrimPrefix(fx.server.URL, "http://")
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	reqStr := fmt.Sprintf(
		"GET /ws-echo HTTP/1.1\r\n"+
			"Host: academy.hub.example.org\r\n"+
			"Connection: Upgrade\r\n"+
			"Upgrade: websocket\r\n"+
			"Sec-WebSocket-Version: 13\r\n"+
			"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"+
			"X-Hub-Academy-Router-Secret: %s\r\n"+
			"X-Authentik-Username: alice\r\n\r\n",
		fx.internalSecret,
	)
	if _, err := conn.Write([]byte(reqStr)); err != nil {
		t.Fatal(err)
	}

	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(statusLine, "101 Switching Protocols") {
		t.Fatalf("expected 101 Switching Protocols, got %q", statusLine)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if line == "\r\n" {
			break
		}
	}

	if _, err := conn.Write([]byte("ping-oscar-ws\n")); err != nil {
		t.Fatal(err)
	}
	echoLine, err := br.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if echoLine != "echo:node-a:ping-oscar-ws\n" {
		t.Fatalf("unexpected WebSocket echo: %q", echoLine)
	}
}

func TestSOCKS5RemoteDomainDialer(t *testing.T) {
	// Start a mock upstream HTTP server and a mock RFC 1928 SOCKS5 server that records ATYP=0x03 host.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("socks5-ok"))
	}))
	defer upstream.Close()
	upAddr := strings.TrimPrefix(upstream.URL, "http://")

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var (
		seenHost string
		seenPort uint16
		seenAtyp byte
		mu       sync.Mutex
	)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(client net.Conn) {
				defer client.Close()
				var greet [3]byte
				if _, err := io.ReadFull(client, greet[:]); err != nil {
					return
				}
				if greet[0] != 0x05 {
					return
				}
				_, _ = client.Write([]byte{0x05, 0x00})

				var hdr [4]byte
				if _, err := io.ReadFull(client, hdr[:]); err != nil {
					return
				}
				var nBuf [1]byte
				if _, err := io.ReadFull(client, nBuf[:]); err != nil {
					return
				}
				hostBuf := make([]byte, nBuf[0])
				if _, err := io.ReadFull(client, hostBuf); err != nil {
					return
				}
				var pBuf [2]byte
				if _, err := io.ReadFull(client, pBuf[:]); err != nil {
					return
				}
				mu.Lock()
				seenAtyp = hdr[3]
				seenHost = string(hostBuf)
				seenPort = binary.BigEndian.Uint16(pBuf[:])
				mu.Unlock()

				upConn, err := net.DialTimeout("tcp", upAddr, 2*time.Second)
				if err != nil {
					_, _ = client.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				defer upConn.Close()
				_, _ = client.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
				go func() { _, _ = io.Copy(upConn, client) }()
				_, _ = io.Copy(client, upConn)
			}(c)
		}
	}()

	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return socks5DialContext(ctx, ln.Addr().String(), network, addr)
		},
		ForceAttemptHTTP2: false,
	}
	client := &http.Client{Transport: tr, Timeout: 3 * time.Second}
	resp, err := client.Get("http://oscar-academy-2.oscar.internal:18445/test")
	if err != nil {
		t.Fatalf("HTTP over SOCKS5 failed: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "socks5-ok" {
		t.Fatalf("unexpected SOCKS5 response body: %q", string(body))
	}

	mu.Lock()
	defer mu.Unlock()
	if seenAtyp != 0x03 || seenHost != "oscar-academy-2.oscar.internal" || seenPort != 18445 {
		t.Fatalf("expected ATYP=0x03 oscar-academy-2.oscar.internal:18445, got atyp=0x%02x host=%q port=%d", seenAtyp, seenHost, seenPort)
	}
}

func TestHotReloadPoolJSONAndSSRFRejection(t *testing.T) {
	nodeA := newMockAcademyNode(t, "node-a", "sec-a", 4, 4, 0, false)
	nodeB := newMockAcademyNode(t, "node-b", "sec-b", 0, 6, 0, false)

	fx := setupRouterFixture(t, []nodeConfigRaw{
		{ID: "node-a", Mode: "local-upstream", LocalUpstream: nodeA.hostPort()},
	}, map[string]string{"node-a": "sec-a"}, nil)

	// Initially only node-a exists
	_, body1 := fx.doReq(t, http.MethodGet, "/", map[string]string{"X-Authentik-Username": "alice"}, nil)
	if body1["node"] != "node-a" {
		t.Fatalf("expected node-a before hot-reload, got %v", body1)
	}

	// Write node-b secret & atomically replace pool.json with both nodes
	secB := filepath.Join(fx.dir, "secrets", "node-b.txt")
	if err := os.WriteFile(secB, []byte("sec-b\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	updatedCfg, _ := json.MarshalIndent(poolConfigFile{
		Version: 2,
		Slug:    "academy",
		Nodes: []nodeConfigRaw{
			{ID: "node-a", Mode: "local-upstream", LocalUpstream: nodeA.hostPort(), SecretFile: filepath.Join(fx.dir, "secrets", "node-a.txt")},
			{ID: "node-b", Mode: "local-upstream", LocalUpstream: nodeB.hostPort(), SecretFile: secB},
		},
	}, "", "  ")
	tmp := fx.configFile + ".new"
	if err := os.WriteFile(tmp, updatedCfg, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, fx.configFile); err != nil {
		t.Fatal(err)
	}

	if !fx.router.watchedFilesChanged() {
		t.Fatalf("expected watchedFilesChanged() == true after atomic rename")
	}
	if err := fx.router.Reload(); err != nil {
		t.Fatalf("hot-reload failed: %v", err)
	}
	fx.router.pollAll(context.Background())

	_, body2 := fx.doReq(t, http.MethodGet, "/", map[string]string{"X-Authentik-Username": "bob"}, nil)
	if body2["node"] != "node-b" {
		t.Fatalf("expected bob placed on hot-reloaded node-b, got %v", body2)
	}

	// SSRF validation must reject blocked internal services, metadata IPs, Caddy admin :2019, and bad tunnel names
	badCases := []struct {
		mode, nodeName, upstream string
	}{
		{"local-upstream", "", "headscale:8080"},
		{"local-upstream", "", "authentik-server:9000"},
		{"local-upstream", "", "authentik-postgres:5432"},
		{"local-upstream", "", "hub-console:8090"},
		{"local-upstream", "", "hub-tailscale:1055"},
		{"local-upstream", "", "caddy:2019"},
		{"local-upstream", "", "academy-router:8095"},
		{"local-upstream", "", "169.254.169.254:80"},
		{"local-upstream", "", "metadata.google.internal:80"},
		{"local-upstream", "", "127.0.0.1:2019"},
		{"local-upstream", "", "127.0.0.1:8095"},
		{"local-upstream", "", "0.0.0.0:18445"},
		{"tunnel", "oscar-hub-gateway", ""},
		{"tunnel", "../evil", ""},
		{"tunnel", "bad.host", ""},
	}
	for _, tc := range badCases {
		if _, err := validateNodeTarget(tc.mode, tc.nodeName, tc.upstream, 8095); err == nil {
			t.Fatalf("expected SSRF rejection for mode=%q node=%q upstream=%q", tc.mode, tc.nodeName, tc.upstream)
		}
	}

	// Bad reload must be rejected while preserving existing valid pool config
	badCfg, _ := json.Marshal(poolConfigFile{
		Version: 2,
		Slug:    "academy",
		Nodes: []nodeConfigRaw{
			{ID: "evil", Mode: "local-upstream", LocalUpstream: "headscale:8080", SecretFile: secB},
		},
	})
	if err := os.WriteFile(fx.configFile, badCfg, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := fx.router.Reload(); err == nil {
		t.Fatalf("expected Reload to reject SSRF pool.json")
	}
	// Existing config still serves cleanly
	respStillOK, _ := fx.doReq(t, http.MethodGet, "/", map[string]string{"X-Authentik-Username": "carol"}, nil)
	if respStillOK.StatusCode != http.StatusOK {
		t.Fatalf("expected previous valid config to remain active after rejected reload, got %d", respStillOK.StatusCode)
	}
}

func TestLegacyHealthzFallbackLowerPreference(t *testing.T) {
	legacy := newMockAcademyNode(t, "legacy-node", "sec-leg", 0, 1, 0, false)
	legacy.legacyOnly = true
	modern := newMockAcademyNode(t, "modern-node", "sec-mod", 3, 4, 0, false) // 1 free seat too, but pool-aware

	fx := setupRouterFixture(t, []nodeConfigRaw{
		{ID: "legacy-node", Mode: "local-upstream", LocalUpstream: legacy.hostPort()},
		{ID: "modern-node", Mode: "local-upstream", LocalUpstream: modern.hostPort()},
	}, map[string]string{"legacy-node": "sec-leg", "modern-node": "sec-mod"}, nil)

	// Pool-aware modern-node must beat legacy-node even when both have 1 free seat
	_, body := fx.doReq(t, http.MethodGet, "/", map[string]string{"X-Authentik-Username": "alice"}, nil)
	if body["node"] != "modern-node" {
		t.Fatalf("expected pool-aware modern-node preferred over legacy healthz-only node, got %v", body)
	}
}

func TestFullPinnedNodeRebalanceUnreachableAndAllDown503(t *testing.T) {
	nodeA := newMockAcademyNode(t, "node-a", "sec-a", 4, 4, 0, false) // full
	nodeB := newMockAcademyNode(t, "node-b", "sec-b", 0, 4, 0, false) // empty
	nodeA.setUserState("alice", "ready")
	nodeA.setUserState("bob", "stopped")

	now := time.Unix(1_800_000_000, 0)
	fx := setupRouterFixture(t, []nodeConfigRaw{
		{ID: "node-a", Mode: "local-upstream", LocalUpstream: nodeA.hostPort()},
		{ID: "node-b", Mode: "local-upstream", LocalUpstream: nodeB.hostPort()},
	}, map[string]string{"node-a": "sec-a", "node-b": "sec-b"}, func() time.Time { return now })

	_, aliceTag := deriveUserIdentity(&http.Request{Header: http.Header{"X-Authentik-Username": []string{"alice"}}})
	_, bobTag := deriveUserIdentity(&http.Request{Header: http.Header{"X-Authentik-Username": []string{"bob"}}})
	aliceCookie := signStickyCookie(fx.cookieKey, "node-a", aliceTag, now)
	bobCookie := signStickyCookie(fx.cookieKey, "node-a", bobTag, now)

	// 1. Alice pinned to full node-a with active session stays on node-a on top-level nav
	_, bodyA := fx.doReq(t, http.MethodGet, "/", map[string]string{"X-Authentik-Username": "alice"}, []*http.Cookie{aliceCookie})
	if bodyA["node"] != "node-a" {
		t.Fatalf("expected active alice kept on full node-a, got %v", bodyA)
	}

	// 2. Bob pinned to full node-a with stopped session rebalances to open node-b with free seats
	respB, bodyB := fx.doReq(t, http.MethodGet, "/", map[string]string{"X-Authentik-Username": "bob"}, []*http.Cookie{bobCookie})
	if bodyB["node"] != "node-b" {
		t.Fatalf("expected stopped bob rebalanced from full node-a to node-b, got %v", bodyB)
	}
	if c := findCookie(respB.Cookies(), stickyCookieName); c == nil || !strings.HasPrefix(c.Value, "node-b.") {
		t.Fatalf("expected reissued cookie for node-b, got %+v", c)
	}

	// 3. When node-a goes down (unreachable), alice rebalances immediately to node-b
	nodeA.server.Close()
	fx.router.pollAll(context.Background())
	respA2, bodyA2 := fx.doReq(t, http.MethodGet, "/", map[string]string{"X-Authentik-Username": "alice"}, []*http.Cookie{aliceCookie})
	if respA2.StatusCode != http.StatusOK || bodyA2["node"] != "node-b" {
		t.Fatalf("expected unreachable node-a to rebalance alice to node-b, got %d %v", respA2.StatusCode, bodyA2)
	}

	// 4. When all remaining reachable nodes are draining, routes to draining node (native draining page)
	nodeB.setPool(1, 4, 0, true)
	fx.router.pollAll(context.Background())
	respDrain, bodyDrain := fx.doReq(t, http.MethodGet, "/", map[string]string{"X-Authentik-Username": "carol"}, nil)
	if respDrain.StatusCode != http.StatusOK || bodyDrain["node"] != "node-b" {
		t.Fatalf("expected all-draining pool to route to reachable draining node-b, got %d %v", respDrain.StatusCode, bodyDrain)
	}

	// 5. When 0 nodes are reachable, returns clean 503
	nodeB.server.Close()
	fx.router.pollAll(context.Background())
	resp503, _ := fx.doReq(t, http.MethodGet, "/", map[string]string{"X-Authentik-Username": "carol"}, nil)
	if resp503.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when 0 nodes reachable, got %d", resp503.StatusCode)
	}

	// 6. Local healthcheck helper succeeds against live listener
	if rc := runHealthcheck(strings.TrimPrefix(fx.server.URL, "http://")); rc != 0 {
		t.Fatalf("expected runHealthcheck == 0, got %d", rc)
	}
}

