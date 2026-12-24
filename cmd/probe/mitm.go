package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// EphemeralCA creates a throwaway in-memory Root CA used strictly for local offline proxy tests.
type EphemeralCA struct {
	Cert     *x509.Certificate
	Key      *rsa.PrivateKey
	CertPEM  []byte
	CertPath string

	mu    sync.Mutex
	hosts map[string]tls.Certificate
}

func NewEphemeralCA(dir string) (*EphemeralCA, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Offline-Probe-Local-CA"},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	certPath := filepath.Join(dir, "probe-ca.crt")
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		return nil, err
	}
	return &EphemeralCA{
		Cert:     cert,
		Key:      key,
		CertPEM:  certPEM,
		CertPath: certPath,
		hosts:    make(map[string]tls.Certificate),
	}, nil
}

func (ca *EphemeralCA) LeafCert(host string) (tls.Certificate, error) {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		h = "localhost"
	}
	ca.mu.Lock()
	defer ca.mu.Unlock()
	if c, ok := ca.hosts[h]; ok {
		return c, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: h},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if ip := net.ParseIP(h); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{h}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, &key.PublicKey, ca.Key)
	if err != nil {
		return tls.Certificate{}, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return tls.Certificate{}, err
	}
	certPEM := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), ca.CertPEM...)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, err
	}
	ca.hosts[h] = pair
	return pair, nil
}

// CapturedTLS holds deduplicated TLS fingerprint telemetry per StructuralHash.
type CapturedTLS struct {
	StructuralHash      string   `json:"structuralHash"`
	JA3Hash             string   `json:"ja3Hash"`
	JA3String           string   `json:"ja3String"`
	JA4                 string   `json:"ja4"`
	LegacyVersion       string   `json:"legacyVersion"`
	CipherSuites        []string `json:"cipherSuites"`
	SupportedGroups     []string `json:"supportedGroups"`
	SupportedVersions   []string `json:"supportedVersions"`
	ALPN                []string `json:"alpn"`
	SignatureAlgorithms []string `json:"signatureAlgorithms"`
	StaticExtensions    []uint16 `json:"staticExtensions"`
	ECPointFormats      []uint8  `json:"ecPointFormats"`
	PSKModes            []uint8  `json:"pskModes"`
	Hosts               []string `json:"hosts"`
	Endpoints           []string `json:"endpoints"`
	Scenarios           []string `json:"scenarios"`
}

// BodySchema stores strictly non-content protocol schema telemetry (zero prompt text, zero credentials).
type BodySchema struct {
	Format               string   `json:"format"`
	ContentEncoding      string   `json:"contentEncoding,omitempty"`
	TopLevelKeys         []string `json:"topLevelKeys,omitempty"`
	Model                string   `json:"model,omitempty"`
	Stream               *bool    `json:"stream,omitempty"`
	MetadataKeys         []string `json:"metadataKeys,omitempty"`
	MetadataUserIDFormat string   `json:"metadataUserIdFormat,omitempty"`
	MetadataUserIDKeys   []string `json:"metadataUserIdKeys,omitempty"`
	SystemBlockCount     int      `json:"systemBlockCount,omitempty"`
	BillingHeaderKeys    []string `json:"billingHeaderKeys,omitempty"`
	BillingCCVersion     string   `json:"billingCcVersion,omitempty"`
	ToolCount            int      `json:"toolCount,omitempty"`
	ServerToolTypes      []string `json:"serverToolTypes,omitempty"`
	ThinkingType         string   `json:"thinkingType,omitempty"`
	// OAuth token refresh fields
	GrantType string   `json:"grantType,omitempty"`
	ClientID  string   `json:"clientId,omitempty"`
	Scopes    []string `json:"scopes,omitempty"`
}

// CapturedRequest stores redacted black-box HTTP wire metadata for one observed endpoint call.
type CapturedRequest struct {
	Scenario          string            `json:"scenario"`
	Host              string            `json:"host"`
	Method            string            `json:"method"`
	Path              string            `json:"path"`
	QueryKeys         []string          `json:"queryKeys,omitempty"`
	TLSStructuralHash string            `json:"tlsStructuralHash,omitempty"`
	TLSJA3Hash        string            `json:"tlsJa3Hash,omitempty"`
	TLSJA4            string            `json:"tlsJa4,omitempty"`
	HeaderOrder       []string          `json:"headerOrder"`
	Headers           map[string]string `json:"headers"`
	AnthropicBeta     []string          `json:"anthropicBeta,omitempty"`
	BodySchema        *BodySchema       `json:"bodySchema,omitempty"`
}

// OfflineProxy is a 100% offline local CONNECT + MITM observer. Zero bytes leave localhost.
type OfflineProxy struct {
	CA       *EphemeralCA
	Listener net.Listener
	Addr     string

	mu           sync.Mutex
	scenario     string
	tlsByStruct  map[string]*tlsRecordAgg
	requests     []CapturedRequest
	connectHosts map[string]bool
	wg           sync.WaitGroup
}

type tlsRecordAgg struct {
	fp        *TLSFingerprint
	hosts     map[string]bool
	endpoints map[string]bool
	scenarios map[string]bool
}

func StartOfflineProxy(ca *EphemeralCA) (*OfflineProxy, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	p := &OfflineProxy{
		CA:           ca,
		Listener:     ln,
		Addr:         ln.Addr().String(),
		scenario:     "default",
		tlsByStruct:  make(map[string]*tlsRecordAgg),
		connectHosts: make(map[string]bool),
	}
	go p.serve()
	return p, nil
}

func (p *OfflineProxy) SetScenario(name string) {
	p.mu.Lock()
	p.scenario = name
	p.mu.Unlock()
}

func (p *OfflineProxy) getScenario() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.scenario
}

func (p *OfflineProxy) Close() {
	_ = p.Listener.Close()
	p.wg.Wait()
}

func (p *OfflineProxy) serve() {
	for {
		conn, err := p.Listener.Accept()
		if err != nil {
			return
		}
		p.wg.Add(1)
		go func(c net.Conn) {
			defer p.wg.Done()
			defer c.Close()
			p.handleConn(c)
		}(conn)
	}
}

func (p *OfflineProxy) handleConn(c net.Conn) {
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	if req.Method != http.MethodConnect {
		// Plain HTTP request to proxy: return 200 {} offline
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
		return
	}

	targetHost := req.Host
	if h, _, err := net.SplitHostPort(req.Host); err == nil && h != "" {
		targetHost = h
	}
	scenario := p.getScenario()

	p.mu.Lock()
	p.connectHosts[targetHost] = true
	p.mu.Unlock()

	_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")

	// Wrap buffered reader bytes (if any) back onto c
	var rawConn net.Conn = c
	if buffered := br.Buffered(); buffered > 0 {
		peeked, _ := br.Peek(buffered)
		cp := append([]byte(nil), peeked...)
		rawConn = &prefixConn{Conn: c, prefix: cp}
	}

	fp, replayConn, err := PeekClientHello(rawConn)
	if err != nil || fp == nil {
		return
	}

	p.recordTLS(fp, targetHost, "", scenario)

	leaf, err := p.CA.LeafCert(targetHost)
	if err != nil {
		return
	}
	tlsConn := tls.Server(replayConn, &tls.Config{
		Certificates: []tls.Certificate{leaf},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"http/1.1"},
	})
	if err := tlsConn.Handshake(); err != nil {
		return
	}
	defer tlsConn.Close()

	// Serve HTTP/1.1 keep-alive requests inside the offline MITM tunnel
	tbr := bufio.NewReader(tlsConn)
	for {
		_ = tlsConn.SetReadDeadline(time.Now().Add(10 * time.Second))
		headerOrder, innerReq, rawBody, err := readRawHTTPRequest(tbr)
		if err != nil {
			return
		}
		normPath := normalizeProbePath(innerReq.URL.Path)
		endpoint := innerReq.Method + " " + normPath
		p.recordTLS(fp, targetHost, endpoint, scenario)
		p.recordHTTP(scenario, targetHost, innerReq, normPath, headerOrder, rawBody, fp)

		closeConn := innerReq.Close
		if err := writeSyntheticResponse(tlsConn, targetHost, innerReq, closeConn); err != nil || closeConn {
			return
		}
	}
}

func (p *OfflineProxy) recordTLS(fp *TLSFingerprint, host, endpoint, scenario string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	agg, ok := p.tlsByStruct[fp.StructuralHash]
	if !ok {
		agg = &tlsRecordAgg{
			fp:        fp,
			hosts:     make(map[string]bool),
			endpoints: make(map[string]bool),
			scenarios: make(map[string]bool),
		}
		p.tlsByStruct[fp.StructuralHash] = agg
	}
	if host != "" {
		agg.hosts[host] = true
	}
	if endpoint != "" {
		agg.endpoints[endpoint] = true
	}
	if scenario != "" {
		agg.scenarios[scenario] = true
	}
}

// readRawHTTPRequest preserves exact wire header order before delegating body parsing to net/http.
func readRawHTTPRequest(br *bufio.Reader) ([]string, *http.Request, []byte, error) {
	var rawHead bytes.Buffer
	var order []string
	first := true
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return nil, nil, nil, err
		}
		rawHead.WriteString(line)
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "" {
			break
		}
		if first {
			first = false
			continue
		}
		if idx := strings.IndexByte(trimmed, ':'); idx > 0 {
			order = append(order, strings.ToLower(strings.TrimSpace(trimmed[:idx])))
		}
	}

	multi := io.MultiReader(bytes.NewReader(rawHead.Bytes()), br)
	req, err := http.ReadRequest(bufio.NewReader(multi))
	if err != nil {
		return nil, nil, nil, err
	}
	var body []byte
	if req.Body != nil {
		body, _ = io.ReadAll(io.LimitReader(req.Body, 4*1024*1024))
		_ = req.Body.Close()
	}
	return order, req, body, nil
}

func isSafeHeader(nameLower string) bool {
	switch nameLower {
	case "user-agent", "x-app", "anthropic-version", "anthropic-beta",
		"anthropic-dangerous-direct-browser-access",
		"accept", "accept-encoding", "content-type", "content-encoding",
		"connection", "x-stainless-lang", "x-stainless-package-version",
		"x-stainless-os", "x-stainless-arch", "x-stainless-runtime",
		"x-stainless-runtime-version", "x-stainless-helper-method",
		"x-stainless-retry-count", "x-stainless-timeout":
		return true
	}
	if strings.HasPrefix(nameLower, "x-claude-") ||
		strings.HasPrefix(nameLower, "anthropic-") ||
		strings.HasPrefix(nameLower, "x-stainless-") {
		return true
	}
	return false
}

func normalizeProbePath(p string) string {
	p = strings.ReplaceAll(p, "00000000-0000-4000-8000-000000000002", "{org_uuid}")
	p = strings.ReplaceAll(p, "00000000-0000-4000-8000-000000000001", "{account_uuid}")
	return p
}

func (p *OfflineProxy) recordHTTP(scenario, host string, req *http.Request, normPath string, headerOrder []string, rawBody []byte, fp *TLSFingerprint) {
	safeHeaders := make(map[string]string)
	var betaList []string
	for k, vals := range req.Header {
		kl := strings.ToLower(k)
		if !isSafeHeader(kl) {
			continue
		}
		// Redact dynamic per-request UUIDs in headers while preserving presence/structure
		v := strings.Join(vals, ", ")
		if kl == "x-claude-code-prompt-id" || kl == "x-client-request-id" || kl == "x-claude-code-session-id" {
			v = "<redacted-id>"
		}
		safeHeaders[kl] = v
		if kl == "anthropic-beta" {
			for _, part := range strings.Split(v, ",") {
				if t := strings.TrimSpace(part); t != "" {
					betaList = append(betaList, t)
				}
			}
		}
	}
	sort.Strings(betaList)

	var qKeys []string
	for k := range req.URL.Query() {
		qKeys = append(qKeys, k)
	}
	sort.Strings(qKeys)

	var schema *BodySchema
	if len(rawBody) > 0 {
		schema = extractBodySchema(req.URL.Path, req.Header.Get("Content-Type"), req.Header.Get("Content-Encoding"), rawBody)
	}

	rec := CapturedRequest{
		Scenario:          scenario,
		Host:              host,
		Method:            req.Method,
		Path:              normPath,
		QueryKeys:         qKeys,
		TLSStructuralHash: fp.StructuralHash,
		TLSJA3Hash:        fp.JA3Hash,
		TLSJA4:            fp.JA4,
		HeaderOrder:       headerOrder,
		Headers:           safeHeaders,
		AnthropicBeta:     betaList,
		BodySchema:        schema,
	}

	p.mu.Lock()
	p.requests = append(p.requests, rec)
	p.mu.Unlock()
}

func extractBodySchema(path, contentType, contentEncoding string, raw []byte) *BodySchema {
	body := raw
	enc := strings.ToLower(strings.TrimSpace(contentEncoding))
	if enc == "gzip" {
		if gr, err := gzip.NewReader(bytes.NewReader(raw)); err == nil {
			if dec, err2 := io.ReadAll(io.LimitReader(gr, 4*1024*1024)); err2 == nil {
				body = dec
			}
			_ = gr.Close()
		}
	}

	ct := strings.ToLower(contentType)
	// Form-urlencoded (e.g. OAuth token refresh)
	if strings.Contains(ct, "application/x-www-form-urlencoded") {
		vals, err := url.ParseQuery(string(body))
		if err != nil {
			return &BodySchema{Format: "form-invalid", ContentEncoding: enc}
		}
		s := &BodySchema{Format: "form", ContentEncoding: enc}
		for k := range vals {
			s.TopLevelKeys = append(s.TopLevelKeys, k)
		}
		sort.Strings(s.TopLevelKeys)
		s.GrantType = vals.Get("grant_type")
		s.ClientID = vals.Get("client_id")
		if sc := strings.TrimSpace(vals.Get("scope")); sc != "" {
			s.Scopes = strings.Fields(sc)
			sort.Strings(s.Scopes)
		}
		return s
	}

	// JSON
	var obj map[string]any
	if err := json.Unmarshal(body, &obj); err != nil || obj == nil {
		return &BodySchema{Format: "non-json", ContentEncoding: enc}
	}

	s := &BodySchema{Format: "json", ContentEncoding: enc}
	for k := range obj {
		s.TopLevelKeys = append(s.TopLevelKeys, k)
	}
	sort.Strings(s.TopLevelKeys)

	if v, ok := obj["model"].(string); ok {
		s.Model = v
	}
	if v, ok := obj["stream"].(bool); ok {
		b := v
		s.Stream = &b
	}
	if th, ok := obj["thinking"].(map[string]any); ok {
		if t, ok2 := th["type"].(string); ok2 {
			s.ThinkingType = t
		}
	}

	// OAuth JSON payload (e.g., /v1/oauth/token)
	if strings.Contains(path, "/oauth/token") {
		if v, ok := obj["grant_type"].(string); ok {
			s.GrantType = v
		}
		if v, ok := obj["client_id"].(string); ok {
			s.ClientID = v
		}
		if v, ok := obj["scope"].(string); ok && strings.TrimSpace(v) != "" {
			s.Scopes = strings.Fields(v)
			sort.Strings(s.Scopes)
		}
	}

	// Metadata structure (never store actual ID values)
	if meta, ok := obj["metadata"].(map[string]any); ok {
		for k := range meta {
			s.MetadataKeys = append(s.MetadataKeys, k)
		}
		sort.Strings(s.MetadataKeys)
		if uidStr, ok2 := meta["user_id"].(string); ok2 && uidStr != "" {
			var uidObj map[string]any
			if json.Unmarshal([]byte(uidStr), &uidObj) == nil && uidObj != nil {
				s.MetadataUserIDFormat = "json"
				for k := range uidObj {
					s.MetadataUserIDKeys = append(s.MetadataUserIDKeys, k)
				}
				sort.Strings(s.MetadataUserIDKeys)
			} else if strings.Contains(uidStr, "_account_") || strings.Contains(uidStr, "_session_") {
				s.MetadataUserIDFormat = "legacy_delimited"
			} else {
				s.MetadataUserIDFormat = "opaque_string"
			}
		}
	}

	// System block count + billing header key names ONLY (never copy system prompt prose)
	if sysArr, ok := obj["system"].([]any); ok {
		s.SystemBlockCount = len(sysArr)
		for _, item := range sysArr {
			m, ok2 := item.(map[string]any)
			if !ok2 {
				continue
			}
			txt, _ := m["text"].(string)
			if !strings.Contains(txt, "x-anthropic-billing-header:") {
				continue
			}
			for _, line := range strings.Split(txt, "\n") {
				line = strings.TrimSpace(line)
				if !strings.HasPrefix(line, "x-anthropic-billing-header:") {
					continue
				}
				rest := strings.TrimSpace(strings.TrimPrefix(line, "x-anthropic-billing-header:"))
				for _, kv := range strings.Split(rest, ";") {
					kv = strings.TrimSpace(kv)
					if eq := strings.IndexByte(kv, '='); eq > 0 {
						key := strings.TrimSpace(kv[:eq])
						val := strings.TrimSpace(kv[eq+1:])
						s.BillingHeaderKeys = append(s.BillingHeaderKeys, key)
						if key == "cc_version" {
							s.BillingCCVersion = val
						}
					}
				}
			}
		}
		sort.Strings(s.BillingHeaderKeys)
	}

	// Tool count + server-side tool types only (never store full tool prompt descriptions)
	if tools, ok := obj["tools"].([]any); ok {
		s.ToolCount = len(tools)
		seenTypes := make(map[string]bool)
		for _, item := range tools {
			m, ok2 := item.(map[string]any)
			if !ok2 {
				continue
			}
			if t, ok3 := m["type"].(string); ok3 && t != "" && t != "custom" {
				seenTypes[t] = true
			}
		}
		for t := range seenTypes {
			s.ServerToolTypes = append(s.ServerToolTypes, t)
		}
		sort.Strings(s.ServerToolTypes)
	}

	return s
}

func writeSyntheticResponse(w io.Writer, host string, req *http.Request, closeConn bool) error {
	connHdr := "keep-alive"
	if closeConn {
		connHdr = "close"
	}
	p := req.URL.Path

	switch {
	case req.Method == http.MethodPost && strings.HasPrefix(p, "/v1/messages") && !strings.Contains(p, "count_tokens"):
		sse := strings.Join([]string{
			"event: message_start",
			`data: {"type":"message_start","message":{"id":"msg_probe_01","type":"message","role":"assistant","model":"claude-sonnet-4-5-20250929","content":[],"stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":10,"output_tokens":1}}}`,
			"",
			"event: content_block_start",
			`data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`,
			"",
			"event: content_block_delta",
			`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"OK"}}`,
			"",
			"event: content_block_stop",
			`data: {"type":"content_block_stop","index":0}`,
			"",
			"event: message_delta",
			`data: {"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"output_tokens":2}}`,
			"",
			"event: message_stop",
			`data: {"type":"message_stop"}`,
			"",
			"",
		}, "\n")
		resp := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nContent-Length: %d\r\nConnection: %s\r\n\r\n%s", len(sse), connHdr, sse)
		_, err := io.WriteString(w, resp)
		return err

	case strings.HasPrefix(p, "/api/oauth/profile"):
		body := `{"account":{"uuid":"00000000-0000-4000-8000-000000000001","email":"probe@example.invalid","full_name":"Probe User","display_name":"Probe"},"organization":{"uuid":"00000000-0000-4000-8000-000000000002","name":"Probe Org","organization_type":"claude_max","rate_limit_tier":"default_claude_max_5x"}}`
		return writeJSONHTTP(w, 200, body, connHdr)

	case req.Method == http.MethodPost && strings.Contains(p, "/oauth/token"):
		body := `{"token_type":"Bearer","access_token":"sk-ant-oat01-PROBE-SYNTHETIC-ACCESS","refresh_token":"sk-ant-ort01-PROBE-SYNTHETIC-REFRESH","expires_in":3600,"scope":"user:inference user:profile user:sessions:claude_code user:mcp_servers"}`
		return writeJSONHTTP(w, 200, body, connHdr)

	case strings.HasPrefix(p, "/api/eval/"):
		return writeJSONHTTP(w, 200, `{"status":200,"features":{}}`, connHdr)

	case strings.HasPrefix(p, "/v1/mcp_servers"):
		return writeJSONHTTP(w, 200, `{"data":[]}`, connHdr)

	case strings.Contains(p, "count_tokens"):
		return writeJSONHTTP(w, 200, `{"input_tokens":10}`, connHdr)

	default:
		return writeJSONHTTP(w, 200, `{}`, connHdr)
	}
}

func writeJSONHTTP(w io.Writer, status int, body, connHdr string) error {
	resp := fmt.Sprintf("HTTP/1.1 %d OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: %s\r\n\r\n%s", status, len(body), connHdr, body)
	_, err := io.WriteString(w, resp)
	return err
}

func (p *OfflineProxy) Snapshot() ([]CapturedTLS, []CapturedRequest, []string) {
	p.mu.Lock()
	defer p.mu.Unlock()

	var tlsOut []CapturedTLS
	for _, agg := range p.tlsByStruct {
		fp := agg.fp
		tlsOut = append(tlsOut, CapturedTLS{
			StructuralHash:      fp.StructuralHash,
			JA3Hash:             fp.JA3Hash,
			JA3String:           fp.JA3String,
			JA4:                 fp.JA4,
			LegacyVersion:       fmt.Sprintf("0x%04x", fp.LegacyVersion),
			CipherSuites:        HexList(fp.CipherSuites),
			SupportedGroups:     HexList(fp.SupportedGroups),
			SupportedVersions:   HexList(fp.SupportedVersions),
			ALPN:                fp.ALPN,
			SignatureAlgorithms: HexList(fp.SignatureAlgorithms),
			StaticExtensions:    fp.StaticExtensions,
			ECPointFormats:      fp.ECPointFormats,
			PSKModes:            fp.PSKModes,
			Hosts:               sortedKeys(agg.hosts),
			Endpoints:           sortedKeys(agg.endpoints),
			Scenarios:           sortedKeys(agg.scenarios),
		})
	}
	sort.Slice(tlsOut, func(i, j int) bool { return tlsOut[i].StructuralHash < tlsOut[j].StructuralHash })

	reqs := append([]CapturedRequest(nil), p.requests...)
	hosts := sortedKeys(p.connectHosts)
	return tlsOut, reqs, hosts
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
