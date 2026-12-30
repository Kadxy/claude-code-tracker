package main

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func buildTestClientHello(sni string, withGREASE bool) []byte {
	var body bytes.Buffer
	// Legacy version 0x0303
	body.Write([]byte{0x03, 0x03})
	// 32 bytes random
	body.Write(make([]byte, 32))
	// Session ID (0)
	body.WriteByte(0)
	// Cipher suites
	ciphers := []uint16{0x1301, 0x1302, 0x1303, 0xc02b}
	if withGREASE {
		ciphers = append([]uint16{0x2a2a}, ciphers...)
	}
	var csBuf bytes.Buffer
	for _, c := range ciphers {
		_ = binary.Write(&csBuf, binary.BigEndian, c)
	}
	_ = binary.Write(&body, binary.BigEndian, uint16(csBuf.Len()))
	body.Write(csBuf.Bytes())
	// Compression methods
	body.Write([]byte{0x01, 0x00})

	// Extensions
	var exts bytes.Buffer
	writeExt := func(t uint16, payload []byte) {
		_ = binary.Write(&exts, binary.BigEndian, t)
		_ = binary.Write(&exts, binary.BigEndian, uint16(len(payload)))
		exts.Write(payload)
	}
	if withGREASE {
		writeExt(0x4a4a, nil)
	}
	if sni != "" {
		var sniBuf bytes.Buffer
		_ = binary.Write(&sniBuf, binary.BigEndian, uint16(3+len(sni)))
		sniBuf.WriteByte(0x00)
		_ = binary.Write(&sniBuf, binary.BigEndian, uint16(len(sni)))
		sniBuf.WriteString(sni)
		writeExt(0, sniBuf.Bytes())
	}
	// supported_groups (10)
	writeExt(10, []byte{0x00, 0x06, 0x11, 0xec, 0x00, 0x1d, 0x00, 0x17})
	// ec_point_formats (11)
	writeExt(11, []byte{0x01, 0x00})
	// signature_algorithms (13)
	writeExt(13, []byte{0x00, 0x04, 0x04, 0x03, 0x08, 0x04})
	// ALPN (16): http/1.1
	writeExt(16, []byte{0x00, 0x09, 0x08, 'h', 't', 't', 'p', '/', '1', '.', '1'})
	// supported_versions (43): TLS 1.3, TLS 1.2
	writeExt(43, []byte{0x04, 0x03, 0x04, 0x03, 0x03})
	// psk_key_exchange_modes (45)
	writeExt(45, []byte{0x01, 0x01})
	if withGREASE {
		// ephemeral padding (21) & session_ticket (35)
		writeExt(21, make([]byte, 8))
		writeExt(35, []byte{1, 2, 3})
	}

	_ = binary.Write(&body, binary.BigEndian, uint16(exts.Len()))
	body.Write(exts.Bytes())

	// Handshake header
	var hs bytes.Buffer
	hs.WriteByte(0x01)
	n := body.Len()
	hs.Write([]byte{byte(n >> 16), byte(n >> 8), byte(n)})
	hs.Write(body.Bytes())

	// TLS record header
	var rec bytes.Buffer
	rec.Write([]byte{0x16, 0x03, 0x01})
	_ = binary.Write(&rec, binary.BigEndian, uint16(hs.Len()))
	rec.Write(hs.Bytes())
	return rec.Bytes()
}

func TestParseClientHelloInvariantToGREASEAndSNI(t *testing.T) {
	a, err := ParseClientHelloRecord(buildTestClientHello("api.anthropic.com", true))
	if err != nil {
		t.Fatalf("parse A: %v", err)
	}
	b, err := ParseClientHelloRecord(buildTestClientHello("", false))
	if err != nil {
		t.Fatalf("parse B: %v", err)
	}
	if a.StructuralHash != b.StructuralHash {
		t.Fatalf("StructuralHash drifted across GREASE/SNI: %s vs %s", a.StructuralHash, b.StructuralHash)
	}
	if a.SNI != "api.anthropic.com" {
		t.Fatalf("expected SNI api.anthropic.com, got %q", a.SNI)
	}
	if len(a.JA4) == 0 || a.JA4[:6] != "t13d04" {
		t.Fatalf("unexpected JA4 for A: %q", a.JA4)
	}
	if b.JA4[:6] != "t13i04" {
		t.Fatalf("unexpected JA4 for B (no SNI): %q", b.JA4)
	}
}

func TestPeekClientHelloReplay(t *testing.T) {
	dir := t.TempDir()
	ca, err := NewEphemeralCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := ca.LeafCert("probe.local")
	if err != nil {
		t.Fatal(err)
	}

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	errCh := make(chan error, 1)
	go func() {
		fp, replay, err := PeekClientHello(c2)
		if err != nil {
			errCh <- err
			return
		}
		if fp.StructuralHash == "" || fp.JA3Hash == "" || fp.JA4 == "" {
			errCh <- err
			return
		}
		srv := tls.Server(replay, &tls.Config{Certificates: []tls.Certificate{leaf}})
		errCh <- srv.Handshake()
	}()

	cli := tls.Client(c1, &tls.Config{
		ServerName:         "probe.local",
		InsecureSkipVerify: true,
	})
	if err := cli.Handshake(); err != nil {
		t.Fatalf("client handshake failed: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("server handshake failed: %v", err)
	}
}

func TestExtractBodySchemaRedactsPromptAndIds(t *testing.T) {
	payload := `{
		"model": "claude-opus-5-6",
		"stream": true,
		"max_tokens": 1024,
		"system": [
			{"type": "text", "text": "x-anthropic-billing-header: cc_version=2.1.358; cc_entrypoint=cli; cch=deadbeef\nSUPER SECRET PROMPT TEXT"}
		],
		"metadata": {"user_id": "{\"device_id\":\"secret-dev\",\"account_uuid\":\"secret-acct\",\"session_id\":\"secret-sess\"}"},
		"tools": [{"name": "bash", "description": "secret"}, {"type": "web_search_20250305", "name": "web_search"}]
	}`
	s := extractBodySchema("/v1/messages", "application/json", "", []byte(payload))
	if s.Model != "claude-opus-5-6" {
		t.Fatalf("unexpected model: %q", s.Model)
	}
	if s.MetadataUserIDFormat != "json" || len(s.MetadataUserIDKeys) != 3 {
		t.Fatalf("unexpected metadata format: %+v", s)
	}
	if s.BillingCCVersion != "2.1.358" || len(s.BillingHeaderKeys) != 3 {
		t.Fatalf("unexpected billing keys: %+v", s)
	}
	if len(s.ServerToolTypes) != 1 || s.ServerToolTypes[0] != "web_search_20250305" {
		t.Fatalf("unexpected server tools: %+v", s.ServerToolTypes)
	}
}

func TestRunBunProbeCapturesAllSixStacksOnBun150(t *testing.T) {
	bunBin := strings.TrimSpace(os.Getenv("CGW_TEST_BUN_BIN"))
	if bunBin == "" {
		if p, err := exec.LookPath("bun"); err == nil {
			out, verErr := exec.Command(p, "--version").Output()
			if verErr == nil && strings.TrimSpace(string(out)) == "1.5.0" {
				bunBin = p
			}
		}
	}
	if bunBin == "" {
		t.Skip("pinned Bun 1.5.0 not available; set CGW_TEST_BUN_BIN to verify 6-stack Bun probe")
	}

	rep, err := runBunProbe(bunBin, "1.5.0")
	if err != nil {
		t.Fatalf("runBunProbe: %v", err)
	}

	want := map[string]string{
		"fetch":                "d731d1657410deac",
		"fetch-p384":           "6ff96ff7526d9a2a",
		"fetch-strict":         "253b15b552213685",
		"node-https-alpn":      "01321105644b5373",
		"node-https-alpn-p384": "a9476499e7128d5e",
		"node-https":           "1e8df24aafbd9e7e",
	}
	for stack, wantHash := range want {
		got := rep.Stacks[stack]
		if got == nil {
			t.Fatalf("missing stack %q in BunProbeReport", stack)
		}
		if got.StructuralHash != wantHash {
			t.Errorf("stack %q structuralHash = %q, want %q", stack, got.StructuralHash, wantHash)
		}
	}
}
