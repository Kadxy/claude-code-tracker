package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// BunProbeReport captures official Bun's black-box TLS ClientHello across default and
// hardened TLS curve/cipher stacks:
//   - fetch, fetch-p384 (X25519MLKEM768:P-384:P-256), fetch-strict (ALL:!kRSA + X25519MLKEM768:P-384)
//   - node-https-alpn, node-https-alpn-p384 (X25519MLKEM768:P-384:P-256), node-https (no ALPN)
type BunProbeReport struct {
	BunVersion string                  `json:"bunVersion"`
	ProbedAt   string                  `json:"probedAt"`
	Stacks     map[string]*CapturedTLS `json:"stacks"`
	Hashes     []string                `json:"structuralHashes"`
}

func runBunProbe(bunBin, expectedVer string) (*BunProbeReport, error) {
	tmpDir, err := os.MkdirTemp("", "bun-tls-probe-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	ca, err := NewEphemeralCA(tmpDir)
	if err != nil {
		return nil, err
	}
	leaf, err := ca.LeafCert("localhost")
	if err != nil {
		return nil, err
	}

	// Detect exact `bun --version`
	verOut, err := exec.Command(bunBin, "--version").CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("bun --version failed: %w (%s)", err, strings.TrimSpace(string(verOut)))
	}
	actualVer := strings.TrimSpace(string(verOut))
	if actualVer == "" {
		actualVer = expectedVer
	}

	// Start 1 local TLS listener per stack so mapping stack -> ClientHello is unambiguous.
	stacks := []string{
		"fetch",
		"fetch-p384",
		"fetch-strict",
		"node-https-alpn",
		"node-https-alpn-p384",
		"node-https",
	}
	ports := make(map[string]int, len(stacks))
	captured := make(map[string]*CapturedTLS, len(stacks))
	var mu sync.Mutex
	var listeners []net.Listener

	for _, stackName := range stacks {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		listeners = append(listeners, ln)
		ports[stackName] = ln.Addr().(*net.TCPAddr).Port

		go func(name string, l net.Listener) {
			for {
				conn, err := l.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					fp, replayConn, err := PeekClientHello(c)
					if err == nil && fp != nil {
						mu.Lock()
						if _, exists := captured[name]; !exists {
							captured[name] = &CapturedTLS{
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
							}
						}
						mu.Unlock()
					}
					// Complete TLS handshake cleanly so bun exits immediately without retries.
					tc := tls.Server(replayConn, &tls.Config{
						Certificates: []tls.Certificate{leaf},
						MinVersion:   tls.VersionTLS12,
						NextProtos:   []string{"http/1.1"},
					})
					if tc.Handshake() == nil {
						_, _ = tc.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"))
						_ = tc.Close()
					}
				}(conn)
			}
		}(stackName, ln)
	}
	defer func() {
		for _, l := range listeners {
			_ = l.Close()
		}
	}()

	scriptPath := filepath.Join(tmpDir, "self-probe.mjs")
	js := fmt.Sprintf(`
import https from "node:https";

async function probeFetch(port, extraTls) {
  try {
    await fetch("https://localhost:" + port + "/", {
      tls: { rejectUnauthorized: false, ...(extraTls || {}) },
    });
  } catch {}
}

async function probeNode(port, withAlpn, extraTls) {
  return new Promise((resolve) => {
    try {
      const opts = {
        host: "127.0.0.1",
        port,
        path: "/",
        servername: "localhost",
        rejectUnauthorized: false,
        ...(extraTls || {}),
      };
      if (withAlpn) {
        opts.ALPNProtocols = ["http/1.1"];
      }
      const req = https.request(opts, (res) => {
        res.resume();
        res.on("end", resolve);
      });
      req.on("error", resolve);
      req.end();
    } catch {
      resolve();
    }
  });
}

await probeFetch(%d);
await probeFetch(%d, { ecdhCurve: "X25519MLKEM768:P-384:P-256" });
await probeFetch(%d, { ecdhCurve: "X25519MLKEM768:P-384", ciphers: "ALL:!kRSA" });
await probeNode(%d, true);
await probeNode(%d, true, { ecdhCurve: "X25519MLKEM768:P-384:P-256" });
await probeNode(%d, false);
`,
		ports["fetch"],
		ports["fetch-p384"],
		ports["fetch-strict"],
		ports["node-https-alpn"],
		ports["node-https-alpn-p384"],
		ports["node-https"],
	)

	if err := os.WriteFile(scriptPath, []byte(js), 0o600); err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bunBin, scriptPath)
	cmd.Env = append(baseEnvForChild(tmpDir), "NODE_EXTRA_CA_CERTS="+ca.CertPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("bun self-probe failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}

	mu.Lock()
	defer mu.Unlock()
	hashSet := make(map[string]bool)
	for _, c := range captured {
		hashSet[c.StructuralHash] = true
	}
	hashes := sortedKeys(hashSet)
	sort.Strings(hashes)

	return &BunProbeReport{
		BunVersion: actualVer,
		ProbedAt:   time.Now().UTC().Format(time.RFC3339),
		Stacks:     captured,
		Hashes:     hashes,
	}, nil
}
