package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

// PlatformProbeReport is the complete black-box telemetry output for one OS/arch target.
type PlatformProbeReport struct {
	Version        string            `json:"version"`
	CLIVersionOut  string            `json:"cliVersionOutput"`
	Platform       string            `json:"platform"`
	GOOS           string            `json:"goos"`
	GOARCH         string            `json:"goarch"`
	ProbedAt       string            `json:"probedAt"`
	ConnectHosts   []string          `json:"connectHosts"`
	TLS            []CapturedTLS     `json:"tlsFingerprints"`
	Requests       []CapturedRequest `json:"requests"`
	Summary        ProbeSummary      `json:"summary"`
	ScenarioErrors map[string]string `json:"scenarioErrors,omitempty"`
}

type ProbeSummary struct {
	StructuralHashes  []string          `json:"structuralHashes"`
	JA3Hashes         []string          `json:"ja3Hashes"`
	JA4Hashes         []string          `json:"ja4Hashes"`
	UserAgents        []string          `json:"userAgents"`
	AnthropicVersions []string          `json:"anthropicVersions"`
	AnthropicBetas    []string          `json:"anthropicBetas"`
	DefaultModels     []string          `json:"defaultModels"`
	Endpoints         []string          `json:"endpoints"`
	OAuthRefresh      *OAuthWireSummary `json:"oauthRefresh,omitempty"`
}

type OAuthWireSummary struct {
	Host              string   `json:"host"`
	Path              string   `json:"path"`
	UserAgent         string   `json:"userAgent"`
	ContentType       string   `json:"contentType"`
	TLSStructuralHash string   `json:"tlsStructuralHash"`
	TLSJA4            string   `json:"tlsJa4"`
	GrantType         string   `json:"grantType,omitempty"`
	ClientID          string   `json:"clientId,omitempty"`
	Scopes            []string `json:"scopes,omitempty"`
	ParamKeys         []string `json:"paramKeys,omitempty"`
}

func main() {
	mode := flag.String("mode", "claude", "Probe mode: claude | bun")
	claudeBin := flag.String("claude-bin", "", "Path to official Claude Code binary (mode=claude)")
	manifestPath := flag.String("manifest", "", "Optional official manifest.json path to verify binary SHA-256")
	version := flag.String("version", "", "Release version label (mode=claude)")
	platform := flag.String("platform", "", "Platform label e.g. linux-x64, darwin-arm64, win32-x64")
	bunBin := flag.String("bun-bin", "", "Path to official Bun binary (mode=bun)")
	bunVer := flag.String("bun-version", "", "Expected Bun version label (mode=bun)")
	outPath := flag.String("out", "", "Write JSON output to file instead of stdout")
	timeoutSec := flag.Int("timeout", 35, "Per-scenario timeout in seconds")
	flag.Parse()

	var result any
	var err error

	switch *mode {
	case "claude":
		if *claudeBin == "" {
			fatal("--claude-bin is required in mode=claude")
		}
		plat := *platform
		if plat == "" {
			plat = runtime.GOOS + "-" + runtime.GOARCH
		}
		if *manifestPath != "" {
			if err := verifyBinaryAgainstManifest(*claudeBin, *manifestPath, plat); err != nil {
				fatal(err.Error())
			}
		}
		result, err = runClaudeProbe(*claudeBin, *version, plat, time.Duration(*timeoutSec)*time.Second)
	case "bun":
		if *bunBin == "" {
			fatal("--bun-bin is required in mode=bun")
		}
		result, err = runBunProbe(*bunBin, *bunVer)
	default:
		fatal("unknown --mode: " + *mode)
	}
	if err != nil {
		fatal(err.Error())
	}

	raw, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		fatal(err.Error())
	}
	raw = append(raw, '\n')

	if *outPath != "" {
		if err := os.MkdirAll(filepath.Dir(*outPath), 0o755); err != nil {
			fatal(err.Error())
		}
		if err := os.WriteFile(*outPath, raw, 0o644); err != nil {
			fatal(err.Error())
		}
		fmt.Fprintf(os.Stderr, "wrote %s (%d bytes)\n", *outPath, len(raw))
	} else {
		_, _ = os.Stdout.Write(raw)
	}
}

func fatal(msg string) {
	fmt.Fprintln(os.Stderr, "ERROR:", msg)
	os.Exit(1)
}

func verifyBinaryAgainstManifest(binPath, manifestPath, platform string) error {
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		return fmt.Errorf("read manifest %s: %w", manifestPath, err)
	}
	var m struct {
		Platforms map[string]struct {
			Checksum string `json:"checksum"`
		} `json:"platforms"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return fmt.Errorf("parse manifest: %w", err)
	}
	want := strings.ToLower(strings.TrimSpace(m.Platforms[platform].Checksum))
	if want == "" {
		return fmt.Errorf("platform %q missing checksum in manifest", platform)
	}
	f, err := os.Open(binPath)
	if err != nil {
		return fmt.Errorf("open binary %s: %w", binPath, err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return fmt.Errorf("hash binary: %w", err)
	}
	got := hex.EncodeToString(h.Sum(nil))
	if got != want {
		return fmt.Errorf("SHA-256 mismatch for %s (%s): got %s, expected %s", binPath, platform, got, want)
	}
	fmt.Fprintf(os.Stderr, "SHA-256 verified OK (%s): %s\n", platform, got)
	return nil
}

func runClaudeProbe(binPath, version, platform string, timeout time.Duration) (*PlatformProbeReport, error) {
	absBin, err := filepath.Abs(binPath)
	if err != nil {
		return nil, err
	}
	binPath = absBin

	tmpRoot, err := os.MkdirTemp("", "cc-blackbox-probe-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpRoot)

	ca, err := NewEphemeralCA(tmpRoot)
	if err != nil {
		return nil, err
	}
	proxy, err := StartOfflineProxy(ca)
	if err != nil {
		return nil, err
	}
	defer proxy.Close()

	// 1. Capture `claude --version`
	verHome := filepath.Join(tmpRoot, "home-ver")
	_ = os.MkdirAll(verHome, 0o700)
	vCtx, vCancel := context.WithTimeout(context.Background(), 15*time.Second)
	vCmd := exec.CommandContext(vCtx, binPath, "--version")
	vCmd.Env = baseEnvForChild(verHome)
	vOut, _ := vCmd.CombinedOutput()
	vCancel()
	cliVerOut := strings.TrimSpace(string(vOut))

	scenarioErrors := make(map[string]string)

	// 2. Scenario A: Normal inference with valid future synthetic credentials
	proxy.SetScenario("inference")
	if err := runOneClaudeScenario(binPath, filepath.Join(tmpRoot, "home-inference"), proxy.Addr, ca.CertPath, time.Now().Add(24*time.Hour).UnixMilli(), timeout); err != nil {
		scenarioErrors["inference"] = err.Error()
	}

	// 3. Scenario B: Expired synthetic credentials to observe OAuth refresh endpoint, headers, UA, and TLS stack
	proxy.SetScenario("oauth_refresh")
	if err := runOneClaudeScenario(binPath, filepath.Join(tmpRoot, "home-refresh"), proxy.Addr, ca.CertPath, 1000, timeout); err != nil {
		scenarioErrors["oauth_refresh"] = err.Error()
	}

	// Allow in-flight background telemetry requests to settle briefly
	time.Sleep(500 * time.Millisecond)

	tlsList, reqs, hosts := proxy.Snapshot()
	if len(tlsList) == 0 {
		return nil, fmt.Errorf("no TLS ClientHello captured (cliVersion=%q, scenarioErrors=%v)", cliVerOut, scenarioErrors)
	}

	summary := buildSummary(tlsList, reqs)
	if len(scenarioErrors) == 0 {
		scenarioErrors = nil
	}
	return &PlatformProbeReport{
		Version:        version,
		CLIVersionOut:  cliVerOut,
		Platform:       platform,
		GOOS:           runtime.GOOS,
		GOARCH:         runtime.GOARCH,
		ProbedAt:       time.Now().UTC().Format(time.RFC3339),
		ConnectHosts:   hosts,
		TLS:            tlsList,
		Requests:       reqs,
		Summary:        summary,
		ScenarioErrors: scenarioErrors,
	}, nil
}

func runOneClaudeScenario(binPath, tmpHome, proxyAddr, caCertPath string, expiresAtMs int64, timeout time.Duration) error {
	cfgDir := filepath.Join(tmpHome, ".claude")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		return err
	}
	if runtime.GOOS == "windows" {
		_ = os.MkdirAll(filepath.Join(tmpHome, "AppData", "Roaming"), 0o700)
		_ = os.MkdirAll(filepath.Join(tmpHome, "AppData", "Local"), 0o700)
	}

	creds := map[string]any{
		"claudeAiOauth": map[string]any{
			"accessToken":      "sk-ant-oat01-PROBE-OFFLINE-PLACEHOLDER",
			"refreshToken":     "sk-ant-ort01-PROBE-OFFLINE-PLACEHOLDER",
			"expiresAt":        expiresAtMs,
			"scopes":           []string{"user:inference", "user:profile", "user:sessions:claude_code", "user:mcp_servers"},
			"subscriptionType": "max",
			"rateLimitTier":    "default_claude_max_5x",
		},
	}
	credsJSON, _ := json.Marshal(creds)
	if err := os.WriteFile(filepath.Join(cfgDir, ".credentials.json"), credsJSON, 0o600); err != nil {
		return err
	}

	claudeJSON := `{"hasCompletedOnboarding":true,"userID":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","machineID":"00000000-0000-4000-8000-000000000099"}`
	if err := os.WriteFile(filepath.Join(tmpHome, ".claude.json"), []byte(claudeJSON), 0o600); err != nil {
		return err
	}
	// Also write inside CLAUDE_CONFIG_DIR in case CLI checks there
	_ = os.WriteFile(filepath.Join(cfgDir, ".claude.json"), []byte(claudeJSON), 0o600)

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, binPath, "-p", "Reply with OK", "--no-session-persistence")
	cmd.Dir = tmpHome
	proxyURL := "http://" + proxyAddr
	env := append(baseEnvForChild(tmpHome),
		"CLAUDE_CONFIG_DIR="+cfgDir,
		"HTTPS_PROXY="+proxyURL,
		"HTTP_PROXY="+proxyURL,
		"https_proxy="+proxyURL,
		"http_proxy="+proxyURL,
		"NO_PROXY=",
		"no_proxy=",
		"NODE_EXTRA_CA_CERTS="+caCertPath,
		"DISABLE_AUTOUPDATER=1",
		"CLAUDE_CODE_DISABLE_AUTO_UPDATER=1",
	)
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		snippet := strings.TrimSpace(string(out))
		if len(snippet) > 300 {
			snippet = snippet[:300]
		}
		return fmt.Errorf("%v (output: %s)", err, snippet)
	}
	return nil
}

// baseEnvForChild returns a clean isolated environment while preserving OS-critical variables
// (especially SYSTEMROOT/WINDIR/COMSPEC/TEMP on Windows so Winsock and TLS work cleanly).
func baseEnvForChild(tmpHome string) []string {
	keep := []string{"PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "OS", "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE", "LANG", "LC_ALL"}
	env := []string{
		"HOME=" + tmpHome,
		"USERPROFILE=" + tmpHome,
		"TEMP=" + tmpHome,
		"TMP=" + tmpHome,
		"TMPDIR=" + tmpHome,
	}
	if runtime.GOOS == "windows" {
		env = append(env,
			"APPDATA="+filepath.Join(tmpHome, "AppData", "Roaming"),
			"LOCALAPPDATA="+filepath.Join(tmpHome, "AppData", "Local"),
		)
	}
	for _, k := range keep {
		if v := os.Getenv(k); v != "" {
			env = append(env, k+"="+v)
		}
	}
	return env
}

func buildSummary(tlsList []CapturedTLS, reqs []CapturedRequest) ProbeSummary {
	shSet := make(map[string]bool)
	ja3Set := make(map[string]bool)
	ja4Set := make(map[string]bool)
	for _, t := range tlsList {
		shSet[t.StructuralHash] = true
		ja3Set[t.JA3Hash] = true
		ja4Set[t.JA4] = true
	}

	uaSet := make(map[string]bool)
	avSet := make(map[string]bool)
	betaSet := make(map[string]bool)
	modelSet := make(map[string]bool)
	epSet := make(map[string]bool)
	var oauthSum *OAuthWireSummary

	for _, r := range reqs {
		epSet[r.Method+" https://"+r.Host+r.Path] = true
		if ua := r.Headers["user-agent"]; ua != "" {
			uaSet[ua] = true
		}
		if av := r.Headers["anthropic-version"]; av != "" {
			avSet[av] = true
		}
		for _, b := range r.AnthropicBeta {
			betaSet[b] = true
		}
		if r.BodySchema != nil && r.BodySchema.Model != "" {
			modelSet[r.BodySchema.Model] = true
		}
		if r.Method == "POST" && strings.Contains(r.Path, "/oauth/token") && oauthSum == nil {
			oauthSum = &OAuthWireSummary{
				Host:              r.Host,
				Path:              r.Path,
				UserAgent:         r.Headers["user-agent"],
				ContentType:       r.Headers["content-type"],
				TLSStructuralHash: r.TLSStructuralHash,
				TLSJA4:            r.TLSJA4,
			}
			if r.BodySchema != nil {
				oauthSum.GrantType = r.BodySchema.GrantType
				oauthSum.ClientID = r.BodySchema.ClientID
				oauthSum.Scopes = r.BodySchema.Scopes
				oauthSum.ParamKeys = r.BodySchema.TopLevelKeys
			}
		}
	}

	sum := ProbeSummary{
		StructuralHashes:  sortedKeys(shSet),
		JA3Hashes:         sortedKeys(ja3Set),
		JA4Hashes:         sortedKeys(ja4Set),
		UserAgents:        sortedKeys(uaSet),
		AnthropicVersions: sortedKeys(avSet),
		AnthropicBetas:    sortedKeys(betaSet),
		DefaultModels:     sortedKeys(modelSet),
		Endpoints:         sortedKeys(epSet),
		OAuthRefresh:      oauthSum,
	}
	sort.Strings(sum.StructuralHashes)
	return sum
}
