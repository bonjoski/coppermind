package digest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/bonjoski/coppermind/pkg/embedding"
	kitsafehttp "github.com/bonjoski/kit/safehttp"
)

const (
	// DefaultOllamaURL is the default strict loopback Ollama endpoint.
	DefaultOllamaURL = "http://127.0.0.1:11434"
	// DefaultOllamaModel is the default local Ollama model used when --model is omitted.
	DefaultOllamaModel = "gemma4"
	// DefaultOllamaTimeout caps each local Ollama synthesis HTTP request at 15 seconds.
	DefaultOllamaTimeout = 15 * time.Second
	// MaxOllamaResponseBytes caps Ollama HTTP response payloads at 256 KiB (anti-DoS).
	MaxOllamaResponseBytes = 256 * 1024
	// MaxOllamaConcurrent bounds concurrent Ollama synthesis requests to 2 workers (N=8 protection).
	MaxOllamaConcurrent = 2
)

var (
	// ErrNonLoopbackURL rejects any non-loopback, external, DNS-dependent, or metadata Ollama URL fail-closed (exit 10).
	ErrNonLoopbackURL = errors.New("digest security violation: non-loopback Ollama URL refused fail-closed (strict 127.0.0.1/::1 only)")
	// ErrOfflineBlocked rejects any network synthesis request when --offline or COPPERMIND_OFFLINE is active (exit 10).
	ErrOfflineBlocked = errors.New("digest policy violation: Ollama synthesis blocked in --offline mode")
	// ErrRedirectBlocked refuses HTTP redirects fail-closed so loopback calls can never bounce off-box.
	ErrRedirectBlocked = errors.New("digest security violation: HTTP redirect from Ollama endpoint refused fail-closed")

	ollamaSemaphore = make(chan struct{}, MaxOllamaConcurrent)
)

// PinnedLoopbackEndpoint represents a validated, DNS-free loopback endpoint pinned to 127.0.0.1 or ::1.
type PinnedLoopbackEndpoint struct {
	RawURL     string `json:"raw_url"`
	Scheme     string `json:"scheme"`
	Host       string `json:"host"`
	Port       string `json:"port"`
	PinnedIP   string `json:"pinned_ip"`
	PinnedAddr string `json:"pinned_addr"`
	Path       string `json:"path"`
}

// OllamaOptions configures optional local loopback Ollama/llama.cpp digest synthesis.
type OllamaOptions struct {
	Endpoint string
	Model    string
	Timeout  time.Duration
	Offline  bool
}

// OllamaDigestResult pairs the immutable deterministic DigestReport with sanitized local-LLM coaching.
type OllamaDigestResult struct {
	Report                 *DigestReport            `json:"report"`
	Synthesis              *DigestSynthesis         `json:"synthesis,omitempty"`
	Model                  string                   `json:"model"`
	PinnedAddress          string                   `json:"pinned_address"`
	PromptBytes            int                      `json:"prompt_bytes"`
	ImmutableTotalFindings int                      `json:"immutable_total_findings"`
	ImmutableClusters      []ImmutableClusterDigest `json:"immutable_clusters"`
	Skipped                bool                     `json:"skipped,omitempty"`
	SkipReason             string                   `json:"skip_reason,omitempty"`
}

// ValidateAndPinLoopbackURL strictly validates rawURL and pins it to 127.0.0.1 or ::1
// with zero DNS resolution, rejecting remote hosts, metadata IPs, userinfo, and exotic IP encodings.
func ValidateAndPinLoopbackURL(rawURL string) (*PinnedLoopbackEndpoint, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: empty URL", ErrNonLoopbackURL)
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid URL: %v", ErrNonLoopbackURL, err)
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("%w: unsupported scheme %q", ErrNonLoopbackURL, u.Scheme)
	}
	if u.User != nil {
		return nil, fmt.Errorf("%w: userinfo in URL is forbidden", ErrNonLoopbackURL)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("%w: query/fragment in Ollama URL is forbidden", ErrNonLoopbackURL)
	}

	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return nil, fmt.Errorf("%w: missing host", ErrNonLoopbackURL)
	}

	var pinnedIP string
	switch {
	case host == "127.0.0.1":
		pinnedIP = "127.0.0.1"
	case strings.EqualFold(host, "localhost"):
		// Pin localhost directly to 127.0.0.1 without invoking OS/network DNS.
		pinnedIP = "127.0.0.1"
	default:
		ip := net.ParseIP(host)
		if ip != nil && ip.To4() == nil && ip.Equal(net.IPv6loopback) {
			pinnedIP = "::1"
		} else {
			return nil, fmt.Errorf("%w: host %q is not strict 127.0.0.1 or ::1", ErrNonLoopbackURL, host)
		}
	}

	port := strings.TrimSpace(u.Port())
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	portNum, err := strconv.Atoi(port)
	if err != nil || portNum < 1 || portNum > 65535 {
		return nil, fmt.Errorf("%w: invalid port %q", ErrNonLoopbackURL, port)
	}

	path := strings.TrimSpace(u.Path)
	switch path {
	case "", "/", "/api/chat", "/v1/chat/completions":
	default:
		return nil, fmt.Errorf("%w: unsupported Ollama path %q", ErrNonLoopbackURL, path)
	}

	return &PinnedLoopbackEndpoint{
		RawURL:     trimmed,
		Scheme:     scheme,
		Host:       host,
		Port:       port,
		PinnedIP:   pinnedIP,
		PinnedAddr: net.JoinHostPort(pinnedIP, port),
		Path:       path,
	}, nil
}

// NewPinnedLoopbackHTTPClient builds an HTTP client that disables proxies, blocks all HTTP redirects,
// bypasses DNS by dialing pinned.PinnedAddr directly, and verifies the target IP at socket Control time.
func NewPinnedLoopbackHTTPClient(pinned *PinnedLoopbackEndpoint, timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = DefaultOllamaTimeout
	}
	checkExactLoopback := func(address string) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return fmt.Errorf("%w: invalid dial target %q", ErrNonLoopbackURL, address)
		}
		addr, err := netip.ParseAddr(host)
		if err != nil {
			return fmt.Errorf("%w: non-IP dial target %q", ErrNonLoopbackURL, address)
		}
		// Reject 127.0.0.2-127.255.255.254 and ::ffff:127.0.0.1; permit strictly 127.0.0.1 or ::1.
		if addr.Is4In6() || (addr != netip.AddrFrom4([4]byte{127, 0, 0, 1}) && addr != netip.IPv6Loopback()) {
			return fmt.Errorf("%w: socket dial refused for %s", ErrNonLoopbackURL, host)
		}
		return nil
	}
	dialer := &net.Dialer{
		Timeout: 5 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			if err := kitsafehttp.LoopbackControl(network, address, c); err != nil {
				return fmt.Errorf("%w: %w", ErrNonLoopbackURL, err)
			}
			return checkExactLoopback(address)
		},
	}

	transport := &http.Transport{
		Proxy: nil, // Never route loopback traffic through HTTP_PROXY / HTTPS_PROXY.
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			if pinned == nil {
				return nil, fmt.Errorf("%w: nil pinned endpoint", ErrNonLoopbackURL)
			}
			if err := checkExactLoopback(pinned.PinnedAddr); err != nil {
				return nil, err
			}
			return dialer.DialContext(ctx, "tcp", pinned.PinnedAddr)
		},
		DisableKeepAlives: true,
	}

	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return ErrRedirectBlocked
		},
	}
}

// SynthesizeDigestWithOllama runs optional coaching synthesis against a strictly pinned
// 127.0.0.1/::1 Ollama/llama.cpp endpoint while keeping deterministic ChainFinding counts immutable.
func SynthesizeDigestWithOllama(ctx context.Context, report *DigestReport, opts OllamaOptions) (*OllamaDigestResult, error) {
	if opts.Offline || embedding.IsOfflineEnv() {
		return nil, ErrOfflineBlocked
	}
	if report == nil {
		return nil, fmt.Errorf("digest report is required")
	}

	endpoint := strings.TrimSpace(opts.Endpoint)
	if endpoint == "" {
		endpoint = DefaultOllamaURL
	}
	pinned, err := ValidateAndPinLoopbackURL(endpoint)
	if err != nil {
		return nil, err
	}

	model := sanitizeSingleLineBounded(opts.Model, 128)
	if model == "" {
		model = DefaultOllamaModel
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultOllamaTimeout
	}

	claims := extractClusterCountClaims(report)
	if report.TotalFindings == 0 || len(report.Clusters) == 0 {
		return &OllamaDigestResult{
			Report:                 report,
			Model:                  model,
			PinnedAddress:          pinned.PinnedAddr,
			PromptBytes:            0,
			ImmutableTotalFindings: 0,
			ImmutableClusters:      []ImmutableClusterDigest{},
			Skipped:                true,
			SkipReason:             "no_chain_findings_in_window",
		}, nil
	}

	sysPrompt, userPrompt, promptBytes := BuildDigestPromptPacket(report)

	// Serialize concurrent Ollama queries through a bounded 2-worker semaphore.
	select {
	case ollamaSemaphore <- struct{}{}:
		defer func() { <-ollamaSemaphore }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	client := NewPinnedLoopbackHTTPClient(pinned, timeout)
	rawReply, err := callLoopbackChatAPI(reqCtx, client, pinned, model, sysPrompt, userPrompt)
	if err != nil {
		return nil, err
	}

	synthesis, err := ParseAndSanitizeDigestSynthesis(rawReply)
	if err != nil {
		return nil, err
	}

	immutable := MergeImmutableDigestCounts(claims, synthesis)
	return &OllamaDigestResult{
		Report:                 report,
		Synthesis:              synthesis,
		Model:                  model,
		PinnedAddress:          pinned.PinnedAddr,
		PromptBytes:            promptBytes,
		ImmutableTotalFindings: report.TotalFindings,
		ImmutableClusters:      immutable,
	}, nil
}

type ollamaChatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type ollamaChatRequest struct {
	Model    string              `json:"model"`
	Messages []ollamaChatMessage `json:"messages"`
	Stream   bool                `json:"stream"`
	Format   string              `json:"format,omitempty"`
}

type ollamaChatResponse struct {
	Message struct {
		Content string `json:"content"`
	} `json:"message"`
	Choices []struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
	} `json:"choices"`
	Error string `json:"error,omitempty"`
}

func callLoopbackChatAPI(
	ctx context.Context,
	client *http.Client,
	pinned *PinnedLoopbackEndpoint,
	model, sysPrompt, userPrompt string,
) (string, error) {
	paths := []string{pinned.Path}
	if pinned.Path == "" || pinned.Path == "/" {
		paths = []string{"/api/chat", "/v1/chat/completions"}
	}

	var lastErr error
	for idx, path := range paths {
		reqBody := ollamaChatRequest{
			Model: model,
			Messages: []ollamaChatMessage{
				{Role: "system", Content: sysPrompt},
				{Role: "user", Content: userPrompt},
			},
			Stream: false,
		}
		if path == "/api/chat" {
			reqBody.Format = "json"
		}
		payload, err := json.Marshal(reqBody)
		if err != nil {
			return "", err
		}

		targetURL := fmt.Sprintf("%s://%s%s", pinned.Scheme, pinned.PinnedAddr, path)
		httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(payload))
		if err != nil {
			return "", err
		}
		httpReq.ContentLength = int64(len(payload))
		httpReq.Header.Set("Content-Type", "application/json")

		resp, err := client.Do(httpReq)
		if err != nil {
			if errors.Is(err, ErrRedirectBlocked) || errors.Is(err, ErrNonLoopbackURL) {
				return "", err
			}
			return "", fmt.Errorf("loopback Ollama request failed: %w", err)
		}

		body, readErr := kitsafehttp.ReadBounded(resp.Body, MaxOllamaResponseBytes)
		_ = resp.Body.Close()
		if readErr != nil {
			if errors.Is(readErr, kitsafehttp.ErrBodyTooLarge) {
				return "", fmt.Errorf("ollama response exceeded %d byte cap", MaxOllamaResponseBytes)
			}
			return "", fmt.Errorf("failed reading Ollama response: %w", readErr)
		}

		if resp.StatusCode == http.StatusNotFound && idx < len(paths)-1 {
			lastErr = fmt.Errorf("ollama endpoint %s returned HTTP 404", path)
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return "", fmt.Errorf("ollama returned HTTP %d", resp.StatusCode)
		}

		var parsed ollamaChatResponse
		if err := json.Unmarshal(body, &parsed); err != nil {
			return "", fmt.Errorf("failed decoding Ollama JSON response: %w", err)
		}
		if parsed.Error != "" {
			return "", fmt.Errorf("ollama error: %s", sanitizeSingleLineBounded(parsed.Error, 256))
		}
		if strings.TrimSpace(parsed.Message.Content) != "" {
			return parsed.Message.Content, nil
		}
		if len(parsed.Choices) > 0 && strings.TrimSpace(parsed.Choices[0].Message.Content) != "" {
			return parsed.Choices[0].Message.Content, nil
		}
		return "", fmt.Errorf("ollama returned empty message content")
	}

	if lastErr != nil {
		return "", lastErr
	}
	return "", fmt.Errorf("ollama request failed")
}
