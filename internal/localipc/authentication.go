package localipc

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/intern_ali/aegismcp/internal/config"
)

const (
	modeHeader     = "X-Aegis-Mode"
	proofHeader    = "X-Aegis-Server-Proof"
	nonceHeader    = "X-Aegis-Nonce"
	timeHeader     = "X-Aegis-Time"
	proofPrefix    = "Aegis-HMAC "
	instanceHeader = "X-Aegis-Instance"
)

func validMode(mode config.ExecutionMode) bool {
	return mode == config.ModeBroker || mode == config.ModeObserve || mode == config.ModeEnforce
}

func mac(token, value string) string {
	hash := hmac.New(sha256.New, []byte(token))
	hash.Write([]byte(value))
	return hex.EncodeToString(hash.Sum(nil))
}

func requestProof(token string, request *http.Request) string {
	return mac(token, strings.Join([]string{"aegis-ipc-request-v1", request.Method, request.URL.Path,
		request.Header.Get(modeHeader), request.Header.Get(nonceHeader), request.Header.Get(timeHeader), request.Header.Get(instanceHeader)}, "\n"))
}

func responseProof(token string, request *http.Request, actual config.ExecutionMode, status int, instance string) string {
	return mac(token, strings.Join([]string{"aegis-ipc-response-v1", request.Method, request.URL.Path,
		request.Header.Get(modeHeader), string(actual), request.Header.Get(nonceHeader), request.Header.Get(timeHeader), strconv.Itoa(status), instance}, "\n"))
}

func equalProof(actual, expected string) bool {
	provided, err := hex.DecodeString(actual)
	if err != nil || len(provided) != sha256.Size {
		return false
	}
	wanted, _ := hex.DecodeString(expected)
	return hmac.Equal(provided, wanted)
}

func (h *Handler) authenticate(request *http.Request) bool {
	if h.Token == "" || h.instance == "" || !validMode(config.ExecutionMode(request.Header.Get(modeHeader))) || !strings.HasPrefix(request.Header.Get("Authorization"), proofPrefix) {
		return false
	}
	if (request.Method == http.MethodPost && request.Header.Get(instanceHeader) != h.instance) || (request.Method == http.MethodHead && request.Header.Get(instanceHeader) != "") {
		return false
	}
	stamp, err := strconv.ParseInt(request.Header.Get(timeHeader), 10, 64)
	now := time.Now().Unix()
	if err != nil || stamp < now-30 || stamp > now+5 {
		return false
	}
	nonce := request.Header.Get(nonceHeader)
	decoded, err := hex.DecodeString(nonce)
	if err != nil || len(decoded) != 32 || !equalProof(strings.TrimPrefix(request.Header.Get("Authorization"), proofPrefix), requestProof(h.Token, request)) {
		return false
	}
	h.nonceMu.Lock()
	defer h.nonceMu.Unlock()
	key := strings.ToLower(nonce)
	if expiry, exists := h.nonces[key]; exists && expiry >= now {
		return false
	}
	if len(h.nonces) >= 4096 {
		for used, expiry := range h.nonces {
			if expiry < now {
				delete(h.nonces, used)
			}
		}
		if len(h.nonces) >= 4096 {
			return false
		}
	}
	if h.nonces == nil {
		h.nonces = make(map[string]int64)
	}
	h.nonces[key] = stamp + 31
	return true
}

func signRequest(request *http.Request, token string, expected config.ExecutionMode) error {
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return fmt.Errorf("localipc: authentication nonce unavailable")
	}
	request.Header.Set(modeHeader, string(expected))
	request.Header.Set(nonceHeader, hex.EncodeToString(nonce))
	request.Header.Set(timeHeader, strconv.FormatInt(time.Now().Unix(), 10))
	request.Header.Set("Authorization", proofPrefix+requestProof(token, request))
	return nil
}

func verifyResponse(response *http.Response, token string, expected config.ExecutionMode) error {
	if response.StatusCode != http.StatusOK {
		if response.StatusCode == http.StatusConflict {
			return fmt.Errorf("localipc: expected execution mode does not match the persistent service")
		}
		return fmt.Errorf("localipc: bridge refused (%d)", response.StatusCode)
	}
	return verifyHeaderProof(response.Header, response.Request, token, expected, response.StatusCode)
}

func verifyHeaderProof(header http.Header, request *http.Request, token string, expected config.ExecutionMode, status int) error {
	actual := config.ExecutionMode(header.Get(modeHeader))
	instance := header.Get(instanceHeader)
	decoded, err := hex.DecodeString(instance)
	if err != nil || len(decoded) != 32 || request == nil || (request.Method == http.MethodPost && instance != request.Header.Get(instanceHeader)) || actual != expected || !equalProof(header.Get(proofHeader), responseProof(token, request, actual, status, instance)) {
		return fmt.Errorf("localipc: service identity or execution mode verification failed")
	}
	return nil
}

// BridgeWithMode authenticates both roles using domain-separated nonce/HMAC
// proofs. A HEAD preflight validates the service and exact expected mode before
// reading stdin. No raw role token is sent to a potential loopback port squatter.
// This does not isolate malicious applications running under the same OS user.
func BridgeWithMode(ctx context.Context, baseURL, token string, expected config.ExecutionMode, input io.Reader, output io.Writer) error {
	endpoint, err := url.Parse(baseURL)
	if err != nil || endpoint.Scheme != "http" || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" || (endpoint.Path != "" && endpoint.Path != "/") || !validMode(expected) || strings.TrimSpace(token) == "" {
		return fmt.Errorf("localipc: invalid bridge configuration")
	}
	address := net.ParseIP(endpoint.Hostname())
	if address == nil || !address.IsLoopback() {
		return fmt.Errorf("localipc: bridge destination must be a loopback IP")
	}
	endpoint.Path = "/internal/mcp"
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: time.Minute}
	transport := &http.Transport{Proxy: nil, DialContext: dialer.DialContext, ResponseHeaderTimeout: 5 * time.Second, MaxResponseHeaderBytes: 16 * 1024}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	preflight, err := http.NewRequestWithContext(ctx, http.MethodHead, endpoint.String(), nil)
	if err != nil {
		return err
	}
	if err := signRequest(preflight, token, expected); err != nil {
		return err
	}
	response, err := client.Do(preflight)
	if err != nil {
		return fmt.Errorf("localipc: persistent service authentication unavailable")
	}
	err = verifyResponse(response, token, expected)
	instance := response.Header.Get(instanceHeader)
	response.Body.Close()
	if err != nil {
		return err
	}
	streamContext, cancel := context.WithCancel(ctx)
	defer cancel()
	ready := make(chan struct{})
	request, err := http.NewRequestWithContext(streamContext, http.MethodPost, endpoint.String(), io.NopCloser(authenticatedInput{streamContext, ready, input}))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/x-ndjson")
	request.Header.Set(instanceHeader, instance)
	request.Header.Set("Expect", "100-continue")
	if err := signRequest(request, token, expected); err != nil {
		return err
	}
	var release sync.Once
	authTimeout := time.AfterFunc(5*time.Second, cancel)
	defer authTimeout.Stop()
	trace := &httptrace.ClientTrace{Got1xxResponse: func(code int, header textproto.MIMEHeader) error {
		if code != http.StatusContinue {
			return fmt.Errorf("localipc: unexpected service interim response")
		}
		if err := verifyHeaderProof(http.Header(header), request, token, expected, code); err != nil {
			return err
		}
		authTimeout.Stop()
		release.Do(func() { close(ready) })
		return nil
	}}
	request = request.WithContext(httptrace.WithClientTrace(streamContext, trace))
	response, err = client.Do(request)
	if err != nil {
		return fmt.Errorf("localipc: persistent service stream unavailable")
	}
	defer response.Body.Close()
	if err := verifyResponse(response, token, expected); err != nil {
		return err
	}
	if response.Header.Get("Content-Type") != "application/x-ndjson" {
		return fmt.Errorf("localipc: invalid service stream content type")
	}
	_, err = io.Copy(output, response.Body)
	return err
}

type authenticatedInput struct {
	ctx   context.Context
	ready <-chan struct{}
	input io.Reader
}

func (g authenticatedInput) Read(buffer []byte) (int, error) {
	select {
	case <-g.ctx.Done():
		return 0, g.ctx.Err()
	case <-g.ready:
		return g.input.Read(buffer)
	}
}
