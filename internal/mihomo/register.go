package mihomo

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// This file owns WARP account creation, so a deployment never needs usque or
// any other external binary: the gateway registers the devices itself and
// mihomo only has to carry traffic.
//
// Registration is two calls, in this order:
//
//	POST  /v0a4471/reg           creates the device and returns its token
//	PATCH /v0a4471/reg/<device>  enrolls the secp256r1 key, switches the device
//	                             to masque and returns the peer configuration
//
// Step two is what makes the device usable by mihomo's masque outbound: MASQUE
// authenticates with a client certificate, so the enrolled key must be EC
// P-256. A device that stops after step one is a WireGuard device and mihomo
// rejects it.
const (
	regAPIBase          = "https://api.cloudflareclient.com"
	regAPIVersion       = "v0a4471"
	regKeyTypeWireGuard = "curve25519"
	regTunnelWireGuard  = "wireguard"
	regKeyTypeMasque    = "secp256r1"
	regTunnelMasque     = "masque"
	// masqueDefaultEndpoint is used when the API omits the v4 endpoint.
	masqueDefaultEndpoint = "162.159.198.2"
	// masqueSNI is the name mihomo must present; Cloudflare routes on it.
	masqueSNI = "consumer-masque.cloudflareclient.com"
	// regUserAgent and regClientVersion mirror the official Android client.
	regUserAgent     = "WARP for Android"
	regClientVersion = "a-6.35-4471"
)

// Account is one registered WARP device in the shape mihomo needs.
type Account struct {
	ID                string    `json:"id"`
	AccessToken       string    `json:"access_token"`
	PrivateKey        string    `json:"private_key"`      // SEC1 DER, base64
	EndpointPublicKey string    `json:"endpoint_pub_key"` // PKIX PEM
	EndpointV4        string    `json:"endpoint_v4"`
	IPv4              string    `json:"ipv4"`
	IPv6              string    `json:"ipv6"`
	RegisteredAt      time.Time `json:"registered_at"`
	RegisteredFrom    string    `json:"registered_from,omitempty"`
}

// RateLimitedError reports the registration rate limit Cloudflare applies per
// source address: about six devices per minute, recovering after a minute.
type RateLimitedError struct{ Status int }

func (e RateLimitedError) Error() string {
	return fmt.Sprintf("warp registration rate limited (HTTP %d)", e.Status)
}

// Registrar creates WARP devices. It is safe for concurrent use but Cloudflare
// rate limits by source address, so callers register one at a time.
type Registrar struct {
	client *http.Client
	// base overrides the API endpoint. It is only changed by tests: a proxied
	// registration replaces the transport, which would otherwise discard the
	// address the caller pinned the registrar to.
	base string
}

// apiBase is the endpoint this registrar talks to.
func (r *Registrar) apiBase() string {
	if r.base != "" {
		return r.base
	}
	return regAPIBase
}

// NewRegistrar returns a registrar; a nil client gets a copy of the controller
// client's transport with a longer timeout, since registration may be slow.
func NewRegistrar(client *http.Client) *Registrar {
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	return &Registrar{client: client}
}

// Register creates one masque-capable device named name.
func (r *Registrar) Register(ctx context.Context, name string) (Account, error) {
	return r.register(ctx, name)
}

// RegisterVia creates the device through a SOCKS5 listener, usually one of the
// front-only registration listeners, so the request reaches Cloudflare from that
// node's address: the per-address quota is then spent per region instead of
// being burnt from this host in one burst.
func (r *Registrar) RegisterVia(ctx context.Context, name, proxyAddr string) (Account, error) {
	proxyAddr = strings.TrimSpace(proxyAddr)
	if proxyAddr == "" {
		return r.register(ctx, name)
	}
	// Copy the registrar and swap only the transport: everything else (endpoint,
	// headers, timeouts) has to stay exactly as the direct path uses it.
	proxied := *r
	proxied.client = socksClient(proxyAddr)
	account, err := proxied.register(ctx, name)
	if err != nil {
		return Account{}, err
	}
	// Record where the device was created. The address is the only durable
	// evidence of which region's quota was spent, and it is what an operator
	// checks when a region starts answering 429.
	account.RegisteredFrom = proxyAddr
	return account, nil
}

// socksClient routes every TCP connection through proxyAddr. TLS and HTTP/2 are
// negotiated by the transport after the CONNECT, so only the dial differs.
func socksClient(proxyAddr string) *http.Client {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialSOCKS5(ctx, proxyAddr, addr)
		},
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        4,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: 20 * time.Second,
	}
	return &http.Client{Timeout: 25 * time.Second, Transport: transport}
}

// register performs the two-step enrollment every caller ends up in.
func (r *Registrar) register(ctx context.Context, name string) (Account, error) {
	// Step 1: the account. The key slot only needs 32 random bytes here; the
	// real key is enrolled in step 2.
	placeholder := make([]byte, 32)
	if _, err := rand.Read(placeholder); err != nil {
		return Account{}, fmt.Errorf("generate placeholder key: %w", err)
	}
	serial := make([]byte, 8)
	if _, err := rand.Read(serial); err != nil {
		return Account{}, fmt.Errorf("generate serial number: %w", err)
	}
	create := map[string]any{
		"key":           base64.StdEncoding.EncodeToString(placeholder),
		"install_id":    "",
		"fcm_token":     "",
		"tos":           time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		"model":         "PC",
		"serial_number": hex.EncodeToString(serial),
		"os_version":    "",
		"key_type":      regKeyTypeWireGuard,
		"tunnel_type":   regTunnelWireGuard,
		"locale":        "en_US",
	}
	var created struct {
		ID    string `json:"id"`
		Token string `json:"token"`
	}
	if err := r.call(ctx, http.MethodPost, r.apiBase()+"/"+regAPIVersion+"/reg", create, "", &created); err != nil {
		return Account{}, err
	}
	if created.ID == "" || created.Token == "" {
		return Account{}, errors.New("warp registration returned no device id or token")
	}

	// Step 2: enroll the EC P-256 key and switch the device to masque.
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return Account{}, fmt.Errorf("generate warp key: %w", err)
	}
	sec1, err := x509.MarshalECPrivateKey(privateKey)
	if err != nil {
		return Account{}, fmt.Errorf("encode warp private key: %w", err)
	}
	pkix, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	if err != nil {
		return Account{}, fmt.Errorf("encode warp public key: %w", err)
	}
	enroll := map[string]any{
		"key":         base64.StdEncoding.EncodeToString(pkix),
		"key_type":    regKeyTypeMasque,
		"tunnel_type": regTunnelMasque,
	}
	if name = strings.TrimSpace(name); name != "" {
		enroll["name"] = name
	}
	var enrolled struct {
		Config struct {
			Peers []struct {
				PublicKey string `json:"public_key"`
				Endpoint  struct {
					V4 string `json:"v4"`
					V6 string `json:"v6"`
				} `json:"endpoint"`
			} `json:"peers"`
			Interface struct {
				Addresses struct {
					V4 string `json:"v4"`
					V6 string `json:"v6"`
				} `json:"addresses"`
			} `json:"interface"`
		} `json:"config"`
	}
	if err := r.call(ctx, http.MethodPatch, r.apiBase()+"/"+regAPIVersion+"/reg/"+created.ID, enroll, created.Token, &enrolled); err != nil {
		return Account{}, err
	}
	if len(enrolled.Config.Peers) == 0 {
		return Account{}, errors.New("warp enrollment returned no peer configuration")
	}
	peer := enrolled.Config.Peers[0]
	endpoint := peer.Endpoint.V4
	if i := strings.IndexByte(endpoint, ':'); i > 0 {
		endpoint = endpoint[:i]
	}
	if endpoint == "" {
		endpoint = masqueDefaultEndpoint
	}
	account := Account{
		ID:                created.ID,
		AccessToken:       created.Token,
		PrivateKey:        base64.StdEncoding.EncodeToString(sec1),
		EndpointPublicKey: publicKeyPEM(peer.PublicKey),
		EndpointV4:        endpoint,
		IPv4:              stripPrefix(enrolled.Config.Interface.Addresses.V4),
		IPv6:              stripPrefix(enrolled.Config.Interface.Addresses.V6),
		RegisteredAt:      time.Now().UTC(),
	}
	if account.IPv6 == "" {
		return Account{}, errors.New("warp enrollment returned no ipv6 address")
	}
	return account, nil
}

// call performs one API request and decodes the JSON body into out.
func (r *Registrar) call(ctx context.Context, method, url string, payload any, token string, out any) error {
	var body io.Reader
	if payload != nil {
		encoded, err := json.Marshal(payload)
		if err != nil {
			return fmt.Errorf("encode warp request: %w", err)
		}
		body = strings.NewReader(string(encoded))
	}
	req, err := http.NewRequestWithContext(ctx, method, url, body)
	if err != nil {
		return fmt.Errorf("build warp request: %w", err)
	}
	req.Header.Set("User-Agent", regUserAgent)
	req.Header.Set("CF-Client-Version", regClientVersion)
	req.Header.Set("Content-Type", "application/json; charset=UTF-8")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return fmt.Errorf("call warp api: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("read warp response: %w", err)
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		return RateLimitedError{Status: resp.StatusCode}
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		detail := strings.TrimSpace(string(data))
		if len(detail) > 200 {
			detail = detail[:200]
		}
		return fmt.Errorf("warp api %s %s: HTTP %d: %s", method, url, resp.StatusCode, detail)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("decode warp response: %w", err)
	}
	return nil
}

// publicKeyPEM renders the peer key as PEM, which is the form mihomo's masque
// outbound parses with x509.ParsePKIXPublicKey.
func publicKeyPEM(key string) string {
	trimmed := strings.TrimSpace(key)
	if trimmed == "" {
		return ""
	}
	if strings.Contains(trimmed, "-----BEGIN") {
		return trimmed
	}
	raw := strings.Join(strings.Fields(trimmed), "")
	der, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		if der, err = base64.RawStdEncoding.DecodeString(raw); err != nil {
			return trimmed
		}
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

// stripPrefix drops the "/32" or "/128" suffix the API returns with addresses.
func stripPrefix(address string) string {
	if i := strings.IndexByte(address, '/'); i >= 0 {
		return address[:i]
	}
	return address
}

// accountStore keeps the registered devices on disk so a restart reuses the
// same egress identities instead of registering new ones.
type accountStore struct {
	dir string
	mu  sync.Mutex
}

// deploymentFile records which host the stored accounts belong to. WARP device
// credentials are portable, so a copied data directory would otherwise make two
// gateways share one IPv6 and one rate-limit bucket; binding them to the host
// keeps each deployment on its own devices.
const deploymentFile = "deployment.json"

type deployment struct {
	Fingerprint string    `json:"fingerprint"`
	BoundAt     time.Time `json:"bound_at"`
}

func (s *accountStore) path(provider string) string {
	return s.dir + "/" + provider + ".json"
}

// deploymentFingerprint identifies this host and data directory. Hostname alone
// is not enough (containers reuse names), so the machine id is included when the
// platform provides one.
func deploymentFingerprint(dir string) string {
	host, _ := os.Hostname()
	machineID := ""
	for _, path := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
		if data, err := os.ReadFile(path); err == nil {
			machineID = strings.TrimSpace(string(data))
			if machineID != "" {
				break
			}
		}
	}
	return host + "|" + machineID + "|" + dir
}

// bind makes sure the accounts on disk belong to this deployment. It returns
// true when the stored accounts may be reused. On a first run — no marker, a
// marker from another host, or a caller-forced rebind — the account files are
// removed so every tunnel registers a fresh WARP device.
func (s *accountStore) bind(force bool) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	current := deploymentFingerprint(s.dir)
	if !force {
		if data, err := os.ReadFile(s.dir + "/" + deploymentFile); err == nil {
			var marker deployment
			if json.Unmarshal(data, &marker) == nil && marker.Fingerprint == current {
				return true, nil
			}
		}
	}
	if err := s.wipeLocked(); err != nil {
		return false, err
	}
	marker, err := json.MarshalIndent(deployment{Fingerprint: current, BoundAt: time.Now().UTC()}, "", "  ")
	if err != nil {
		return false, err
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return false, err
	}
	return false, os.WriteFile(s.dir+"/"+deploymentFile, marker, 0o600)
}

// wipeLocked deletes the stored devices, keeping the deployment marker.
func (s *accountStore) wipeLocked() error {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if name == deploymentFile || !strings.HasSuffix(name, ".json") {
			continue
		}
		if err := os.Remove(s.dir + "/" + name); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

func (s *accountStore) load(provider string) (Account, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, err := os.ReadFile(s.path(provider))
	if err != nil {
		return Account{}, false
	}
	var account Account
	if err := json.Unmarshal(data, &account); err != nil || account.PrivateKey == "" || account.IPv6 == "" {
		return Account{}, false
	}
	return account, true
}

func (s *accountStore) save(provider string, account Account) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, err := json.MarshalIndent(account, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(s.path(provider), data, 0o600)
}

// remove forgets the device stored for a provider. It is used when the device
// moves to another slot: two files holding one device would look like two
// devices to the next start, and the duplicate check would then throw one of
// them away.
func (s *accountStore) remove(provider string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.Remove(s.path(provider)); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
