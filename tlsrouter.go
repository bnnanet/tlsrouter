package tlsrouter

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/bnnanet/tlsrouter/dnsresolver"
	"github.com/bnnanet/tlsrouter/internal/conntracker"
	"github.com/bnnanet/tlsrouter/net/tun"
	"github.com/bnnanet/tlsrouter/tabvault"
	"github.com/therootcompany/golib/net/ippolicy"

	"github.com/caddyserver/certmagic"
	"github.com/libdns/duckdns"
	"github.com/mholt/acmez/v3"
	"github.com/mholt/acmez/v3/acme"
	proxyproto "github.com/pires/go-proxyproto"
)

var ErrDoNotTerminate = fmt.Errorf("a self-terminating match was found")

var Verbose bool

var debugMux sync.Mutex

var HTTPFamilyALPNs = []string{
	"h3",
	"h2",
	"h2c",
	"http/0.9",
	"http/1.0",
	"http/1.1",
}

type ErrorNoTLSConfig string

func (e ErrorNoTLSConfig) Error() string {
	return string(e)
}

// certmagicConfigMap is a thread-safe map from domain name to *certmagic.Config.
// Entries are written once during initialization; reads may occur concurrently
// from certmagic background goroutines before initialization completes.
type certmagicConfigMap struct {
	mu sync.RWMutex
	m  map[string]*certmagic.Config
}

func newCertmagicConfigMap() *certmagicConfigMap {
	return &certmagicConfigMap{m: make(map[string]*certmagic.Config)}
}

// Get returns the certmagic.Config for domain, or nil if not set.
func (c *certmagicConfigMap) Get(domain string) *certmagic.Config {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.m[domain]
}

// SetNew stores magic for domain only if the domain is not already present.
// Returns true if stored, false if domain was already set.
func (c *certmagicConfigMap) SetNew(domain string, magic *certmagic.Config) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.m[domain]; ok {
		return false
	}
	c.m[domain] = magic
	return true
}

// resolvedService is the result of a new-domain resolution stored by resolveGroup.
type resolvedService struct {
	snialpn SNIALPN
	svc     *ConfigService
}

// Config holds the TLS routing configuration and hostname resolutions.
// Note: JSON keys are encoded in a consistent order, as per struct-order,
// and generic map keys are sorted.
type Config struct {
	Revision              string             `json:"rev,omitempty"`
	Hash                  string             `json:"hash,omitempty"`
	Handler               *http.ServeMux     `json:"-"`
	ACMEDirectoryEndpoint string             `json:"-"`
	FilePath              string             `json:"-"`
	FileTime              time.Time          `json:"-"` // from file date
	sigChan               chan os.Signal     `json:"-"`
	TabVault              *tabvault.TabVault `json:"-"`
	AdminDNS              ConfigAdmin        `json:"admin"`
	Apps                  []ConfigApp        `json:"apps"`
	certmagicStorage      certmagic.Storage  `json:"-"`
	Networks              []net.IPNet        `json:"dynamic_host_networks"`
	IPDomains             []string           `json:"dynamic_ip_domains"`
	IPs                   []net.IP           `json:"-"`
}

// ShortSHA2 is not safe for use after atomic Store()
func (c *Config) ShortSHA2() string {
	// TODO use mutex to make concurrency-safe
	rev := c.Revision
	c.Revision = ""
	hash := c.Hash
	c.Hash = ""
	defer func() {
		c.Revision = rev
		c.Hash = hash
	}()

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(c)
	h := sha256.Sum256(buf.Bytes())

	return "h" + hex.EncodeToString(h[:4])[:7]
}

func (c *Config) IsAllowedIP(ip net.IP) bool {
	for _, ipNet := range c.Networks {
		if ipNet.Contains(ip) {
			return true
		}
	}
	return false
}

func (c *Config) SetSigChan(sigChan chan os.Signal) {
	if c.sigChan != nil {
		panic(errors.New("'sigChan' can only be set once"))
	}
	c.sigChan = sigChan
}

// Save must not be called after the atomic Store()
func (c *Config) Save() error {
	hash := c.Hash
	c.Hash = ""
	defer func() {
		c.Hash = hash
	}()

	dir := filepath.Dir(c.FilePath)
	file, err := os.CreateTemp(dir, "backends-*.tmp.csv")
	if err != nil {
		return err
	}
	defer func() {
		_ = os.Remove(file.Name())
	}()

	if err := file.Chmod(0o640); err != nil {
		_ = file.Close()
		return err
	}
	if err := c.ToCSV(file); err != nil {
		_ = file.Close()
		return err
	}
	// don't wait for os cache to flush
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(file.Name(), c.FilePath); err != nil {
		return err
	}
	return nil
}

// ConfigApp describes an arbitrarily relationship between services
type ConfigApp struct {
	Label        string          `json:"label"`
	Slug         string          `json:"slug"`
	Comment      string          `json:"comment,omitempty"`
	Disabled     bool            `json:"disabled,omitempty"`
	DNSProviders []ConfigDNS     `json:"dns_providers,omitempty"`
	Services     []ConfigService `json:"services"`
}

// ConfigService defines a rule for matching domains and ALPNs to backends.
type ConfigService struct {
	Slug                   string         `json:"slug"`
	Comment                string         `json:"comment,omitempty"`
	Disabled               bool           `json:"disabled,omitempty"`
	Domains                []string       `json:"domains"`
	ALPNs                  []string       `json:"alpns,omitempty"`
	Backends               []Backend      `json:"backends"`
	CurrentBackend         *atomic.Uint32 `json:"-"`
	AllowedClientHostnames []string       `json:"allowed_client_hostnames,omitempty"`
}

func (srv *ConfigService) GenSlug() string {
	alpn := srv.ALPNs[0]
	if slices.Contains(HTTPFamilyALPNs, alpn) {
		alpn = "http"
	}
	alpn = strings.Split(alpn, "/")[0]
	domain := strings.ReplaceAll(srv.Domains[0], ".", "-")
	domain = strings.ReplaceAll(domain, "*", "wild-")
	if strings.HasPrefix(domain, "-") {
		domain = "wild-" + domain
	}

	slug := domain + "-" + alpn
	return slug
}

type ConfigAdmin struct {
	ConfigDNS
	AdminUser  string `json:"admin_username"`
	AdminToken string `json:"admin_token"`
}

// ConfigDNS defines libdns-style DNS API options
type ConfigDNS struct {
	Slug     string   `json:"slug"`
	Comment  string   `json:"comment,omitempty"`
	Disabled bool     `json:"disabled,omitempty"`
	Domains  []string `json:"domains,omitempty"`
	XDomains []string `json:"excluded_domains,omitempty"`
	API      string   `json:"api"`
	APIToken string   `json:"api_token"`
}

type ACMEDNS struct {
	Domains       []string              `json:"domains"`
	DNSProvider   certmagic.DNSProvider `json:"-"`
	DNS01Provider struct {
		API    string `json:"api"`
		Config struct {
			APIToken string `json:"api_token"`
		} `json:"config"`
	} `json:"dns01_provider"`
}

// Backend defines a proxy destination.
type Backend struct {
	Slug          string             `json:"slug"`
	Comment       string             `json:"comment,omitempty"`
	Disabled      bool               `json:"disabled,omitempty"`
	ALPNs         []string           `json:"alpns,omitempty"`
	Address       string             `json:"address"`
	Port          uint16             `json:"port"`
	Host          string             `json:"-"`
	HTTPTunnel    tun.InjectListener `json:"-"`
	PROXYProto    int                `json:"proxy_protocol,omitempty"`
	TerminateTLS  bool               `json:"terminate_tls"`
	ForceHTTP     bool               `json:"force_http,omitempty"`
	ConnectTLS    bool               `json:"connect_tls"`
	RewriteHost   string             `json:"rewrite_host,omitempty"`
	SkipTLSVerify bool               `json:"connect_insecure"`
	AuthToken     string             `json:"auth_token,omitempty"`
	// Healthy         *atomic.Bool       `json:"-"`
	// ConnectSNI      string             `json:"connect_sni,omitempty"`
	// ConnectALPNs    string             `json:"connect_alpn,omitempty"`
	// ConnectCertRootPEMs [][]byte       `json:"connect_cert_root_pems,omitempty"`
}

type SNIALPN string

func NewSNIALPN(sni, alpn string) SNIALPN {
	return SNIALPN(sni + ">" + alpn)
}

// ALPN returns the ALPN part of the SNIALPN (after ">")
func (s SNIALPN) ALPN() string {
	parts := strings.SplitN(string(s), ">", 2)
	if len(parts) < 2 {
		return "" // No ALPN part (malformed)
	}
	return parts[1]
}

// SNI returns the SNI part of the SNIALPN (before ">")
func (s SNIALPN) SNI() string {
	parts := strings.SplitN(string(s), ">", 2)
	if len(parts) < 1 {
		return "" // Shouldn't happen (empty string)
	}
	return parts[0]
}

// type Matchers map[string]ConfigService

type ListenConfig struct {
	config                atomic.Value
	newConfig             atomic.Pointer[Config]
	newMu                 sync.Mutex
	adminTunnel           tun.InjectListener
	Conns                 sync.Map
	TLSMismatches         sync.Map
	alpnsByDomain         map[string][]string
	serviceBySNIALPN      map[SNIALPN]*dnsCacheEntry
	Context               context.Context
	ACMEDirectoryEndpoint string
	issuerConfMap         map[string]*ACMEDNS
	certmagicTLSALPNOnly  *certmagic.Config
	certmagicTLSALPNMu    sync.Mutex
	certmagicConfMap      *certmagicConfigMap
	certmagicCache        *certmagic.Cache
	certmagicStorage      certmagic.Storage
	done                  chan context.Context
	Close                 func()
	netConf               net.ListenConfig
	adminServer           *http.Server
	netLn                 net.Listener
	dns                   *dnsresolver.Resolver
	IPPolicy              *ippolicy.Policy
	slowCertmagicConfMap  map[string]struct{}
	slowACMETLS1ByDomain  map[string]*Backend
	serviceMu             sync.RWMutex
	resolveGroup          singleflight.Group
	connTracker           *conntracker.Tracker
}

// TODO move to *Listener
func (lc *ListenConfig) Shutdown(ctx context.Context) {
	_ = lc.netLn.Close()
	// TODO create a context with a 5 second timeout and
	_ = lc.adminServer.Shutdown(ctx)
	if lc.IPPolicy != nil {
		if err := lc.IPPolicy.Stop(); err != nil {
			slog.Warn("shutdown failed", "component", "ip-policy", "err", err)
		}
	}
	lc.Close()
	lc.connTracker.Shutdown()
	lc.done <- ctx
}

func NewListenConfig(conf Config) *ListenConfig {
	var lc *ListenConfig
	domainMatchers, snialpnMatchers := NormalizeConfig(&conf)

	ctx, cancel := context.WithCancel(context.Background())

	certmagicStorage := conf.certmagicStorage
	if certmagicStorage == nil {
		certmagicStorage = &certmagic.FileStorage{Path: dataDir()}
	}
	certmagicCache := certmagic.NewCache(certmagic.CacheOptions{
		GetConfigForCert: func(cert certmagic.Certificate) (*certmagic.Config, error) {
			magic := lc.certmagicConfMap.Get(cert.Names[0]) // len(Names) >= 0 is guaranteed
			if magic == nil {
				lc.serviceMu.RLock()
				_, ok := lc.slowCertmagicConfMap[cert.Names[0]]
				lc.serviceMu.RUnlock()

				if !ok {
					return nil, fmt.Errorf("impossible error: pre-configured domain %q is no longer configured", strings.Join(cert.Names, ", "))
				}
				magic = lc.certmagicTLSALPNOnly
			}
			return magic, nil
		},
		Logger: certmagic.Default.Logger,
	})

	directoryEndpoint := conf.ACMEDirectoryEndpoint
	if len(directoryEndpoint) == 0 {
		// TODO staging vs prod
		// directoryEndpoint = certmagic.LetsEncryptStagingCA
		directoryEndpoint = certmagic.LetsEncryptProductionCA
	}

	lc = &ListenConfig{
		adminTunnel:           tun.NewListener(ctx),
		newMu:                 sync.Mutex{},
		Conns:                 sync.Map{},
		TLSMismatches:         sync.Map{},
		alpnsByDomain:         domainMatchers,
		serviceBySNIALPN:      snialpnMatchers,
		dns:                   dnsresolver.New(),
		connTracker:           conntracker.New(dataDir()),
		slowACMETLS1ByDomain:  make(map[string]*Backend),
		Context:               ctx,
		Close:                 cancel,
		ACMEDirectoryEndpoint: directoryEndpoint,
		issuerConfMap:         make(map[string]*ACMEDNS),
		certmagicTLSALPNOnly:  nil,
		certmagicConfMap:      newCertmagicConfigMap(),
		slowCertmagicConfMap:  make(map[string]struct{}),
		serviceMu:             sync.RWMutex{},
		certmagicStorage:      certmagicStorage,
		certmagicCache:        certmagicCache,
		done:                  make(chan context.Context),
		netConf: net.ListenConfig{
			Control: reusePort,
		},
	}
	lc.certmagicTLSALPNOnly = lc.newCertmagicTLSALPNOnly()

	// build up ACME configs
	dnsConfByDomain := make(map[string]*ConfigDNS)

	// setup admin acme
	if len(conf.AdminDNS.Domains) == 0 {
		slog.Warn("no admin domains configured")
	}
	if len(conf.AdminDNS.API) == 0 ||
		len(conf.AdminDNS.APIToken) == 0 ||
		conf.AdminDNS.Disabled {
		slog.Warn("no ACME config for admin domains", "domains", strings.Join(conf.AdminDNS.Domains, ", "))
	} else {
		newDNSTokenURI, err := conf.TabVault.ToVaultURI(conf.AdminDNS.APIToken)
		if err != nil {
			slog.Warn("admin DNS API token could not be written to vault", "err", err)
		} else if newDNSTokenURI != conf.AdminDNS.APIToken {
			conf.AdminDNS.APIToken = newDNSTokenURI
			if err := conf.Save(); err != nil {
				slog.Warn("could not save config after vault update", "err", err)
			}
		}

		configDNS := conf.AdminDNS.ConfigDNS
		adminDNS := &configDNS
		for _, domain := range conf.AdminDNS.Domains {
			dnsConfByDomain[domain] = adminDNS
		}
	}
	if len(conf.AdminDNS.AdminUser) > 0 &&
		len(conf.AdminDNS.AdminToken) > 0 {
		newAdminTokenURI, err := conf.TabVault.ToVaultURI(conf.AdminDNS.AdminToken)
		if err != nil {
			slog.Warn("admin internal API token could not be written to vault", "err", err)
		} else if newAdminTokenURI != conf.AdminDNS.AdminToken {
			conf.AdminDNS.AdminToken = newAdminTokenURI
			if err := conf.Save(); err != nil {
				slog.Warn("could not save config after vault update", "err", err)
			}
		}
	}

	// setup app acme
	emptyDNSConf := new(ConfigDNS)
	for _, app := range conf.Apps {
		appSlugs := make(map[string]string)

		// TODO
		// - check that all ACME DNS Domains are used by a service in the app
		// - check that domains aren't duplicated (for admin too)

		wildDNSConf := emptyDNSConf
		for _, dnsConf := range app.DNSProviders {
			kindOfThing, exists := appSlugs[dnsConf.Slug]
			if exists {
				slog.Warn("conflicting duplicate slug", "slug", dnsConf.Slug, "used_by", kindOfThing)
			} else {
				appSlugs[dnsConf.Slug] = "DNSConfig"
			}

			if len(dnsConf.Domains) == 0 {
				dnsConf.Domains = []string{"*"}
			}
			if wildDNSConf == emptyDNSConf {
				wildDNSConf = &dnsConf
				continue
			}
			slog.Warn("ignoring duplicate wildcard DNS provider", "slug", dnsConf.Slug, "existing", wildDNSConf.Slug)
		}

		for _, dnsConf := range app.DNSProviders {
			if len(dnsConf.XDomains) > 0 {
				if dnsConf.Domains[0] == "*" {
					for _, xdomain := range dnsConf.XDomains {
						oldDNSConf, exists := dnsConfByDomain[xdomain]
						if !exists {
							dnsConfByDomain[xdomain] = emptyDNSConf
							continue
						}
						if oldDNSConf == emptyDNSConf {
							continue
						}
						slog.Warn("ignoring domain exclude, already included", "domain", xdomain, "by", oldDNSConf.Slug)
					}
				} else {
					slog.Warn("ignoring excluded_domains for non-wildcard dns provider", "slug", dnsConf.Slug)
				}
			}
			for _, domain := range dnsConf.Domains {
				oldDNSConf, exists := dnsConfByDomain[domain]
				if !exists {
					dnsConfByDomain[domain] = &dnsConf
					continue
				}
				if oldDNSConf == emptyDNSConf {
					slog.Warn("ignoring domain exclude, already included", "domain", domain, "by", dnsConf.Slug)
					dnsConfByDomain[domain] = &dnsConf
				}
				if oldDNSConf.API == dnsConf.API &&
					oldDNSConf.APIToken == dnsConf.APIToken {
					continue
				}
				slog.Warn("duplicate dns provider", "domain", domain, "selected", oldDNSConf.Slug, "ignored", dnsConf.Slug)
			}
		}

		for _, srv := range app.Services {
			for _, domain := range srv.Domains {
				_, exists := dnsConfByDomain[domain]
				if !exists {
					dnsConfByDomain[domain] = wildDNSConf
				}
			}
		}
	}

	// build up all acme configs for all configured domains
	for domain, dnsConf := range dnsConfByDomain {
		switch dnsConf.API {
		case "":
			continue
		case "duckdns":
			apiToken := dnsConf.APIToken
			if id, ok := strings.CutPrefix(apiToken, "vault://"); ok {
				apiToken = conf.TabVault.Get(id)
			}
			lc.issuerConfMap[domain] = &ACMEDNS{
				DNSProvider: &duckdns.Provider{
					APIToken: apiToken,
				},
			}
		default:
			slog.Warn("DNS API not implemented, skipping", "api", dnsConf.API, "domain", domain)
		}
	}

	registerACMEDomain := func(domain string) error {
		// note: to stop managing a certificate:
		// lc.certmagicCache.RemoveManaged([]certmagic.SubjectIssuer{{Subject: domain}})

		var magic *certmagic.Config
		if acmeConf, hasDNSConf := lc.issuerConfMap[domain]; hasDNSConf {
			dbg("DEBUG: %s: TLS will terminate as per DNS config", domain)
			// note: would be better to have certmagic per-provider, maybe
			magic = lc.newCertmagic(acmeConf.DNSProvider)
		} else {
			dbg("DEBUG: %s: TLS will terminate with TLS-ALPN", domain)
			magic = lc.certmagicTLSALPNOnly
		}

		// SetNew is a no-op if domain was already registered; ManageSync is skipped too.
		// note: certmagic's domain array creates a config for each - it doesn't support multi-SAN
		if !lc.certmagicConfMap.SetNew(domain, magic) {
			return nil
		}
		if magic == lc.certmagicTLSALPNOnly {
			return lc.manageTLSALPNOnly(domain)
		}
		return magic.ManageSync(lc.Context, []string{domain})
	}

	for _, domain := range conf.AdminDNS.Domains {
		if err := registerACMEDomain(domain); err != nil {
			slog.Warn("could not add domain to allowlist", "domain", domain, "err", err)
			continue
		}
	}

	// if !acmeConf.Agreed {
	// 	fmt.Fprintf(os.Stderr, "warning: ToS has not been agreed to\n")
	// }

	for snialpn, entry := range snialpnMatchers {
		for beIndex, backend := range entry.service.Backends {
			if !backend.TerminateTLS {
				continue
			}

			domain := snialpn.SNI()
			if err := registerACMEDomain(domain); err != nil {
				slog.Error("could not register for ACME", "domain", domain, "err", err)
				continue
			}

			if backend.PROXYProto > 0 {
				// cannot have backend.ForceHTTP with PROXYProto
				continue
			}

			alpn := snialpn.ALPN()
			dbg("DEBUG: %s: incoming snialpn %s", domain, alpn)
			if alpn == "h2" || alpn == "h3" || alpn == "http/1.1" || backend.ForceHTTP {
				lc.setupHTTPReverseProxy(domain, &backend, conf.TabVault)
				entry.service.Backends[beIndex] = backend
			}
		}
	}

	// Now we must never modify conf again!!
	lc.StoreConfig(conf)
	return lc
}

// setupHTTPReverseProxy installs an httputil.ReverseProxy + http.Server on
// backend.HTTPTunnel so HTTP-family traffic has X-Forwarded-* re-set from the
// trusted inbound request (http.ReverseProxy.Rewrite strips them by design).
// Callers must have already chosen an HTTP-family ALPN for the backend.
func (lc *ListenConfig) setupHTTPReverseProxy(domain string, backend *Backend, vault *tabvault.TabVault) {
	backend.HTTPTunnel = tun.NewListener(lc.Context)
	var authMissing bool
	if backend.AuthToken != "" {
		if vault == nil || vault.Get(backend.AuthToken) == "" {
			authMissing = true
			slog.Error("auth token not found in vault, blocking traffic to this backend", "token", backend.AuthToken, "backend", backend.Host)
		}
	}

	target := &url.URL{
		Scheme: "http",
		Host:   backend.Host,
	}
	if backend.ConnectTLS {
		target.Scheme = "https"
	}

	proxy := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(target)
			switch strings.ToLower(backend.RewriteHost) {
			case "", "false":
				r.Out.Host = r.In.Host
			case "true":
				inHost := r.In.Host
				rewriteHeaderHost(r.Out.Header, "Referer", inHost, target.Host)
				rewriteHeaderHost(r.Out.Header, "Origin", inHost, target.Host)
			default:
				inHost := r.In.Host
				r.Out.Host = backend.RewriteHost
				rewriteHeaderHost(r.Out.Header, "Referer", inHost, backend.RewriteHost)
				rewriteHeaderHost(r.Out.Header, "Origin", inHost, backend.RewriteHost)
			}
			r.Out.Header.Del("X-Real-IP") // not auto-stripped
			// We are the trust boundary: r.In.RemoteAddr is the real
			// client, so SetXForwarded produces the authoritative
			// X-Forwarded-For / Host / Proto. Downstream proxies
			// must pass these through verbatim rather than calling
			// SetXForwarded themselves — their view of RemoteAddr is
			// this loopback hop, which would clobber the real client IP.
			r.SetXForwarded()
			r.Out.Header["X-Forwarded-Proto"] = []string{"https"} // TLS terminated here
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			slog.Warn("reverse proxy error", "host", r.Host, "err", err)
			w.WriteHeader(http.StatusBadGateway)
		},
	}

	// default transport https://pkg.go.dev/net/http#DefaultTransport
	dialer := &net.Dialer{
		Timeout:       400 * time.Millisecond, // TODO check internal/external, make user-configurable
		FallbackDelay: 300 * time.Millisecond,
		KeepAlive:     30 * time.Second,
	}
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}

	// Support h1, TLS-terminated h2 (ALPN), and h2c (preface-detected over
	// plaintext) so terminated h2 traffic reaches the backend intact.
	protocols := &http.Protocols{}
	protocols.SetHTTP1(true)
	protocols.SetHTTP2(true)
	protocols.SetUnencryptedHTTP2(true)
	transport.Protocols = protocols

	// I'll trust the Go authors' choice of ciphers:
	// https://cs.opensource.google/go/go/+/refs/tags/go1.24.3:src/crypto/tls/cipher_suites.go;l=56
	// hasAES := cpu.X86.HasAES || cpu.ARM64.HasAES || cpu.ARM.HasAES || cpu.S390X.HasAES || cpu.RISCV64.HasZvkn
	transport.TLSClientConfig = &tls.Config{}
	if backend.SkipTLSVerify {
		transport.TLSClientConfig.InsecureSkipVerify = true
	}
	proxy.Transport = transport

	var handler http.Handler = proxy
	if authMissing {
		handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "503 Service Unavailable\n", http.StatusServiceUnavailable)
		})
	} else if backend.AuthToken != "" {
		handler = newAuthGate(domain, vault, backend.AuthToken, proxy)
	}

	// TODO track these for shutdown (to call Shutdown() and Close() on each)
	proxyServer := &http.Server{
		Handler: handler,
		BaseContext: func(_ net.Listener) context.Context {
			return lc.Context
		},
		Protocols: protocols,
	}
	go func() {
		_ = proxyServer.Serve(backend.HTTPTunnel)
	}()
}

const (
	authHeaderName = "X-TLS-Router-Auth"
	authCookieName = "tlsrouter_session"
)

var authHMACKey []byte

func init() {
	authHMACKey = make([]byte, 32)
	if _, err := rand.Read(authHMACKey); err != nil {
		panic("crypto/rand: " + err.Error())
	}
}

func sessionMAC(domain string) string {
	mac := hmac.New(sha256.New, authHMACKey)
	mac.Write([]byte(domain))
	return hex.EncodeToString(mac.Sum(nil))
}

func newAuthGate(domain string, verifier BasicVerifier, tokenID string, next http.Handler) http.Handler {
	expectedMAC := sessionMAC(domain)
	authPrompt := fmt.Sprintf("Access to %s requires authentication.\n\n"+
		"Enter %q as the username and your access token as the password.\n"+
		"For automated access (no cookies), set the %s header.\n", domain, domain, authHeaderName)
	wwwAuth := fmt.Sprintf(`Basic realm=%q`, domain)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {

		if headerVal := r.Header.Get(authHeaderName); headerVal != "" {
			if verifier.Verify(tokenID, headerVal) == nil {
				r.Header.Del(authHeaderName)
				next.ServeHTTP(w, r)
				return
			}
			w.Header().Set("WWW-Authenticate", wwwAuth)
			http.Error(w, "401 Unauthorized\n", http.StatusUnauthorized)
			return
		}

		if cookie, err := r.Cookie(authCookieName); err == nil {
			if subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(expectedMAC)) == 1 {
				next.ServeHTTP(w, r)
				return
			}
			http.SetCookie(w, &http.Cookie{
				Name:     authCookieName,
				Value:    "",
				Path:     "/",
				MaxAge:   -1,
				HttpOnly: true,
				Secure:   true,
			})
			w.Header().Set("WWW-Authenticate", wwwAuth)
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprintf(w, "Session expired. %s", authPrompt)
			return
		}

		if _, password, ok := r.BasicAuth(); ok {
			if verifier.Verify(tokenID, password) == nil {
				http.SetCookie(w, &http.Cookie{
					Name:     authCookieName,
					Value:    expectedMAC,
					Path:     "/",
					HttpOnly: true,
					Secure:   true,
					SameSite: http.SameSiteLaxMode,
				})
				http.Redirect(w, r, r.URL.RequestURI(), http.StatusFound)
				return
			}
			w.Header().Set("WWW-Authenticate", wwwAuth)
			http.Error(w, "401 Unauthorized\n", http.StatusUnauthorized)
			return
		}

		w.Header().Set("WWW-Authenticate", wwwAuth)
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, authPrompt)
	})
}

func rewriteHeaderHost(h http.Header, key, oldHost, newHost string) {
	val := h.Get(key)
	if val == "" {
		return
	}
	u, err := url.Parse(val)
	if err != nil {
		h.Del(key)
		return
	}
	if u.Host == oldHost {
		u.Host = newHost
		h.Set(key, u.String())
	}
}

func (lc *ListenConfig) StoreConfig(conf Config) {
	lc.config.Store(conf)
}

func (lc *ListenConfig) LoadConfig() Config {
	return lc.config.Load().(Config)
}

func (lc *ListenConfig) withTLSALPNManage(fn func() error) error {
	lc.certmagicTLSALPNMu.Lock()
	defer lc.certmagicTLSALPNMu.Unlock()
	return fn()
}

func (lc *ListenConfig) manageTLSALPNOnly(domain string) error {
	return lc.withTLSALPNManage(func() error {
		return lc.certmagicTLSALPNOnly.ManageSync(lc.Context, []string{domain})
	})
}

func (lc *ListenConfig) newCertmagicTLSALPNOnly() *certmagic.Config {

	magic := certmagic.New(lc.certmagicCache, certmagic.Config{
		RenewalWindowRatio: 0.3,
		OnDemand: &certmagic.OnDemandConfig{
			DecisionFunc: nil, // use ManageSync() allowlist
		},
		OnEvent: lc.onCertEvent,
		Storage: lc.certmagicStorage,
	})

	issuer := certmagic.ACMEIssuer{
		CA: lc.ACMEDirectoryEndpoint,
		// Email:                   "", // TODO XXX TODO TODO
		Agreed:                  true,
		DisableHTTPChallenge:    true,
		DisableTLSALPNChallenge: false,
	}
	domainIssuer := certmagic.NewACMEIssuer(magic, issuer)
	magic.Issuers = []certmagic.Issuer{domainIssuer}

	return magic
}

func (lc *ListenConfig) newCertmagic(dnsProvider certmagic.DNSProvider) *certmagic.Config {

	magic := certmagic.New(lc.certmagicCache, certmagic.Config{
		RenewalWindowRatio: 0.3,
		OnDemand: &certmagic.OnDemandConfig{
			DecisionFunc: nil, // use ManageSync() allowlist
		},
		OnEvent: lc.onCertEvent,
		Storage: lc.certmagicStorage,
	})

	var dns01Solver *certmagic.DNS01Solver = nil
	if dnsProvider != nil {
		dns01Solver = &certmagic.DNS01Solver{
			DNSProvider:        dnsProvider,
			TTL:                600 * time.Second,
			PropagationDelay:   0, // provider shouldn't return early
			PropagationTimeout: 2 * time.Minute,
			Resolvers:          nil,
			OverrideDomain:     "", // for setting domain to CNAME's record
			Logger:             nil,
		}
	}
	issuer := certmagic.ACMEIssuer{
		CA: lc.ACMEDirectoryEndpoint,
		// Email:                   os.Getenv("DUCKDNS_EMAIL"), // TODO XXX TODO TODO
		Agreed:                  true,
		DisableHTTPChallenge:    true,
		DisableTLSALPNChallenge: dns01Solver != nil,
		DNS01Solver:             dns01Solver,
		// plus any other customizations you need
	}
	domainIssuer := certmagic.NewACMEIssuer(magic, issuer)
	magic.Issuers = []certmagic.Issuer{domainIssuer}

	return magic
}

// onCertEvent is the shared certmagic OnEvent handler for both certmagic
// configs. See onCertFailed for the one failure mode it recovers from.
func (lc *ListenConfig) onCertEvent(ctx context.Context, eventName string, data map[string]any) error {
	if eventName == "cert_failed" {
		lc.onCertFailed(ctx, data)
	}
	return nil
}

// onCertFailed auto-recovers from ACME renewal failures in which the stored
// certificate's ARI 'replaces' serial is no longer recognized by the CA.
//
// When a name keeps a certificate on file (for example, an IP that hosted a
// guest long ago and is now reused), certmagic renews through ARI and sends
// 'replaces' with the stored serial. If the CA has forgotten that serial --
// it expired long enough ago that its ARI record is gone -- new-order is
// rejected and every retry fails identically, wedging the name until an
// operator manually deletes the stored certificate. Two problem shapes
// express this:
//
//	409 urn:ietf:params:acme:error:alreadyReplaced  (a replacement order exists)
//	404 urn:ietf:params:acme:error:malformed        (serial unknown to the CA)
//
// On either, the stored certificate, private key, and metadata are deleted so
// the next cycle obtains a fresh certificate without the 'replaces' field.
// Other failure types are left alone: they retry on their own schedule.
func (lc *ListenConfig) onCertFailed(ctx context.Context, data map[string]any) {
	renewal, _ := data["renewal"].(bool)
	if !renewal {
		// A first issuance that failed is not wedged in storage; it will be
		// retried normally.
		return
	}
	identifier, _ := data["identifier"].(string)
	certErr, _ := data["error"].(error)
	if identifier == "" || certErr == nil {
		return
	}
	var problem acme.Problem
	if !errors.As(certErr, &problem) {
		return
	}
	if !ariReplacesInvalid(&problem) {
		return
	}

	deleted := 0
	issuerKeys, _ := data["issuers"].([]string)
	for _, issuerKey := range issuerKeys {
		for _, key := range []string{
			certmagic.StorageKeys.SiteCert(issuerKey, identifier),
			certmagic.StorageKeys.SitePrivateKey(issuerKey, identifier),
			certmagic.StorageKeys.SiteMeta(issuerKey, identifier),
		} {
			if !lc.certmagicStorage.Exists(ctx, key) {
				continue
			}
			if err := lc.certmagicStorage.Delete(ctx, key); err == nil {
				deleted++
			}
		}
	}

	slog.Info("auto-removed certificate after ARI replaces failure; next cycle will issue fresh",
		"identifier", identifier,
		"problem_type", problem.Type,
		"deleted", deleted)
}

// ariReplacesInvalid reports whether the ACME problem means the certificate a
// renewal would 'replace' is not recognized by the CA, so retrying the same
// renewal can never succeed.
func ariReplacesInvalid(problem *acme.Problem) bool {
	switch problem.Type {
	case "urn:ietf:params:acme:error:alreadyReplaced":
		return true
	case "urn:ietf:params:acme:error:malformed":
		// The CA rejects the order as malformed specifically because the
		// 'replaces' field names a serial it does not know.
		return strings.Contains(strings.ToLower(problem.Detail), "replaces")
	}
	return false
}

func dataDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		home = "."
	}
	baseDir := filepath.Join(home, ".local", "share")
	if xdgData := os.Getenv("XDG_DATA_HOME"); xdgData != "" {
		baseDir = xdgData
	}
	return filepath.Join(baseDir, "tlsrouter")
}

func (lc *ListenConfig) ListenAndProxy(addr string, mux *http.ServeMux) error {
	ch := make(chan net.Conn)

	mux.HandleFunc("GET /api/config/current", lc.RouteGetConfig)
	mux.HandleFunc("GET /api/config/new", lc.RouteGetNewConfig)
	mux.HandleFunc("PUT /api/config/new/{HashOrRev}", lc.RouteSetNewConfig)
	mux.HandleFunc("GET /api/services", lc.RouteListServices)
	mux.HandleFunc("POST /api/services", lc.RouteSetService)
	mux.HandleFunc("GET /api/connections", lc.RouteListConnections)
	mux.HandleFunc("DELETE /api/remotes/{RemoteAddr}", lc.RouteCloseRemotes)
	mux.HandleFunc("DELETE /api/clients/{Service}", lc.RouteCloseClients)

	go func() {
		protocols := &http.Protocols{}
		protocols.SetHTTP1(true)
		protocols.SetHTTP2(true)
		protocols.SetUnencryptedHTTP2(true)

		lc.adminServer = &http.Server{
			Handler: mux,
			BaseContext: func(_ net.Listener) context.Context {
				return lc.Context
			},
			ConnContext: nil,
			Protocols:   protocols,
		}
		_ = lc.adminServer.Serve(lc.adminTunnel)
	}()

	var err error
	lc.netLn, err = lc.netConf.Listen(lc.Context, "tcp", addr)
	if err != nil {
		return err
	}

	go func() {
		for {
			conn, err := lc.netLn.Accept()
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					break
				}
				dbg("DEBUG: (new): couldn't accept client: %#v", err)
				continue
			}

			ch <- conn
		}
	}()

	for {
		select {
		case conn := <-ch:
			if peer, parseErr := netip.ParseAddrPort(conn.RemoteAddr().String()); parseErr == nil {
				peerAddr := peer.Addr()
				if lc.IPPolicy != nil {
					switch lc.IPPolicy.Current().Evaluate(peerAddr) {
					case ippolicy.Blacklisted:
						slog.Info("rejected", "src", peerAddr, "reason", "blocked")
						_ = conn.Close()
						continue
					case ippolicy.Unlisted, ippolicy.Whitelisted:
						// allowed through
					default:
						// unknown decision: allow through, but say so
						slog.Warn("unknown decision", "component", "ip-policy", "src", peerAddr)
					}
				}
			}
			dbg("DEBUG: (new): accepted %s", conn.RemoteAddr())
			go func() {
				_, _, err = lc.proxy(conn)
				if err != nil {
					// TODO log to error channel
					_ = conn.Close()
				}
			}()
		case <-lc.Context.Done():
			lc.done <- context.Background()
		case <-lc.done:
			// TODO put an id or total uptime some such
			slog.Info("server shutting down")
			// TODO hard close Conn
			_ = lc.netLn.Close()
			_ = lc.adminServer.Close()
			return net.ErrClosed
		}
	}
}

func (lc *ListenConfig) proxy(conn net.Conn) (r int64, w int64, retErr error) {
	defer func() {
		if r := recover(); r != nil {
			slog.Error("runtime panic", "panic", r, "stack", string(debug.Stack()))
		}
	}()

	var snialpn SNIALPN
	var beConn net.Conn
	var backend *Backend

	wconn := newWrappedConn(conn)
	defer func() {
		lc.Conns.Delete(wconn.ConnID())
	}()

	// tlsConn.NetConn()
	tlsConn := tls.Server(wconn, &tls.Config{
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			conf := lc.LoadConfig()

			dbg("DEBUG: (new): ServerName (SNI): %q", hello.ServerName)
			dbg("DEBUG: (new): SupportedProtos (ALPN): %q", strings.Join(hello.SupportedProtos, ", "))

			domain := strings.ToLower(hello.ServerName)
			alpns := hello.SupportedProtos
			if len(alpns) == 0 {
				dbg("DEBUG: (new): assuming http/1.1")
				alpns = append(alpns, "http/1.1")
			}

			slog.Info("connect", "src", hello.Conn.RemoteAddr(), "domain", domain, "alpn", strings.Join(alpns, ","))

			if domain == "" {
				return nil, fmt.Errorf("no SNI")
			}

			if alpns[0] == acmez.ACMETLS1Protocol {
				dbg("DEBUG: %s: handling acme ALPN challenge", domain)
				// note: certmagicConfMap only holds backends that terminate
				magic := lc.certmagicConfMap.Get(domain)
				if magic == nil {
					lc.serviceMu.RLock()
					_, ok := lc.slowCertmagicConfMap[domain]
					if ok {
						magic = lc.certmagicTLSALPNOnly
					} else {
						backend = lc.slowACMETLS1ByDomain[domain]
					}
					lc.serviceMu.RUnlock()
					if backend != nil {
						var err error
						if beConn, err = getBackendConn(lc.Context, backend.Host); err != nil {
							return nil, err
						}
						return nil, ErrDoNotTerminate
					}
				}
				if magic == lc.certmagicTLSALPNOnly {
					snialpn = NewSNIALPN(domain, alpns[0])
					_ = wconn.Passthru()
					return magic.TLSConfig(), nil
				}

				// TODO how can we check if this instance of magic cert should handle this or not?
				dbg("DEBUG: %s>%s: ACME TLS-ALPN falls through (no termination found)", domain, alpns[0])
			}

			var mcfg *ConfigService
			{
				trackMismatch := func() {
					key := domain + ":" + alpns[0]
					vAny, ok := lc.TLSMismatches.Load(key)
					if !ok {
						vAny = &atomic.Int32{}
						lc.TLSMismatches.Store(key, vAny)
					}
					v := vAny.(*atomic.Int32)
					v.Add(1)
				}

				var err error
				snialpn, mcfg, err = lc.matchService(&conf, domain, alpns)
				if err == nil {
					dbg("DEBUG: %s: match: %s, %d backends", snialpn, strings.Join(mcfg.Domains, ", "), len(mcfg.Backends))
				}
				if err != nil {
					snialpn = NewSNIALPN(domain, alpns[0])
					dbg("DEBUG: %s>%s: match err: %#v", domain, alpns[0], err)
					if !slices.Contains(conf.AdminDNS.Domains, domain) {
						trackMismatch()
						return nil, err
					}

					var clientALPN string
					adminALPNs := []string{"h2", "http/1.1"}
					for _, alpn := range hello.SupportedProtos {
						if slices.Contains(adminALPNs, alpn) {
							clientALPN = alpn
							break
						}
					}
					if len(clientALPN) == 0 {
						trackMismatch()
						return nil, err
					}

					backend = &Backend{
						TerminateTLS: true,
						HTTPTunnel:   lc.adminTunnel,
					}
					_ = wconn.Passthru()
					adminMagic := lc.certmagicConfMap.Get(domain)
					if adminMagic == nil {
						return nil, fmt.Errorf("SANITY FAIL: %s: missing ACME config", snialpn)
					}
					dbg("DEBUG: %s: returning tls.Config with admin certmagic m.GetCertificate", snialpn)
					return &tls.Config{
						GetCertificate: adminMagic.GetCertificate,
						NextProtos:     []string{clientALPN},
					}, nil
				}
			}

			for i, b := range mcfg.Backends {
				dbg("DEBUG: %s: mcfg.Backends[%d]: ALPNs: %s, Host: %s, Address: %s, Port %d, Terminate %t, PROXY %d",
					snialpn, i,
					strings.Join(b.ALPNs, ", "), b.Host, b.Address, b.Port, b.TerminateTLS, b.PROXYProto)
			}

			backends := mcfg.Backends
			n := uint32(len(backends))
			start := mcfg.CurrentBackend.Add(1) - 1 // atomic increment, get previous value
			for attempt := range n {
				idx := (start + attempt) % n
				b := backends[idx]

				backend = &b

				if b.HTTPTunnel != nil {
					beConn = nil
					break
				}

				var err error
				beConn, err = getBackendConn(lc.Context, b.Host)
				if err != nil {
					dbg("DEBUG: %s: could not connect to backend %q", snialpn, b.Host)
					continue
				}
				break
			}

			if !backend.TerminateTLS {
				dbg("DEBUG: %s: GetConfigForClient: ErrDoNotTerminate", snialpn)
				return nil, ErrDoNotTerminate
			}

			magic := lc.certmagicConfMap.Get(domain)
			if magic == nil {
				lc.serviceMu.RLock()
				if _, ok := lc.slowCertmagicConfMap[domain]; ok {
					magic = lc.certmagicTLSALPNOnly
				}
				lc.serviceMu.RUnlock()
				if magic == nil {
					return nil, fmt.Errorf("SANITY FAIL: %s: found backend but missing ACME config", snialpn)
				}
			}
			dbg("DEBUG: %s: GetConfigForClient: return tls.Config with cached certmagic m.GetCertificate", snialpn)
			_ = wconn.Passthru()

			alpn := snialpn.ALPN()
			// "http" is a config shorthand — resolve to the first HTTP-family ALPN
			// the client actually offered (h2, http/1.1, etc.)
			if alpn == "http" {
				for _, offered := range hello.SupportedProtos {
					if slices.Contains(HTTPFamilyALPNs, offered) {
						alpn = offered
						break
					}
				}
			}
			return &tls.Config{
				// Certificates: []tls.Certificate{*tlsCert},
				GetCertificate: magic.GetCertificate,
				NextProtos:     []string{alpn},
			}, nil
		},
	})

	terminate := true
	if err := tlsConn.Handshake(); err != nil {
		if !errors.Is(err, ErrDoNotTerminate) {
			if _, ok := errors.AsType[ErrorNoTLSConfig](err); ok {
				// TODO error log channel
				dbg("DEBUG: %s: no tls config: %s", snialpn, err)
				return int64(wconn.BytesRead.Load()), int64(wconn.BytesWritten.Load()), err
			}

			// TODO error log channel
			dbg("DEBUG: %s: unknown tls handshake failure: %v: %#v", snialpn, conn.RemoteAddr(), err)
			return int64(wconn.BytesRead.Load()), int64(wconn.BytesWritten.Load()), err
		}

		terminate = false
	} else if backend == nil {
		if snialpn.ALPN() == acmez.ACMETLS1Protocol {
			dbg("DEBUG: %s: %#v ended TLS session without backend (possibly solving ACME TLS-ALPN)", snialpn, conn.RemoteAddr())
			return
		}
	}
	if backend == nil {
		// TODO this is panic-worthy (leaving in for testing)
		slog.Error("backend became nil", "snialpn", snialpn)
		return
	}

	dbg("DEBUG: %s: handle with selected backend %s", snialpn, backend.Host)
	if backend.PROXYProto == 1 || backend.PROXYProto == 2 {
		dbg("DEBUG: %s: PROXY PROTO...", snialpn)
		header := &proxyproto.Header{
			Version:           byte(backend.PROXYProto),
			Command:           proxyproto.PROXY,
			TransportProtocol: proxyproto.TCPv4,
			SourceAddr:        tlsConn.RemoteAddr().(*net.TCPAddr),
			DestinationAddr:   beConn.LocalAddr().(*net.TCPAddr),
		}
		if _, err := header.WriteTo(beConn); err != nil {
			return int64(wconn.BytesRead.Load()), int64(wconn.BytesWritten.Load()), err
		}
	}

	wconn.SNIALPN = snialpn
	if terminate {
		dbg("DEBUG: %s: wconn.PlainConn = NewPlainConn(tlsConn)", snialpn)
		wconn.PlainConn = NewPlainConn(tlsConn)
	}

	dbg("DEBUG: %s: connection stored as %s", snialpn, wconn.ConnID())
	lc.Conns.Store(wconn.ConnID(), wconn)

	if !terminate {
		if beConn != nil {
			dbg("DEBUG: %s: HAND-OFF (Non-Terminating, TCP Tunnel)", snialpn)
			return wconn.tunnelTCPConn(beConn)
		}
		dbg("DEBUG: %s: HANDLED (Non-Terminating, Bad Gateway)", snialpn)
		return int64(wconn.BytesRead.Load()), int64(wconn.BytesWritten.Load()), fmt.Errorf("bad gateway: no active backend available")
	}

	if backend.HTTPTunnel != nil {
		dbg("DEBUG: %s: HANDLING > backend.HTTPTunnel.Inject", snialpn)
		// doesn't block
		// Inject the PlainConn wrapper (not *tls.Conn). It exposes only
		// net.Conn so http.Server's rwc.(*tls.Conn) assertion fails and h2c
		// preface detection runs over the decrypted stream — while keeping
		// plaintext byte counters on the wrapper.
		retErr = backend.HTTPTunnel.Inject(wconn.PlainConn)
		wconn.wg.Wait()
	} else if beConn != nil {
		dbg("DEBUG: %s: HANDLING > TunnelTCPConn(cConn, beConn)", snialpn)
		_, _, retErr = TunnelTCPConn(snialpn, wconn.PlainConn, beConn)
		_ = conn.Close()
	} else {
		// TODO
		// - debug info (last seen)
		// - respect content type (html, json)
		msg := "502 Bad Gateway\n"
		n := len(msg)
		text := fmt.Sprintf("HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n%s", n, msg)
		_, _ = wconn.PlainConn.Write([]byte(text))
		_ = conn.Close()
		dbg("DEBUG: %s: HANDLED > Bad Gateway (Terminated)", snialpn)
	}
	dbg("DEBUG: %s: CLOSED", snialpn)
	if backend != nil {
		lc.connTracker.Track(snialpn.SNI(), backend.Address, wconn.BytesRead.Load(), wconn.BytesWritten.Load())
	}
	return int64(wconn.BytesRead.Load()), int64(wconn.BytesWritten.Load()), retErr
}

// TunnelTCPConn is a bi-directional copy, calling io.Copy for both connections
func TunnelTCPConn(snialpn SNIALPN, cConn net.Conn, beConn net.Conn) (r int64, w int64, retErr error) {
	var rErr error
	var wErr error

	defer func() {
		if rErr != nil {
			retErr = rErr
		} else if wErr != nil {
			retErr = wErr
		}

		_ = cConn.Close()
		_ = beConn.Close()
	}()

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()

		var err error
		r, err = io.Copy(beConn, cConn)
		if err != nil {
			rErr = err
			dbg("DEBUG: %s: Plain Tunnel: error copying client>backend: %v", snialpn, err)
		}

		if c, ok := beConn.(*net.TCPConn); ok {
			_ = c.CloseWrite()
		}
	}()

	go func() {
		defer wg.Done()

		var err error
		w, err = io.Copy(cConn, beConn)
		if err != nil {
			wErr = err
			dbg("DEBUG: %s: Plain Tunnel: error copying backend>client: %v", snialpn, err)
		}

		if c, ok := cConn.(*net.TCPConn); ok {
			_ = c.CloseWrite()
		}
	}()

	wg.Wait()

	return r, w, retErr
}

func (wconn *wrappedConn) tunnelTCPConn(beConn net.Conn) (r int64, w int64, retErr error) {
	var rErr error
	var wErr error

	defer func() {
		if rErr != nil {
			retErr = rErr
		} else if wErr != nil {
			retErr = wErr
		}

		_ = wconn.Close()
		_ = beConn.Close()
	}()

	conn := wconn.Conn
	var wg sync.WaitGroup
	wg.Add(2)

	buffers := wconn.Passthru()
	go func() {
		defer wg.Done()

		// copy peeked data
		for _, buf := range buffers {
			_, _ = beConn.Write(buf)
		}
		buffers = nil

		_, err := io.Copy(beConn, conn)
		if err != nil {
			dbg("DEBUG: %s: Raw Tunnel: error copying client>backend: %v", wconn.SNIALPN, err)
		}

		if c, ok := beConn.(*net.TCPConn); ok {
			_ = c.CloseWrite()
		}
	}()

	go func() {
		defer wg.Done()

		_, err := io.Copy(conn, beConn)
		if err != nil {
			dbg("DEBUG: %s: Raw Tunnel: error copying backend>client: %v", wconn.SNIALPN, err)
		}

		if c, ok := conn.(*net.TCPConn); ok {
			_ = c.CloseWrite()
		}
	}()

	wg.Wait()

	return r, w, retErr
}

// Backend dial budgets. The dial is inside GetConfigForClient, so it is part of every
// handshake: a dead local backend must fail fast, not look like a slow one.
const (
	localBackendDialTimeout  = 20 * time.Millisecond  // loopback, RFC 1918, link-local
	remoteBackendDialTimeout = 200 * time.Millisecond // everything else
	backendFallbackDelay     = 10 * time.Millisecond  // must be under the timeout
)

// backendDialTimeout is the dial budget for backendAddr, judged by address class.
// Config.Networks lists what the router may route to, not what is nearby.
func backendDialTimeout(backendAddr string) time.Duration {
	host, _, err := net.SplitHostPort(backendAddr)
	if err != nil {
		host = backendAddr
	}

	ip := net.ParseIP(host)
	if ip != nil && (ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()) {
		return localBackendDialTimeout
	}
	return remoteBackendDialTimeout
}

func getBackendConn(ctx context.Context, backendAddr string) (net.Conn, error) {
	d := net.Dialer{
		Timeout:       backendDialTimeout(backendAddr),
		LocalAddr:     nil,
		FallbackDelay: backendFallbackDelay,
		KeepAliveConfig: net.KeepAliveConfig{
			Enable:   true,
			Idle:     15 * time.Second,
			Interval: 15 * time.Second,
			Count:    2, // default 9 (2m 15s)
		},
		Resolver:       nil,
		ControlContext: nil,
		//ignored
		// Deadline: time.Time,
		// KeepAlive:     15 * time.Second,
		//deprecated
		// Control: nil,
		// DualStack: true,
		// Cancel: nil,
	}

	return d.DialContext(ctx, "tcp", backendAddr)
}

func (lc *ListenConfig) matchService(conf *Config, domain string, alpns []string) (SNIALPN, *ConfigService, error) {
	{
		snialpn := NewSNIALPN(domain, alpns[0])

		lc.serviceMu.RLock()
		entry, exists := lc.serviceBySNIALPN[snialpn]
		if !exists && len(alpns) > 1 {
			snialpn = NewSNIALPN(domain, alpns[1])
			entry, exists = lc.serviceBySNIALPN[snialpn]
		}
		lc.serviceMu.RUnlock()

		if exists {
			svc, ok := lc.refreshCacheEntry(entry, conf, domain, alpns, snialpn)
			if ok {
				return snialpn, svc, nil
			}
		}
	}

	// ALPN fallback: check remaining ALPNs beyond the first two
	if len(alpns) > 2 {
		knownAlpns := lc.alpnsByDomain[domain]

		for _, alpn := range alpns[2:] {
			if slices.Contains(knownAlpns, alpn) {
				snialpn := NewSNIALPN(domain, alpn)
				lc.serviceMu.RLock()
				entry := lc.serviceBySNIALPN[snialpn]
				lc.serviceMu.RUnlock()
				return snialpn, entry.service, nil
			}
		}
		if slices.Contains(knownAlpns, "*") {
			snialpn := NewSNIALPN(domain, "*")
			lc.serviceMu.RLock()
			entry := lc.serviceBySNIALPN[snialpn]
			lc.serviceMu.RUnlock()
			return snialpn, entry.service, nil
		}
	}

	// wildcard: ".example.com" matches "sub.example.com"
	subDomain := domain
	for {
		nextDot := strings.IndexByte(subDomain, '.')
		if nextDot == -1 {
			break
		}

		subDomain = subDomain[nextDot:]
		knownAlpns := lc.alpnsByDomain[subDomain]
		for _, alpn := range alpns {
			if slices.Contains(knownAlpns, alpn) {
				snialpn := NewSNIALPN(subDomain, alpn)
				lc.serviceMu.RLock()
				entry := lc.serviceBySNIALPN[snialpn]
				lc.serviceMu.RUnlock()
				return snialpn, entry.service, nil
			}
		}
		if slices.Contains(knownAlpns, "*") {
			snialpn := NewSNIALPN(subDomain, "*")
			lc.serviceMu.RLock()
			entry := lc.serviceBySNIALPN[snialpn]
			lc.serviceMu.RUnlock()
			return snialpn, entry.service, nil
		}

		subDomain = subDomain[1:]
	}

	// Deduplicate concurrent first-connection resolutions for the same domain.
	// Without singleflight, simultaneous connections to an uncached domain would
	// each call cacheService (and ManageSync) independently.
	// Key includes ALPNs: resolution is ALPN-dependent (CNAME/SRV), so a shared
	// flight across different ALPN sets would return the wrong backend to the
	// second caller.
	resolveKey := domain + ":" + strings.Join(alpns, ",")
	resultAny, resolveErr, _ := lc.resolveGroup.Do(resolveKey, func() (any, error) {
		route, err := lc.resolveRoute(lc.Context, conf, domain, alpns)
		if err != nil {
			return nil, err
		}
		snialpn, srvConf := lc.buildService(conf, domain, route)
		if err := lc.cacheService(snialpn, domain, srvConf, route, alpns); err != nil {
			return nil, err
		}
		return &resolvedService{snialpn: snialpn, svc: srvConf}, nil
	})
	if resolveErr != nil {
		if errors.Is(resolveErr, errTryNext) {
			return "", nil, ErrorNoTLSConfig(fmt.Sprintf(
				"no tls config matched for domain %q to backend for any of %q",
				domain,
				strings.Join(alpns, ", "),
			))
		}
		return "", nil, resolveErr
	}
	rs := resultAny.(*resolvedService)
	return rs.snialpn, rs.svc, nil
}

func (lc *ListenConfig) refreshCacheEntry(entry *dnsCacheEntry, conf *Config, domain string, alpns []string, snialpn SNIALPN) (*ConfigService, bool) {
	switch entry.state() {
	case CacheFresh:
		return entry.service, true
	case CacheStale:
		refreshKey := domain + ":" + strings.Join(alpns, ",")
		lc.resolveGroup.DoChan(refreshKey, func() (any, error) {
			lc.resolveOrExtend(conf, domain, alpns)
			return nil, nil
		})
		return entry.service, true
	case CacheExpired:
		refreshKey := domain + ":" + strings.Join(alpns, ",")
		lc.resolveGroup.Do(refreshKey, func() (any, error) {
			lc.resolveOrExtend(conf, domain, alpns)
			return nil, nil
		})
		lc.serviceMu.RLock()
		entry = lc.serviceBySNIALPN[snialpn]
		lc.serviceMu.RUnlock()
		if entry != nil {
			return entry.service, true
		}
	}
	return nil, false
}

func (lc *ListenConfig) resolveOrExtend(conf *Config, domain string, alpns []string) {
	ctx, cancel := context.WithTimeout(lc.Context, 5*time.Second)
	defer cancel()

	route, err := lc.resolveRoute(ctx, conf, domain, alpns)
	if err == nil {
		snialpn, svc := lc.buildService(conf, domain, route)
		if cacheErr := lc.cacheService(snialpn, domain, svc, route, alpns); cacheErr == nil {
			return
		}
	}

	slog.Warn("DNS refresh failed, extending cached entry", "domain", domain, "err", err)

	snialpn := NewSNIALPN(domain, alpns[0])
	lc.serviceMu.Lock()
	entry, exists := lc.serviceBySNIALPN[snialpn]
	if !exists && len(alpns) > 1 {
		snialpn = NewSNIALPN(domain, alpns[1])
		entry, exists = lc.serviceBySNIALPN[snialpn]
	}
	if exists {
		now := time.Now()
		entry.extend(now.Add(minTTL), now.Add(minTTL+staleTTL))
	}
	lc.serviceMu.Unlock()
}

func newWrappedConn(conn net.Conn) *wrappedConn {
	wconn := &wrappedConn{
		Conn:      conn,
		buffers:   make([][]byte, 0, 1),
		Connected: time.Now(),
	}
	wconn.wg.Add(1)

	return wconn
}

type wrappedConn struct {
	net.Conn
	passthru     bool
	buffers      [][]byte
	SNIALPN      SNIALPN
	PlainConn    *PlainConn
	Connected    time.Time
	BytesRead    atomic.Uint64
	BytesWritten atomic.Uint64
	LastRead     atomic.Int64
	LastWrite    atomic.Int64
	wg           sync.WaitGroup
	once         sync.Once
}

func (wconn *wrappedConn) ConnID() string {
	ipAndPort := wconn.RemoteAddr().String()
	tcpOrUDP := wconn.RemoteAddr().Network()
	return fmt.Sprintf("%s:%s:%d", ipAndPort, tcpOrUDP, wconn.Connected.UnixMilli())
}

func (wconn *wrappedConn) Passthru() [][]byte {
	bufs := wconn.buffers
	wconn.buffers = nil
	wconn.passthru = true
	return bufs
}

func (wconn *wrappedConn) Read(b []byte) (int, error) {
	n, err := wconn.Conn.Read(b)
	wconn.BytesRead.Add(uint64(n))
	wconn.LastRead.Store(time.Now().UnixMilli())

	if err != nil {
		wconn.once.Do(wconn.wg.Done)
	}
	if wconn.passthru {
		return n, err
	}

	wconn.buffers = append(wconn.buffers, b[0:n])
	return n, err
}

func (wconn *wrappedConn) Write(b []byte) (int, error) {
	wconn.LastWrite.Store(time.Now().UnixMilli())

	if wconn.passthru {
		n, err := wconn.Conn.Write(b)
		if err != nil {
			wconn.once.Do(wconn.wg.Done)
		}
		wconn.BytesWritten.Add(uint64(n))
		return n, err
	}

	// This error is intentional: crypto/tls calls Write to send a TLS alert
	// when GetConfigForClient returns an error (e.g. ErrDoNotTerminate for
	// passthrough). The error return prevents the alert from reaching the
	// client, which would kill the connection before the tunnel is established.
	wconn.once.Do(wconn.wg.Done)
	return 0, fmt.Errorf("sanity fail: wrappedConn does not support Write")
}

func (wconn *wrappedConn) Close() error {
	wconn.once.Do(wconn.wg.Done)

	if wconn.passthru {
		return wconn.Conn.Close()
	}

	panic(fmt.Errorf("sanity fail: wrappedConn does not support Close"))
}

// PlainConn wraps a *tls.Conn as a private field (not embedded) for two reasons:
//  1. Byte counting — Read/Write intercept plaintext traffic so we can track
//     bandwidth at both the TLS and TCP layers independently.
//  2. h2 detection — exposing only net.Conn makes http.Server's rwc.(*tls.Conn)
//     assertion fail, so h2c-preface detection runs on the decrypted stream.
//
// ConnectionState is still accessible via an explicit method for stats/reporting.
type PlainConn struct {
	c            *tls.Conn
	BytesRead    atomic.Uint64
	BytesWritten atomic.Uint64
}

func NewPlainConn(tc *tls.Conn) *PlainConn {
	return &PlainConn{c: tc}
}

func (p *PlainConn) Read(b []byte) (int, error) {
	n, err := p.c.Read(b)
	p.BytesRead.Add(uint64(n))
	return n, err
}

func (p *PlainConn) Write(b []byte) (int, error) {
	n, err := p.c.Write(b)
	p.BytesWritten.Add(uint64(n))
	return n, err
}

func (p *PlainConn) Close() error                       { return p.c.Close() }
func (p *PlainConn) LocalAddr() net.Addr                { return p.c.LocalAddr() }
func (p *PlainConn) RemoteAddr() net.Addr               { return p.c.RemoteAddr() }
func (p *PlainConn) SetDeadline(t time.Time) error      { return p.c.SetDeadline(t) }
func (p *PlainConn) SetReadDeadline(t time.Time) error  { return p.c.SetReadDeadline(t) }
func (p *PlainConn) SetWriteDeadline(t time.Time) error { return p.c.SetWriteDeadline(t) }

// TLSConnectionState exposes TLS state for reporting. Named to avoid matching
// net/http's unexported connectionStater interface, which would set tlsState
// and prevent h2c preface detection on the decrypted stream.
func (p *PlainConn) TLSConnectionState() tls.ConnectionState { return p.c.ConnectionState() }
