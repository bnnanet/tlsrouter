package main

import (
	"cmp"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bnnanet/tlsrouter"
	"github.com/bnnanet/tlsrouter/ianaalpn"
	"github.com/bnnanet/tlsrouter/tabvault"
	"github.com/therootcompany/golib/net/iplist"
	"github.com/therootcompany/golib/net/ippolicy"

	"github.com/joho/godotenv"
)

const defaultBlocklistRepo = "https://github.com/bitwire-it/ipblocklist.git"

func defaultBlocklistPath() string {
	dataHome := os.Getenv("XDG_DATA_HOME")
	if dataHome == "" {
		home, _ := os.UserHomeDir()
		dataHome = filepath.Join(home, ".local", "share")
	}
	return filepath.Join(dataHome, "bitwire-it", "ipblocklist")
}

const (
	name         = "tlsrouter"
	licenseYear  = "2025"
	licenseOwner = "AJ ONeal"
	licenseType  = "MPL-2.0"
)

// set by GoReleaser via ldflags
var (
	version     = ""
	commit      = ""
	date        = ""
	serverStart = time.Now()
)

// workaround for `tinygo` ldflag replacement handling not allowing default values
// See <https://github.com/tinygo-org/tinygo/issues/2976>
func init() {
	if len(version) == 0 {
		version = "0.0.0-dev"
	}
	if len(date) == 0 {
		date = "0001-01-01T00:00:00Z"
	}
	if len(commit) == 0 {
		commit = "0000000"
	}
}

// printVersion displays the version, commit, and build date.
func printVersion(w io.Writer) {
	fmt.Fprintf(w, "%s v%s %s (%s)\n", name, strings.TrimPrefix(version, "v"), commit[:7], date)
	fmt.Fprintf(w, "Copyright (C) %s %s\n", licenseYear, licenseOwner)
	fmt.Fprintf(w, "Licensed under the %s license\n", licenseType)
}

type MainConfig struct {
	showVersion      bool
	verbose          bool
	envPath          string
	ipDomainList     string
	networkList      string
	port             int
	plainPort        int
	bind             string
	confPath         string
	vaultPath        string
	ipWhitelistPath  string
	ipBlacklistDir   string
	ipBlacklistRepo  string
	ipBlacklistExtra string
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "hash-password" {
		os.Exit(runHashPassword())
		return
	}

	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if a.Key == slog.TimeKey {
				return slog.Attr{}
			}
			return a
		},
	})))

	// Load env before flag defaults read environment variables.
	// An explicitly requested env file warns on any error.
	envPath := peekOption(os.Args[1:], []string{"-envfile", "--envfile", "-env-file", "--env-file"}, "")
	realEnvPath := cmp.Or(envPath, ".env")
	if err := godotenv.Load(realEnvPath); err != nil {
		if !errors.Is(err, os.ErrNotExist) || envPath != "" {
			slog.Warn("could not read .env", "err", err)
		}
	}

	cfg := MainConfig{}
	fs := flag.NewFlagSet(os.Args[0], flag.ContinueOnError)

	fs.BoolVar(&cfg.showVersion, "version", false, "Print version and exit")
	fs.BoolVar(&cfg.verbose, "verbose", envOrBool("VERBOSE", false), "Enable debug trace output")
	fs.StringVar(&cfg.envPath, "envfile", "", "path to env file to load (default: .env; must load when set)")
	fs.StringVar(&cfg.envPath, "env-file", "", "alias of -envfile")
	fs.StringVar(&cfg.ipDomainList, "ip-domains", cmp.Or(os.Getenv("DYNAMIC_IP_DOMAIN"), "example.localdomain"), "enable dynamic ip urls (ex: tls-192-168-1-101.vm.example.com) with these comma-separated base URLs")
	fs.StringVar(&cfg.networkList, "networks", cmp.Or(os.Getenv("DYNAMIC_HOST_NETWORKS"), "169.254.0.0/16"), "enable dynamic ip url proxying (see --ip-domain) for these networks")
	fs.IntVar(&cfg.port, "port", envOrInt("PORT", 443), "TLS port to listen on. -1 to disable.")
	fs.IntVar(&cfg.plainPort, "plain-port", envOrInt("PLAIN_PORT", 80), "Plain (HTTP) port to listen on (for redirects). -1 to disable.")
	fs.StringVar(&cfg.bind, "bind", cmp.Or(os.Getenv("BIND"), "0.0.0.0"), "Address to bind to")
	fs.StringVar(&cfg.confPath, "config", cmp.Or(os.Getenv("CONFIG_FILE"), filepath.Join(defaultConfigDir(), "backends.csv")), "Path to backends config CSV file")
	fs.StringVar(&cfg.vaultPath, "vault", cmp.Or(os.Getenv("VAULT_FILE"), filepath.Join(defaultConfigDir(), "secrets.tsv")), "Path to vault TSV file")
	fs.StringVar(&cfg.ipWhitelistPath, "ip-whitelist", cmp.Or(os.Getenv("WHITELIST"), filepath.Join(defaultConfigDir(), "allowed.csv")), "IP whitelist TSV/CSV file or HTTP(S) URL (IPs/CIDRs/domains)")
	fs.StringVar(&cfg.ipBlacklistDir, "ip-blacklist-dir", cmp.Or(os.Getenv("BLACKLIST_DIR"), defaultBlocklistPath()), "Path to IP blacklist data directory")
	fs.StringVar(&cfg.ipBlacklistRepo, "ip-blacklist-repo", cmp.Or(os.Getenv("BLACKLIST_REPO"), defaultBlocklistRepo), "Git repo URL for IP blacklist, or 'none' to disable")
	fs.StringVar(&cfg.ipBlacklistExtra, "ip-blacklist-extra", os.Getenv("BLACKLIST_EXTRA"), "IP blacklist TSV/CSV file or HTTP(S) URL (IPs/CIDRs/domains)")

	fs.Usage = func() {
		w := fs.Output()
		printVersion(w)
		fmt.Fprintf(w, "\n")
		fmt.Fprintf(w, "USAGE\n")
		fmt.Fprintf(w, "   tlsrouter [options]\n")
		fmt.Fprintf(w, "   tlsrouter hash-password   # generate a PBKDF2 password hash for vault auth\n")
		fmt.Fprintf(w, "   tlsrouter version | help\n")
		fmt.Fprintf(w, "\n")
		fmt.Fprintf(w, "EXAMPLES\n")
		fmt.Fprintf(w, "   tlsrouter --networks 10.1.1.0/24 --bind 0.0.0.0 --port 443\n")
		fmt.Fprintf(w, "   tlsrouter hash-password\n")
		fmt.Fprintf(w, "\n")
		fmt.Fprintf(w, "OPTIONS\n")
		fs.PrintDefaults()
		fmt.Fprintf(w, "\nENVIRONMENT\n")
		fmt.Fprintf(w, "   Flags take precedence over environment variables;\n")
		fmt.Fprintf(w, "   each variable sets the default of its flag:\n")
		fmt.Fprintf(w, "   VERBOSE                 same as --verbose\n")
		fmt.Fprintf(w, "   PORT                    same as --port\n")
		fmt.Fprintf(w, "   PLAIN_PORT              same as --plain-port\n")
		fmt.Fprintf(w, "   BIND                    same as --bind\n")
		fmt.Fprintf(w, "   DYNAMIC_IP_DOMAIN       same as --ip-domains\n")
		fmt.Fprintf(w, "   DYNAMIC_HOST_NETWORKS   same as --networks\n")
		fmt.Fprintf(w, "   CONFIG_FILE             same as --config\n")
		fmt.Fprintf(w, "   VAULT_FILE              same as --vault\n")
		fmt.Fprintf(w, "   WHITELIST               same as --ip-whitelist\n")
		fmt.Fprintf(w, "   BLACKLIST_DIR           same as --ip-blacklist-dir\n")
		fmt.Fprintf(w, "   BLACKLIST_REPO          same as --ip-blacklist-repo\n")
		fmt.Fprintf(w, "   BLACKLIST_EXTRA         same as --ip-blacklist-extra\n")
		fmt.Fprintf(w, "\n")
		fmt.Fprintf(w, "   XDG_CONFIG_HOME         base dir for default config/vault/whitelist paths (default: %s)\n", defaultConfigDir())
		fmt.Fprintf(w, "   XDG_DATA_HOME           base dir for the default blacklist data dir (default: %s)\n", defaultBlocklistPath())
		fmt.Fprintf(w, "   XDG_CACHE_HOME          base dir for the IP list cache (default: %s)\n", defaultIPListCacheDir())
	}

	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "-V", "-version", "--version", "version":
			printVersion(os.Stdout)
			return
		case "help", "-help", "--help":
			fs.SetOutput(os.Stdout)
			fs.Usage()
			os.Exit(0)
			return
		}
	}

	if err := fs.Parse(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		os.Exit(1)
	}

	if cfg.showVersion {
		printVersion(os.Stdout)
		return
	}

	tlsrouter.Verbose = cfg.verbose

	if cfg.plainPort >= 0 {
		slog.Info("HTTP redirect listener starting", "port", cfg.plainPort)
		go func() {
			plainAddr := fmt.Sprintf("%s:%d", cfg.bind, cfg.plainPort)
			if err := tlsrouter.ListenAndRedirectPlainHTTP(plainAddr); err != http.ErrServerClosed {
				slog.Error("HTTP redirect server failed", "err", err)
				os.Exit(1)
			}
		}()
		if cfg.port < 0 {
			select {}
		}
	}
	if cfg.port < 0 {
		slog.Info("closing because neither --port nor --plain-port are positive")
		return
	}

	ipDomains := splitList(cfg.ipDomainList)

	var networks []net.IPNet
	for _, cidr := range splitList(cfg.networkList) {
		_, ipNet, err := net.ParseCIDR(cidr)
		if err != nil {
			slog.Error("invalid network", "cidr", cidr, "err", err)
			os.Exit(1)
		}
		networks = append(networks, *ipNet)
	}

	if len(ipDomains) > 0 && len(networks) == 0 {
		slog.Error("--ip-domains requires --networks to define valid target CIDRs")
		os.Exit(1)
	}

	sigChan := make(chan os.Signal, 2)
	notifySignals(sigChan)

	tabVault, err := tabvault.OpenOrCreate(cfg.vaultPath)
	if err != nil {
		slog.Error("vault open failed", "path", cfg.vaultPath, "err", err)
		os.Exit(1)
	}
	conf, err := ReadConfig(cfg.confPath, tabVault, ipDomains, networks)
	if err != nil {
		slog.Error("config load failed", "path", cfg.confPath, "err", err)
		os.Exit(1)
	}

	conf.SetSigChan(sigChan)

	mux := http.NewServeMux()
	setupRouter(conf, mux)
	lc := tlsrouter.NewListenConfig(conf)
	lc.IPPolicy = newIPPolicy(lc.Context, cfg)

	go watchPolicyRefresh(lc.Context, lc.IPPolicy, 15*time.Minute+37*time.Second+142039*time.Nanosecond)

	var wg sync.WaitGroup
	addr := fmt.Sprintf("%s:%d", cfg.bind, cfg.port)
	_ = Start(&wg, lc, addr, mux)

	go func() {
		for {
			sig := <-sigChan
			switch sig {
			case sigReload:
				slog.Info("reloading config", "signal", "SIGUSR1")

				// TODO kill connections to management
				tabVault, err := tabvault.OpenOrCreate(cfg.vaultPath)
				if err != nil {
					slog.Warn("reload failed, keeping current config", "component", "vault", "path", cfg.vaultPath, "err", err)
					continue
				}
				conf, err := ReadConfig(cfg.confPath, tabVault, ipDomains, networks)
				if err != nil {
					slog.Warn("reload failed, keeping current config", "component", "config", "path", cfg.confPath, "err", err)
					continue
				}
				conf.SetSigChan(sigChan)
				mux := http.NewServeMux()
				setupRouter(conf, mux)
				lc2 := tlsrouter.NewListenConfig(conf)
				lc2.IPPolicy = newIPPolicy(lc2.Context, cfg)
				_ = Start(&wg, lc2, addr, mux)

				// Gracefully shutdown old server
				go lc.Shutdown(context.Background())

				// Update server reference
				lc = lc2
			case sigInt:
				slog.Info("shutting down", "signal", "SIGINT", "grace", "5s")
				lc.Shutdown(context.Background())
				time.Sleep(5 * time.Second)
				os.Exit(1)
			case sigTerm:
				slog.Info("shutting down", "signal", "SIGTERM", "grace", "5s")
				lc.Shutdown(context.Background())
				time.Sleep(5 * time.Second)
				os.Exit(1)
			default:
				slog.Warn("unhandled signal", "signal", sig)
			}
		}
	}()

	wg.Wait()
}

func defaultIPListCacheDir() string {
	cacheHome := os.Getenv("XDG_CACHE_HOME")
	if cacheHome == "" {
		home, _ := os.UserHomeDir()
		cacheHome = filepath.Join(home, ".cache")
	}
	return filepath.Join(cacheHome, "tlsrouter", "iplist")
}

func defaultConfigDir() string {
	configHome := os.Getenv("XDG_CONFIG_HOME")
	if configHome == "" {
		home, _ := os.UserHomeDir()
		configHome = filepath.Join(home, ".config")
	}
	return filepath.Join(configHome, "tlsrouter")
}

// peekOption scans raw args for one of names and returns its value, or def.
func peekOption(args []string, names []string, def string) string {
	for i := range len(args) {
		for _, name := range names {
			if args[i] == name {
				if i+1 < len(args) {
					return args[i+1]
				}
			}
		}
	}
	return def
}

func envOrInt(key string, fallback int) int {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil || (n < 1 && n != -1) {
		slog.Warn("invalid env value, using default", "key", key, "value", v, "default", fallback)
		return fallback
	}
	return n
}

func envOrBool(key string, fallback bool) bool {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		slog.Warn("invalid env value, using default", "key", key, "value", v, "default", fallback)
		return fallback
	}
	return b
}

func splitList(s string) []string {
	s = strings.ReplaceAll(s, " ", ",")
	s = strings.ReplaceAll(s, ",,", ",")
	s = strings.TrimRight(s, ",")
	if len(s) == 0 {
		return nil
	}
	return strings.Split(s, ",")
}

func Start(wg *sync.WaitGroup, lc *tlsrouter.ListenConfig, addr string, mux *http.ServeMux) error {
	wg.Go(func() {

		slog.Info("listening", "addr", addr)
		if err := lc.ListenAndProxy(addr, mux); err != nil && !errors.Is(err, net.ErrClosed) {
			slog.Error("server error", "err", err)
		}
		slog.Info("server closed")
	})
	return nil
}

// ReadConfig reads and parses a JSON config file into a Config.
func ReadConfig(filePath string, tabVault *tabvault.TabVault, ipDomains []string, networks []net.IPNet) (tlsrouter.Config, error) {
	file, err := os.Open(filePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if len(ipDomains) == 0 {
				return tlsrouter.Config{}, fmt.Errorf("config %q not found and no --ip-domains configured — nothing to route", filePath)
			}
			slog.Warn("config not found, starting with empty config (ip-domains only)", "path", filePath)
			conf := &tlsrouter.Config{}
			conf.FilePath = filePath
			conf.TabVault = tabVault
			conf.Networks = networks
			conf.IPDomains = ipDomains
			return *conf, nil
		}
		return tlsrouter.Config{}, err
	}
	defer func() { _ = file.Close() }()

	reader := csv.NewReader(file)
	conf, err := tlsrouter.ReadCSVToConfig(reader)
	if err != nil {
		return tlsrouter.Config{}, fmt.Errorf("reading CSV %q: %w", filePath, err)
	}
	conf.FilePath = filePath
	conf.TabVault = tabVault
	conf.Networks = networks
	conf.IPDomains = ipDomains
	for _, domain := range conf.IPDomains {
		if strings.HasSuffix(domain, ".local") {
			continue
		}

		ips, err := net.LookupIP(domain)
		if err != nil {
			slog.Warn("ip-domain DNS lookup failed", "domain", domain, "err", err)
			continue
		}
		for _, ip := range ips {
			var found bool
			for _, existingIP := range conf.IPs {
				if existingIP.String() == ip.String() {
					found = true
					break
				}
			}
			if !found {
				conf.IPs = append(conf.IPs, ip)
			}
		}

		slog.Info("ip-domains resolved", "ips", conf.IPs)
	}

	customAlpns := []string{"ssh"}
	knownAlpns := ianaalpn.Names

	for _, alpn := range customAlpns {
		if !slices.Contains(knownAlpns, alpn) {
			knownAlpns = append(knownAlpns, alpn)
		}
	}

	if err := tlsrouter.LintConfig(conf, knownAlpns); nil != err {
		return *conf, err
	}

	// alpnsByDomain, configByALPN := tlsrouter.NormalizeConfig(conf)
	_, _ = tlsrouter.NormalizeConfig(conf)

	for _, app := range conf.Apps {
		for _, srv := range app.Services {
			snialpns := strings.Join(srv.Domains, ",") + "; " + strings.Join(srv.ALPNs, ",")
			fmt.Printf("   %s\n", snialpns)
			for _, b := range srv.Backends {
				fmt.Printf("      %s:%d\n", b.Address, b.Port)
			}
		}
	}

	info, err := os.Stat(filePath)
	if err != nil {
		return *conf, fmt.Errorf("config file disappeared %s: %w", filePath, err)
	}
	conf.FileTime = info.ModTime()

	conf.Hash = conf.ShortSHA2()
	return *conf, nil
}

func setupRouter(conf tlsrouter.Config, mux *http.ServeMux) {
	handleStatus := createHandleStatus(conf, time.Now())

	mux.HandleFunc("GET /version", handleVersion)
	mux.HandleFunc("GET /api/version", handleVersion)
	mux.HandleFunc("GET /api/public/version", handleVersion)

	mux.HandleFunc("GET /status", handleStatus)
	mux.HandleFunc("GET /api/status", handleStatus)
	mux.HandleFunc("GET /api/public/status", handleStatus)
}

func handleVersion(w http.ResponseWriter, r *http.Request) {
	_, _ = fmt.Fprintf(
		w,
		"{\n   \"name\": %q,\n   \"version\": %q,\n   \"commit\": %q,\n   \"date\": %q\n}\n",
		name, version, commit, date,
	)
}

type UptimeResponse struct {
	ConfigHash     string             `json:"config_hash"`
	ConfigDate     tlsrouter.JSONTime `json:"config_date"`
	ConfigRevision string             `json:"config_version"`
	SystemSeconds  float64            `json:"system_seconds"`
	SystemUptime   string             `json:"system_uptime"`
	APISeconds     float64            `json:"api_seconds"`
	APIUptime      string             `json:"api_uptime"`
}

func createHandleStatus(conf tlsrouter.Config, apiStart time.Time) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		systemUptime := time.Since(serverStart)
		sysSecs, _ := strconv.ParseFloat(fmt.Sprintf("%.3f", systemUptime.Seconds()), 64)
		apiUptime := time.Since(apiStart)
		apiSecs, _ := strconv.ParseFloat(fmt.Sprintf("%.3f", apiUptime.Seconds()), 64)

		response := UptimeResponse{
			ConfigRevision: conf.Revision,
			ConfigDate:     tlsrouter.JSONTime(conf.FileTime),
			ConfigHash:     conf.Hash,
			SystemSeconds:  sysSecs,
			SystemUptime:   formatDuration(systemUptime),
			APISeconds:     apiSecs,
			APIUptime:      formatDuration(apiUptime),
		}

		data, _ := json.MarshalIndent(response, "", "   ")
		_, _ = fmt.Fprintf(w, "%s\n", data)
	}
}

func formatDuration(d time.Duration) string {
	if d < 0 {
		d = -d
	}
	days := int(d / (24 * time.Hour))
	d -= time.Duration(days) * 24 * time.Hour
	hours := int(d / time.Hour)
	d -= time.Duration(hours) * time.Hour
	minutes := int(d / time.Minute)
	d -= time.Duration(minutes) * time.Minute
	seconds := int(d / time.Second)

	var parts []string
	if days > 0 {
		parts = append(parts, fmt.Sprintf("%dd", days))
	}
	if len(parts) > 0 || hours > 0 {
		parts = append(parts, fmt.Sprintf("%dh", hours))
	}
	if len(parts) > 0 || minutes > 0 {
		parts = append(parts, fmt.Sprintf("%dm", minutes))
	}
	if len(parts) > 0 || seconds > 0 {
		parts = append(parts, fmt.Sprintf("%ds", seconds))
	}
	if len(parts) == 0 {
		d -= time.Duration(seconds) * time.Second
		millis := int(d / time.Millisecond)
		parts = append(parts, fmt.Sprintf("%dms", millis))
	}

	return strings.Join(parts, " ")
}

// newIPPolicy builds the IP policy from CLI flags. It is rebuilt on config
// reload so its lifetime matches the listener that owns it.
func newIPPolicy(ctx context.Context, cfg MainConfig) *ippolicy.Policy {
	var err error
	var whitelist *iplist.IPList
	if cfg.ipWhitelistPath != "" {
		whitelist, err = iplist.NewIPList(ctx, iplist.IPListConfig{
			Source:   cfg.ipWhitelistPath,
			CacheDir: defaultIPListCacheDir(),
		})
		if err != nil {
			slog.Warn("ip-whitelist load failed, blacklist disabled", "err", err)
			whitelist = nil
		}
	}

	var blacklistExtra *iplist.IPList
	var gitBlacklist *ippolicy.IPPrefixSet
	if whitelist != nil {
		if cfg.ipBlacklistExtra != "" {
			blacklistExtra, err = iplist.NewIPList(ctx, iplist.IPListConfig{
				Source:   cfg.ipBlacklistExtra,
				CacheDir: defaultIPListCacheDir(),
				Optional: true,
			})
			if err != nil {
				slog.Warn("ip-blacklist-extra load failed", "err", err)
				blacklistExtra = nil
			}
		}
		if cfg.ipBlacklistRepo != "none" {
			gitBlacklist, err = ippolicy.NewIPPrefixSet(ctx, cfg.ipBlacklistRepo, cfg.ipBlacklistDir, []string{
				"tables/inbound/single_ips.txt",
				"tables/inbound/networks.txt",
			}, 0)
			if err != nil {
				slog.Warn("ip-blacklist load failed", "err", err)
				gitBlacklist = nil
			}
		}
	}

	policy := ippolicy.New(ctx, ippolicy.Config{
		Whitelist:      whitelist,
		Blacklist:      gitBlacklist,
		BlacklistExtra: blacklistExtra,
	})
	loaded, err := policy.Init(ctx)
	if err != nil {
		slog.Warn("init failed", "component", "ip-policy", "err", err)
	}
	if !loaded {
		slog.Info("waiting for first fetch", "component", "ip-policy")
		if _, err := policy.Load(ctx, true); err != nil {
			slog.Warn("load failed, failing open until next refresh", "component", "ip-policy", "err", err)
		}
	} else {
		slog.Info("loaded persistent cache", "component", "ip-policy")
		if _, err := policy.Load(ctx, false); err != nil {
			slog.Warn("load failed, keeping available policy data", "component", "ip-policy", "err", err)
		}
	}
	return policy
}

// watchPolicyRefresh revalidates the IP policy on a ticker and logs each
// completed refresh.
func watchPolicyRefresh(ctx context.Context, policy *ippolicy.Policy, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		started, err := policy.Revalidate(ctx)
		if err != nil {
			slog.Warn("refresh failed", "component", "ip-policy", "err", err)
			continue
		}
		if !started {
			continue
		}
		if _, err := policy.Load(ctx, true); err != nil {
			slog.Warn("refresh failed", "component", "ip-policy", "err", err)
		} else {
			slog.Info("refreshed", "component", "ip-policy", "has_value", policy.Status().HasValue)
		}
	}
}
