package main

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target amd64,arm64 bpf ./bpf/main.c -- -I./bpf

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"os/user"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"

	"honeymesh/internal/license"
	"honeymesh/internal/mesh"
)

const Version = "v2.3.3-Iron-Hive"

func printStartupBanner() {
	fmt.Println("\x1b[38;5;208m" +
		"    ^^       ^^\n" +
		"^^        (`-=-=-=-=-`)         ^^\n" +
		"        (`-=-=-=-=-=-=-`)  ^^         ^^\n" +
		"  ^^   (`-=-=-=-=-=-=-=-`)   ^^                            ^^\n" +
		"      ( `-=-=-=-(@)-=-=-` )      ^^\n" +
		"      (`-=-=-=-=-=-=-=-=-`)  ^^\n" +
		"      (`-=-=-=-=-=-=-=-=-`)              ^^\n" +
		"      (`-=-=-=-=-=-=-=-=-`)                      ^^\n" +
		"      (`-=-=-=-=-=-=-=-=-`)  ^^\n" +
		"       (`-=-=-=-=-=-=-=-`)          ^^\n" +
		"        (`-=-=-=-=-=-=-`)  ^^                 ^^\n" +
		"          (`-=-=-=-=-`)\n" +
		"           `-=-=-=-=-`\n" +
		"------------------------------------------------\x1b[0m")
	fmt.Printf("🍯  Honey Mesh %s Active\n", Version)
}

func main() {
	// ─────────────────────────────────────────────
	// 1. SYSTEM PREP
	// ─────────────────────────────────────────────
	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatalf("[BOOT]⬡ Failed to raise memlock limit: %v", err)
	}

	// ─────────────────────────────────────────────
	// 2. FLAGS
	// ─────────────────────────────────────────────
	flag.StringVar(&configFile, "config", "honeymesh.json", "Path to configuration file")
	genTokenFlag := flag.Bool("token", false, "Generate Mesh Join Token")
	joinUrlFlag := flag.String("join", "", "Join mesh master (URL)")
	joinTokenFlag := flag.String("t", "", "Join token")
	registerExchangeFlag := flag.String("register-exchange", "", "Register this node with NetTools.cloud (base URL)")
	enrollTokenFlag := flag.String("enroll-token", "", "NetTools.cloud enrollment token")
	repairFlag := flag.Bool("repair", false, "Repair/Regenerate local identity")
	setClusterIDFlag := flag.String("set-cluster-id", "", "Manually set cluster ID")
	flag.Parse()

	// ─────────────────────────────────────────────
	// 3. LICENSE + CLUSTER ID
	// ─────────────────────────────────────────────
	if *setClusterIDFlag != "" {
		if err := license.SetClusterID(*setClusterIDFlag); err != nil {
			log.Fatalf("[HoneyMesh] Failed to set Cluster ID: %v", err)
		}
		fmt.Println("Cluster ID updated. Restart required.")
		return
	}

	clusterID := license.GetOrGenerateClusterID()
	if clusterID == "" {
		log.Printf("[HoneyMesh] Active Cluster ID: (unbound)")
	} else {
		log.Printf("[HoneyMesh] Active Cluster ID: %s", clusterID)
	}

	errLicense := license.LoadAndVerify("license.json", clusterID)
	license.LoadClockState()

	if errLicense != nil {
		log.Printf("[HoneyMesh] License/Clock error: %v. Community mode active.", errLicense)
	} else {
		log.Println("[HoneyMesh] Pro license validated")
	}

	go license.StartLicenseMonitor(handleLicenseRuntimeStateChange)

	// ─────────────────────────────────────────────
	// 4. CLI MODES
	// ─────────────────────────────────────────────
	if *repairFlag {
		loadConfig()
		RepairIdentity()
		return
	}
	if *genTokenFlag {
		loadConfig()
		generateJoinToken()
		return
	}
	if *joinUrlFlag != "" {
		if *joinTokenFlag == "" {
			log.Fatal("[HoneyMesh] Join requires -t <token>")
		}
		loadConfig()
		performJoin(*joinUrlFlag, *joinTokenFlag)
		return
	}
	if *registerExchangeFlag != "" {
		if *enrollTokenFlag == "" {
			log.Fatal("[HoneyMesh] NetTools registration requires -enroll-token <token>")
		}
		loadConfig()
		initNodeIdentity()
		if err := registerWithExchange(*registerExchangeFlag, *enrollTokenFlag); err != nil {
			log.Fatalf("[HoneyMesh] NetTools registration failed: %v", err)
		}
		fmt.Printf("NetTools.cloud registration complete. Node ID: %s\n", config.Exchange.NodeID)
		return
	}

	// ─────────────────────────────────────────────
	// 5. CORE INIT
	// ─────────────────────────────────────────────
	loadConfig()
	if err := refreshMarketplaceLicense(); err != nil {
		log.Printf("[LICENSE] Marketplace refresh at startup: %v", err)
	}
	syncLicenseConfigState()
	initNodeIdentity()

	if config.Security.AllowlistBase != nil && *config.Security.AllowlistBase {
		initAllowlist(baseAllowlistCIDRs())
	} else {
		initAllowlist(nil)
	}

	banExpirations = make(map[string]time.Time, 4096)
	banMeta = make(map[string]BanMeta, 4096)
	lastJA4ByIP = make(map[string]string, 4096)
	lastJA3ByIP = make(map[string]string, 4096)
	scanCounts = make(map[string]map[string]time.Time, 1024)
	trapHitCounts = make(map[string][]time.Time, 1024)
	ja4Blacklist = make(map[string]time.Time, 4096)
	ja3Blacklist = make(map[string]time.Time, 4096)
	xdpLinks = make(map[string]link.Link)
	logChan = make(chan Event, 16384)
	storeChan = make(chan Event, 8192)
	remoteBanCache = make(map[string]time.Time, 4096)
	remoteAllowCache = make(map[string]time.Time, 4096)
	remoteBanSources = make(map[string]map[string]struct{}, 4096)
	exchangePublished = make(map[string]time.Time, 4096)
	exchangeSeenFeed = make(map[string]time.Time, 4096)
	exchangeObservedClusters = make(map[string]time.Time, 256)
	trapStatus = make(map[string]trapRuntime, 256)

	seedJA4BlacklistFromConfig()
	seedJA3BlacklistFromConfig()

	if config.MaxTrapConcurrency > 0 {
		trapSem = make(chan struct{}, config.MaxTrapConcurrency)
	} else {
		trapSem = make(chan struct{}, 2048)
	}

	// ─────────────────────────────────────────────
	// 6. KERNEL + DATABASE
	// ─────────────────────────────────────────────
	if err := loadBpfObjects(&bpfObjs, nil); err != nil {
		log.Fatalf("[HoneyMesh] Failed to load eBPF objects: %v", err)
	}
	defer bpfObjs.Close()

	// Configure event sampling rate (1 = no sampling, N = emit 1 of N allow events).
	if bpfObjs.EventSampleRate != nil {
		sample := uint32(16)
		if config.Security.EventSampleN > 0 {
			sample = uint32(config.Security.EventSampleN)
		}
		key := uint32(0)
		_ = bpfObjs.EventSampleRate.Put(key, sample)
	}

	syncWhitelist()
	initDB()
	loadHistoryFromDB()
	log.Println("[BOOT]⬡ History load complete")
	log.Println("[BOOT]⬡ Loading bans from DB")
	loadBansFromDB()
	log.Println("[BOOT]⬡ Ban load complete")
	log.Println("[BOOT]⬡ Loading trust store")
	initTrustStore()
	log.Println("[BOOT]⬡ Trust store ready")

	// ─────────────────────────────────────────────
	// 7. BACKGROUND WORKERS + TRAPS
	// ─────────────────────────────────────────────
	log.Println("[BOOT]⬡ Starting background workers")
	shutdown := make(chan struct{})
	go startRingbufReader(shutdown)
	go startLogWorker(shutdown)
	go startDBWriter(shutdown)
	go startTelemetryMonitor(shutdown)
	go startScanCleanup(shutdown)
	go startBanCleanup(shutdown)
	go startJA3Cleanup(shutdown)
	go startRemoteBanCleanup(shutdown)
	go startTrustCleanup(shutdown)
	go startExchangeSyncLoop(shutdown)
	go startWatchdogLoop(shutdown)
	go startMarketplaceLicenseRefresh(shutdown)
	startTraps()
	log.Println("[BOOT]⬡ Background workers running")

	// ─────────────────────────────────────────────
	// 8. ADMIN TOKEN + BIND IP FALLBACK
	// ─────────────────────────────────────────────
	if config.AdminToken == "" {
		b := make([]byte, 16)
		if _, err := rand.Read(b); err != nil {
			log.Fatalf("[BOOT]⬡ Failed to generate admin token: %v", err)
		}
		config.AdminToken = hex.EncodeToString(b)
		if !saveConfig() {
			log.Fatal("[BOOT]⬡ Could not save generated admin token")
		}
		log.Printf("[BOOT]⬡ Generated and saved admin token")
	}
	if config.BindIP == "" {
		ips := getAvailableIPs()
		if len(ips) > 0 {
			config.BindIP = ips[0]
		} else {
			config.BindIP = "0.0.0.0"
		}
	}

	// ─────────────────────────────────────────────
	// 9. MESH FEDERATION
	// ─────────────────────────────────────────────
	log.Println("[HoneyMesh][Mesh] Starting trusted network controller...")

	mPort, _ := strconv.Atoi(config.MeshPort)
	if mPort == 0 {
		mPort = 9000
	}
	log.Printf("[MESH] Controller listening at %s:%d", config.BindIP, mPort)

	cert, err := tls.LoadX509KeyPair(config.Security.CertFile, config.Security.KeyFile)
	if err != nil {
		log.Fatalf("[Mesh] Failed to load TLS cert/key: %v", err)
	}

	caCert, err := os.ReadFile(config.Security.CACert)
	if err != nil {
		log.Fatalf("[Mesh] Failed to load CA cert: %v", err)
	}

	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caCert) {
		log.Fatalf("[Mesh] Failed to parse CA certificate")
	}

	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS13,
	}

	clientTLS := &tls.Config{
		Certificates:       []tls.Certificate{cert},
		RootCAs:            caPool,
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true,
	}

	statsFn := func() mesh.HeartbeatStats {
		s := localSurfaceStats()
		return mesh.HeartbeatStats{
			Traps:   s.Traps,
			Ifaces:  s.Ifaces,
			Surface: s.Surface,
			IPs:     localIfaceIPs(),
		}
	}
	strictHB := config.Security.StrictHeartbeatAddr != nil && *config.Security.StrictHeartbeatAddr
	scp = mesh.StartMeshServer(config.BindIP, advertiseAddr(), mPort, tlsCfg, clientTLS, handleRemoteBan, handleRemoteAllow, addPeer, statsFn, strictHB)

	if trustedMeshNetworkEnabled() {
		for _, peer := range config.Mesh.Peers {
			if peer != config.BindIP && !strings.HasPrefix(peer, config.BindIP+":") {
				go scp.ConnectToPeer(peer)
			}
		}
	}
	go startMeshReconnectLoop(shutdown)

	// ─────────────────────────────────────────────
	// 10. RESTORE STATE + ATTACH INTERFACES
	// ─────────────────────────────────────────────
	if premiumFeaturesEnabled() {
		banMutex.Lock()
		for ip := range banExpirations {
			applyRemoteBanKernelOnly(ip)
		}
		banMutex.Unlock()
	}

	go func() {
		ifaceMode := IfaceEnforce
		if len(config.Ifaces) > 0 {
			log.Printf("[BOOT]⬡ Attaching interfaces (%d)...", len(config.Ifaces))
		}
		for _, ifName := range config.Ifaces {
			applyInterfaceMode(ifName, ifaceMode)
		}
		if len(config.Ifaces) > 0 {
			log.Printf("[BOOT]⬡ Interface attach complete")
		}
	}()

	// ─────────────────────────────────────────────
	// 11. DASHBOARD
	// ─────────────────────────────────────────────
	waitForTrapStartup(5 * time.Second)
	waitForRingbufStartup(5 * time.Second)
	if strings.ToLower(config.UIMode) == "tui" {
		// Keep logs from breaking the TUI layout.
		if f, err := os.OpenFile("tui.log", os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600); err == nil {
			log.SetOutput(f)
		}
		log.Print("[BOOT]⬡ Admin token available in the private configuration")
		printStartupBanner()
		go startTUI(shutdown)
	} else {
		log.Printf("[DASHBOARD] SOC Console running on https://%s:%s", config.BindIP, config.WebPort)
		log.Print("[BOOT]⬡ Admin token available in the private configuration")
		printStartupBanner()
		go startSecureDashboard(config.WebPort)
	}

	if config.DropPrivileges {
		if err := dropPrivileges(); err != nil {
			log.Printf("[SEC] Failed to drop privileges: %v", err)
		} else {
			log.Printf("[SEC] Dropped privileges")
		}
	}

	// ─────────────────────────────────────────────
	// 12. GRACEFUL SHUTDOWN
	// ─────────────────────────────────────────────
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	<-sigChan

	log.Println("[HoneyMesh] Shutdown signal received...")
	close(shutdown)
	time.Sleep(200 * time.Millisecond)
	detachFirewall()
	if db != nil {
		db.Close()
	}
	os.Exit(0)
}

func init() {
	mesh.ValidateJoinToken = validateAndUseJoinToken
	mesh.MaxNodesAllowed = license.MaxNodes
	mesh.SharingEnabled = trustedMeshNetworkEnabled
	mesh.LocalPeerCapability = currentPeerCapability
	mesh.ValidatePeerCapability = validatePeerCapability
	mesh.ValidateBanSignal = validateTrustedNetworkSignal
	mesh.PeerCapabilityObserved = applyTrustedMeshNetworkPolicy
	mesh.PeerCount = func() int {
		return meshPeerCount()
	}
}

func meshPeerCount() int {
	seen := make(map[string]struct{})
	for _, p := range config.Mesh.Peers {
		peer := normalizePeerAddr(p)
		if peer == "" {
			continue
		}
		seen[peer] = struct{}{}
	}
	return len(seen)
}

func handleRemoteBan(peer string, signal mesh.BanSignal, observedAt time.Time) {
	emitRemoteMeshSignal(peer, signal, observedAt)
	handleRemoteReport(peer, signal, observedAt)
}

func handleRemoteAllow(peer, ip, reason string, observedAt time.Time, ttl time.Duration) {
	handleRemoteAllowReport(peer, ip, reason, observedAt, ttl)
}

func addPeer(peer string) {
	if peer == "" {
		return
	}
	// Auto-trust mesh peers (whitelist peer IPs).
	if host, _, err := net.SplitHostPort(peer); err == nil {
		addTrustedPeerIP(host)
	}
	exists := false
	for _, p := range config.Mesh.Peers {
		if p == peer {
			exists = true
			break
		}
	}
	if !exists {
		config.Mesh.Peers = append(config.Mesh.Peers, peer)
		saveConfig()
	}
	broadcastPeers()
}

func removePeer(peer string) {
	if peer == "" {
		return
	}
	out := make([]string, 0, len(config.Mesh.Peers))
	for _, p := range config.Mesh.Peers {
		if p != peer {
			out = append(out, p)
		}
	}
	config.Mesh.Peers = out
	saveConfig()
}

func dropPrivileges() error {
	targetUID, targetGID, err := resolveDropIDs()
	if err != nil {
		return err
	}

	// Best-effort ownership fixes for files we write after startup.
	_ = os.Chown("honeymesh.db", targetUID, targetGID)
	_ = os.Chown("honeymesh.json", targetUID, targetGID)
	_ = os.Chown("license.json", targetUID, targetGID)

	// Keep capabilities across setuid.
	if err := unix.Prctl(unix.PR_SET_KEEPCAPS, 1, 0, 0, 0); err != nil {
		return err
	}

	if err := syscall.Setgid(targetGID); err != nil {
		return err
	}
	if err := syscall.Setuid(targetUID); err != nil {
		return err
	}
	if err := setCaps(); err != nil {
		return err
	}
	privDropped = true
	return nil
}

func setCaps() error {
	// Request minimal caps for XDP attach/detach and raw sockets.
	caps := []int{
		unix.CAP_NET_ADMIN,
		unix.CAP_NET_RAW,
		unix.CAP_BPF,
		unix.CAP_PERFMON,
	}

	var hdr unix.CapUserHeader
	hdr.Version = unix.LINUX_CAPABILITY_VERSION_3
	hdr.Pid = 0
	data := [2]unix.CapUserData{}
	for _, c := range caps {
		idx := c / 32
		bit := uint(c % 32)
		data[idx].Permitted |= 1 << bit
		data[idx].Effective |= 1 << bit
	}
	return unix.Capset(&hdr, &data[0])
}

func resolveDropIDs() (int, int, error) {
	if config.DropUser == "" || config.DropUser == "nobody" {
		if uidStr, ok := os.LookupEnv("SUDO_UID"); ok {
			gidStr, _ := os.LookupEnv("SUDO_GID")
			uid, err := strconv.Atoi(uidStr)
			if err != nil {
				return 0, 0, err
			}
			gid, err := strconv.Atoi(gidStr)
			if err != nil {
				return 0, 0, err
			}
			return uid, gid, nil
		}
	}

	u, err := user.Lookup(config.DropUser)
	if err != nil {
		return 0, 0, err
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return 0, 0, err
	}
	gid := uid
	if config.DropGroup != "" {
		g, err := user.LookupGroup(config.DropGroup)
		if err != nil {
			return 0, 0, err
		}
		gid, err = strconv.Atoi(g.Gid)
		if err != nil {
			return 0, 0, err
		}
	}
	return uid, gid, nil
}
