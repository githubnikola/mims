package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"mims/internal/api"
	"mims/internal/config"
	mcrypto "mims/internal/crypto"
	"mims/internal/discovery"
	"mims/internal/peer"
	"mims/internal/store"
	"mims/internal/ui"
)

func usage() {
	fmt.Println(`mims commands:
  mims daemon [--user <name>] [--discovery-port N] [--ui-port N] [--tcp-port N]
  mims [--config-name <name>] [--config-port N]
  mims --list
  mims trust -u <user>
  mims -u <user> --ping
  mims -u <user> -m "message"
  mims -u <user> -f ./path/to/file
  mims inbox
  mims read <id>
  mims open <id>`)
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}
	switch os.Args[1] {
	case "daemon":
		if err := runDaemon(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
	case "trust":
		if err := runTrust(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
	case "inbox":
		if err := runInbox(); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
	case "read":
		if err := runRead(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
	case "open":
		if err := runOpen(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
	default:
		if err := runDefault(os.Args[1:]); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
	}
}

func runDaemon(args []string) error {
	fs := flag.NewFlagSet("daemon", flag.ContinueOnError)
	user := fs.String("user", "", "local user handle")
	discPort := fs.Int("discovery-port", 0, "udp discovery port")
	uiPort := fs.Int("ui-port", 0, "ui http port")
	tcpPort := fs.Int("tcp-port", 0, "api http port")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.LoadOptional()
	if err != nil {
		return err
	}
	if *user != "" {
		cfg.User = *user
	}
	if *discPort != 0 {
		cfg.DiscoveryPort = *discPort
	}
	if *uiPort != 0 {
		cfg.UIPort = *uiPort
	}
	if *tcpPort != 0 {
		cfg.TCPPort = *tcpPort
	}

	dataDir, err := config.DataDir()
	if err != nil {
		return err
	}
	logPath, closeLog, err := setupDaemonLogging(dataDir)
	if err != nil {
		return err
	}
	defer closeLog()
	log.Printf("daemon starting pid=%d data_dir=%s", os.Getpid(), dataDir)
	log.Printf("daemon logging file=%s", logPath)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if !config.Active(cfg) {
		uiServer := ui.NewServer("", dataDir, cfg.UIPort, cfg.DiscoveryPort, nil, nil)
		errCh := make(chan error, 1)
		runDaemonComponent(ctx, errCh, "ui", uiServer.Run)

		fmt.Printf("mims daemon status=requires_config ui=http://127.0.0.1:%d message=%q\n", cfg.UIPort, "requires config to be active")
		log.Printf("daemon status=requires_config ui_port=%d discovery_port=%d", cfg.UIPort, cfg.DiscoveryPort)
		select {
		case <-ctx.Done():
			log.Printf("daemon shutdown reason=context_done")
			return nil
		case err := <-errCh:
			if err == nil {
				log.Printf("daemon shutdown reason=ui_exit clean=true")
				return nil
			}
			log.Printf("daemon shutdown reason=ui_exit err=%v", err)
			return err
		}
	}

	identity, err := mcrypto.EnsureIdentity(dataDir)
	if err != nil {
		return err
	}
	st, err := store.New(dataDir)
	if err != nil {
		return err
	}

	apiServer := api.NewServer(cfg.User, dataDir, st, cfg.TCPPort)
	uiServer := ui.NewServer(cfg.User, dataDir, cfg.UIPort, cfg.DiscoveryPort, st, identity)

	errCh := make(chan error, 3)
	runDaemonComponent(ctx, errCh, "discovery", func(ctx context.Context) error {
		return discovery.RunResponder(ctx, cfg.User, identity.Fingerprint, mcrypto.PublicKeyB64(identity.PublicKey), cfg.DiscoveryPort, cfg.TCPPort, cfg.UIPort)
	})
	runDaemonComponent(ctx, errCh, "api", apiServer.Run)
	runDaemonComponent(ctx, errCh, "ui", uiServer.Run)

	fmt.Printf("mims daemon user=%s fp=%s discovery=%d ui=http://127.0.0.1:%d api=%d\n", cfg.User, identity.Fingerprint, cfg.DiscoveryPort, cfg.UIPort, cfg.TCPPort)
	log.Printf("daemon status=active user=%s fingerprint=%s discovery_port=%d ui_port=%d api_port=%d", cfg.User, identity.Fingerprint, cfg.DiscoveryPort, cfg.UIPort, cfg.TCPPort)
	select {
	case <-ctx.Done():
		log.Printf("daemon shutdown reason=context_done")
		return nil
	case err := <-errCh:
		if err == nil {
			log.Printf("daemon shutdown reason=component_exit clean=true")
			return nil
		}
		log.Printf("daemon shutdown reason=component_exit err=%v", err)
		return err
	}
}

func setupDaemonLogging(dataDir string) (string, func(), error) {
	logDir := filepath.Join(dataDir, "logs")
	if err := os.MkdirAll(logDir, 0o755); err != nil {
		return "", nil, err
	}
	logPath := filepath.Join(logDir, "daemon.log")
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return "", nil, err
	}
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	log.SetOutput(io.MultiWriter(os.Stderr, f))
	return logPath, func() {
		_ = f.Close()
	}, nil
}

func runDaemonComponent(ctx context.Context, errCh chan<- error, name string, fn func(context.Context) error) {
	go func() {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("daemon component panic name=%s panic=%v stack=%s", name, r, string(debug.Stack()))
				errCh <- fmt.Errorf("component %s panic: %v", name, r)
			}
		}()
		log.Printf("daemon component start name=%s", name)
		err := fn(ctx)
		if err != nil {
			log.Printf("daemon component stop name=%s err=%v", name, err)
		} else {
			log.Printf("daemon component stop name=%s clean=true", name)
		}
		errCh <- err
	}()
}

func discoveryPortFromConfigOrDefault() int {
	cfg, err := config.LoadOptional()
	if err != nil {
		return config.DefaultDiscoveryPort
	}
	if cfg.DiscoveryPort == 0 {
		return config.DefaultDiscoveryPort
	}
	return cfg.DiscoveryPort
}

func runList(discoveryPort int, dataDir string) error {
	fresh, err := discovery.ProbePeers(discoveryPort, 900*time.Millisecond)
	if err != nil {
		return err
	}
	cached, _ := peer.LoadCache(dataDir)
	merged := peer.MergeCache(cached, fresh)
	if err := peer.SaveCache(dataDir, merged); err != nil {
		return err
	}
	show := fresh
	if len(show) == 0 {
		show = merged
	}
	fmt.Printf("%-14s %-16s %-14s %-10s\n", "USER", "IP", "FINGERPRINT", "LAST_SEEN")
	for _, p := range show {
		t := time.Unix(p.LastSeen, 0).Format(time.RFC3339)
		fmt.Printf("%-14s %-16s %-14s %-10s\n", p.User, p.IP, p.Fingerprint, t)
	}
	if len(show) == 0 {
		fmt.Println("no peers discovered")
	}
	return nil
}

func runDefault(args []string) error {
	fs := flag.NewFlagSet("mims", flag.ContinueOnError)
	list := fs.Bool("list", false, "discover peers")
	toUser := fs.String("u", "", "target user")
	ping := fs.Bool("ping", false, "send ping")
	msg := fs.String("m", "", "send message")
	filePath := fs.String("f", "", "send file")
	discPort := fs.Int("discovery-port", 0, "override discovery port")
	configName := fs.String("config-name", "", "set local config user name")
	configPort := fs.Int("config-port", 0, "set local discovery port in config")
	if err := fs.Parse(args); err != nil {
		return err
	}

	nameSet := flagWasSet(fs, "config-name")
	portSet := flagWasSet(fs, "config-port")
	if nameSet || portSet {
		cfg, path, err := updateConfigFromFlags(*configName, nameSet, *configPort, portSet)
		if err != nil {
			return err
		}
		status := "requires_config"
		if config.Active(cfg) {
			status = "active"
		}
		fmt.Printf("config saved path=%s user=%q discovery=%d ui=%d api=%d status=%s\n", path, cfg.User, cfg.DiscoveryPort, cfg.UIPort, cfg.TCPPort, status)
		if !*list && *toUser == "" && !*ping && *msg == "" && *filePath == "" {
			return nil
		}
	}

	dataDir, err := config.DataDir()
	if err != nil {
		return err
	}
	if *discPort == 0 {
		*discPort = discoveryPortFromConfigOrDefault()
	}

	if *list {
		return runList(*discPort, dataDir)
	}
	if *toUser == "" {
		usage()
		return fmt.Errorf("target user required with -u")
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	identity, err := mcrypto.EnsureIdentity(dataDir)
	if err != nil {
		return err
	}
	target, err := discoverTarget(dataDir, *toUser, *discPort)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if *ping {
		out, err := api.SendPing(ctx, nil, identity, cfg.User, target)
		if err != nil {
			return err
		}
		b, _ := json.MarshalIndent(out, "", "  ")
		fmt.Println(string(b))
	}
	if *msg != "" {
		if err := api.SendMessage(ctx, nil, identity, cfg.User, target, *msg); err != nil {
			return err
		}
		st, err := store.New(dataDir)
		if err != nil {
			fmt.Fprintln(os.Stderr, "warning: sent message but failed to open local store:", err)
		} else {
			rec := store.MessageRecord{
				Kind:            "message",
				From:            cfg.User,
				To:              target.User,
				TS:              time.Now().Unix(),
				Text:            *msg,
				FromFingerprint: identity.Fingerprint,
			}
			if err := st.Append(rec); err != nil {
				fmt.Fprintln(os.Stderr, "warning: sent message but failed to save local history:", err)
			}
		}
		fmt.Println("message sent")
	}
	if *filePath != "" {
		if err := api.SendFile(ctx, nil, identity, cfg.User, target, *filePath); err != nil {
			return err
		}
		st, err := store.New(dataDir)
		if err != nil {
			fmt.Fprintln(os.Stderr, "warning: sent file but failed to open local store:", err)
		} else {
			size := int64(0)
			if info, statErr := os.Stat(*filePath); statErr == nil {
				size = info.Size()
			}
			rec := store.MessageRecord{
				Kind:            "file",
				From:            cfg.User,
				To:              target.User,
				TS:              time.Now().Unix(),
				FilePath:        *filePath,
				FileName:        filepath.Base(*filePath),
				FileSize:        size,
				FromFingerprint: identity.Fingerprint,
			}
			if err := st.Append(rec); err != nil {
				fmt.Fprintln(os.Stderr, "warning: sent file but failed to save local history:", err)
			}
		}
		fmt.Println("file sent")
	}
	if !*ping && *msg == "" && *filePath == "" {
		return fmt.Errorf("no action provided; use --ping or -m or -f")
	}
	return nil
}

func flagWasSet(fs *flag.FlagSet, name string) bool {
	found := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			found = true
		}
	})
	return found
}

func updateConfigFromFlags(configName string, nameSet bool, configPort int, portSet bool) (config.Config, string, error) {
	cfg, err := config.LoadOptional()
	if err != nil {
		return config.Config{}, "", err
	}
	if nameSet {
		cfg.User = strings.TrimSpace(configName)
	}
	if portSet {
		if configPort <= 0 || configPort > 65535 {
			return config.Config{}, "", fmt.Errorf("config-port must be between 1 and 65535")
		}
		cfg.DiscoveryPort = configPort
	}
	cfg, err = config.Save(cfg)
	if err != nil {
		return config.Config{}, "", err
	}
	path, err := config.ConfigPath()
	if err != nil {
		return config.Config{}, "", err
	}
	return cfg, path, nil
}

func discoverTarget(dataDir, user string, discoveryPort int) (peer.DiscoveredPeer, error) {
	fresh, _ := discovery.ProbePeers(discoveryPort, 900*time.Millisecond)
	cached, _ := peer.LoadCache(dataDir)
	merged := peer.MergeCache(cached, fresh)
	_ = peer.SaveCache(dataDir, merged)
	target, ok := peer.NewestByUser(merged, user)
	if !ok {
		return peer.DiscoveredPeer{}, fmt.Errorf("could not find discovered user %q", user)
	}
	return target, nil
}

func runTrust(args []string) error {
	fs := flag.NewFlagSet("trust", flag.ContinueOnError)
	user := fs.String("u", "", "peer user")
	discPort := fs.Int("discovery-port", 0, "override discovery port")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *user == "" {
		return fmt.Errorf("-u is required")
	}
	dataDir, err := config.DataDir()
	if err != nil {
		return err
	}
	if *discPort == 0 {
		*discPort = discoveryPortFromConfigOrDefault()
	}
	target, err := discoverTarget(dataDir, *user, *discPort)
	if err != nil {
		return err
	}
	trust, err := peer.LoadTrust(dataDir)
	if err != nil {
		return err
	}
	trust[*user] = peer.TrustedPeer{
		PublicKeyB64: target.PubKeyB64,
		Fingerprint:  target.Fingerprint,
		LastIP:       target.IP,
		LastSeen:     time.Now().Unix(),
	}
	if err := peer.SaveTrust(dataDir, trust); err != nil {
		return err
	}
	fmt.Printf("trusted user=%s fingerprint=%s ip=%s\n", *user, target.Fingerprint, target.IP)
	return nil
}

func runInbox() error {
	dataDir, err := config.DataDir()
	if err != nil {
		return err
	}
	st, err := store.New(dataDir)
	if err != nil {
		return err
	}
	items, err := st.ListRecent(30)
	if err != nil {
		return err
	}
	for _, it := range items {
		preview := it.Text
		if it.Kind == "file" {
			preview = it.FileName
		}
		fmt.Printf("%s  %s  %s->%s  %s\n", it.ID, it.Kind, it.From, it.To, preview)
	}
	if len(items) == 0 {
		fmt.Println("inbox empty")
	}
	return nil
}

func runRead(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: mims read <id>")
	}
	id := strings.TrimSpace(args[0])
	dataDir, err := config.DataDir()
	if err != nil {
		return err
	}
	st, err := store.New(dataDir)
	if err != nil {
		return err
	}
	rec, ok, err := st.GetByID(id)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("id not found: %s", id)
	}
	b, _ := json.MarshalIndent(rec, "", "  ")
	fmt.Println(string(b))
	return nil
}

func openPath(path string) error {
	if runtime.GOOS == "darwin" {
		return exec.Command("open", path).Run()
	}
	return exec.Command("xdg-open", path).Run()
}

func runOpen(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: mims open <id>")
	}
	id := strings.TrimSpace(args[0])
	dataDir, err := config.DataDir()
	if err != nil {
		return err
	}
	st, err := store.New(dataDir)
	if err != nil {
		return err
	}
	rec, ok, err := st.GetByID(id)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("id not found: %s", id)
	}
	if rec.Kind == "file" {
		if rec.FilePath == "" {
			return fmt.Errorf("record has no file path")
		}
		if err := openPath(rec.FilePath); err != nil {
			return err
		}
		fmt.Println("opened", rec.FilePath)
		return nil
	}
	fmt.Println(rec.Text)
	return nil
}
