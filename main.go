package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"
)

var version = "dev"
var commit string

func main() {
	versionFlag := flag.Bool("version", false, "print version")
	configFlag := flag.String("config", "", "config file (default: config.yaml in current directory)")
	portFlag := flag.Int("port", 0, "override port (e.g. 5353 for testing)")
	listenFlag := flag.String("listen", "", "override listen address")
	flag.Parse()
	if *versionFlag {
		revision := commit
		if revision == "" {
			if info, ok := debug.ReadBuildInfo(); ok {
				for _, setting := range info.Settings {
					if setting.Key == "vcs.revision" {
						revision = setting.Value
						if len(revision) > 8 {
							revision = revision[:8]
						}
						break
					}
				}
			}
		}
		if revision == "" {
			revision = "unknown"
		}
		fmt.Printf("%s-%s\n", version, revision)
		return
	}

	cfgPath := *configFlag
	if cfgPath == "" {
		for _, name := range []string{"config.yaml", "config.yml"} {
			if _, err := os.Stat(name); err == nil {
				cfgPath = name
				break
			}
		}
	}
	if cfgPath == "" {
		logError("config not found: put config.yaml in current directory or use --config")
		os.Exit(2)
	}

	cfg, err := loadConfig(cfgPath)
	if err != nil {
		logError("load config failed err=%v", err)
		os.Exit(2)
	}
	if err := setupLogFile(cfg.LogFile); err != nil {
		logError("open log file failed err=%v", err)
		os.Exit(2)
	}
	srv, err := newServer(cfg, cfgPath)
	if err != nil {
		logError("init failed err=%v", err)
		os.Exit(2)
	}

	sigHup := make(chan os.Signal, 1)
	signal.Notify(sigHup, syscall.SIGHUP)
	go func() {
		for range sigHup {
			if err := srv.reload(); err != nil {
				logError("reload failed err=%v", err)
			}
		}
	}()

	sigStop := make(chan os.Signal, 1)
	signal.Notify(sigStop, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigStop
		logInfo("stopping %s", srv.statsString())
		os.Exit(0)
	}()

	if *portFlag != 0 {
		srv.cfg.Server.Port = *portFlag
	}
	if *listenFlag != "" {
		srv.cfg.Server.Listen = *listenFlag
	}
	logInfo("starting listen=%s:%d config=%s upstream_mode=%s rules=%d udp=%v tcp=%v",
		srv.cfg.Server.Listen, srv.cfg.Server.Port, cfgPath,
		srv.cfg.Upstream.Mode, len(srv.rules),
		srv.cfg.Server.ListenUDP(), srv.cfg.Server.ListenTCP())

	errCh := make(chan error, 2)

	if srv.cfg.Server.ListenUDP() {
		go func() { errCh <- srv.serveUDP() }()
	}
	if srv.cfg.Server.ListenTCP() {
		go func() { errCh <- srv.serveTCP() }()
	}
	err = <-errCh
	logError("server exited err=%v", err)
	os.Exit(1)
}
