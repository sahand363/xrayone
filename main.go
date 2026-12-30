package main

import (
	"crypto/tls"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/term"
)

var version = "1.3.1"

func main() {
	dir := os.Getenv("XRAY_ONE_DIR")
	if dir == "" {
		dir = "/etc/xray-one"
	}
	cmd := ""
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	switch cmd {
	case "serve":
		serve(dir)
	case "init":
		initDefaults(dir, true)
	case "", "menu", "setup":
		if cmd == "" && !term.IsTerminal(int(os.Stdin.Fd())) {
			serve(dir)
			return
		}
		// a middle server has no panel: its own menu
		if _, err := os.Stat(filepath.Join(dir, "panel.json")); err != nil && len(agentInsts()) > 0 {
			agentMenu()
			return
		}
		runMenu(dir)
	case "ipsiphon-stage": // dry run of the HideRoute download + patch (ipsiphon_wg.go)
		if len(os.Args) < 3 {
			fmt.Println("usage: xray-one ipsiphon-stage <empty dir>")
			os.Exit(2)
		}
		hrStageCLI(os.Args[2])
	case "detect":
		c := DetectCore()
		fmt.Printf("installed=%v version=%s service=%s config=%s api=%s\n", c.Installed, c.Version, c.Active, c.ConfigPath, c.APIAddr)
	case "install-xray":
		coreInstallCLI("")
	case "update":
		if err := selfUpdate(); err != nil {
			fmt.Println("Update failed:", err)
			os.Exit(1)
		}
	case "agent":
		agentMain(os.Args[2:])
	case "uninstall":
		// a middle server has no panel: remove the tunnel side instead
		if _, err := os.Stat(filepath.Join(dir, "panel.json")); err != nil && (len(agentInsts()) > 0 || agentLeftovers()) {
			agentPurge(len(os.Args) > 2 && (os.Args[2] == "-y" || os.Args[2] == "--yes"))
			return
		}
		uninstall(dir)
	case "backup":
		f := ""
		if len(os.Args) > 2 {
			f = os.Args[2]
		}
		if err := cliBackup(dir, f); err != nil {
			fmt.Println("Backup failed:", err)
			os.Exit(1)
		}
	case "restore":
		if len(os.Args) < 3 {
			fmt.Println("usage: xray-one restore FILE")
			os.Exit(2)
		}
		if err := cliRestore(dir, os.Args[2]); err != nil {
			fmt.Println("Restore failed:", err)
			os.Exit(1)
		}
	case "rescue":
		rescueMenu(dir)
	case "debug":
		f := ""
		if len(os.Args) > 2 {
			f = os.Args[2]
		}
		if err := cliDebug(dir, f); err != nil {
			fmt.Println("Debug file failed:", err)
			os.Exit(1)
		}
	case "version", "-v", "--version":
		fmt.Println("XRay One", version)
	default:
		fmt.Println("usage: xray-one [menu|serve|update|install-xray|backup [FILE]|restore FILE|rescue|debug [FILE]|uninstall|detect|version]\n       on a middle server: xray-one [menu|uninstall [-y]|agent status|debug [FILE]]")
	}
}

func serve(dir string) {
	app, err := NewApp(dir)
	if err != nil {
		log.Fatal(err)
	}
	if app.store.Cfg.User == "" {
		log.Fatal("no login configured yet: run `xray-one` first")
	}
	go app.Enforce()
	go app.certSyncLoop()
	go app.revLoop()
	go app.carrierLoop()
	go app.udpGuardLoop()
	go app.warpWatchLoop()
	go app.ipLimitLoop()
	go app.sniLoop()
	app.store.smFolderAdopt() // sm- clients made before this version
	go app.smNodeLoop()
	go xrayCheckLoop()
	go pvHealHelpers() // Proton helper configs hold only their own parts
	go serverCC()      // the server's country, for flags in link names
	app.graceLater()
	app.ddAdopt() // before any config write closes hand-opened inbounds again
	go app.ddLoop()
	go app.tunnelsOnStart()
	speeds.open(dir)
	go app.traffic.loop()
	app.subListenApply()
	cfg := app.store.Cfg
	srv := &http.Server{Addr: cfg.Listen, ReadHeaderTimeout: 10 * time.Second}
	if cfg.CertFile != "" && cfg.KeyFile != "" {
		if _, err := os.Stat(cfg.CertFile); err == nil {
			r := &certReloader{certFile: cfg.CertFile, keyFile: cfg.KeyFile}
			srv.TLSConfig = &tls.Config{GetCertificate: r.Get, MinVersion: tls.VersionTLS12}
			app.tls = true
			if cfg.Managed && cfg.Domain != "" {
				go app.renewLoop(dir)
			}
			srv.Handler = app.Routes()
			app.prevListenServe(srv.Handler, srv.TLSConfig)
			log.Printf("XRay One %s on %s", version, app.PanelURL())
			log.Fatal(srv.ListenAndServeTLS("", ""))
		}
		log.Printf("certificate %s not found, serving plain HTTP", cfg.CertFile)
	}
	srv.Handler = app.Routes()
	app.prevListenServe(srv.Handler, nil)
	log.Printf("XRay One %s on %s", version, app.PanelURL())
	log.Fatal(srv.ListenAndServe())
}

// renewLoop renews a certificate XRay One issued itself, 30 days before expiry.
func (a *App) renewLoop(dir string) {
	for {
		time.Sleep(time.Minute)
		cfg := a.store.Cfg
		if exp, _, err := certExpiry(cfg.CertFile); err == nil && time.Until(exp) < 30*24*time.Hour {
			if back, err := pauseWeb80(log.Printf); err != nil {
				log.Printf("certificate renewal failed: %v", err)
			} else {
				if _, _, err := ObtainCert(dir, cfg.Domain, cfg.AcmeEmail, log.Printf); err != nil {
					log.Printf("certificate renewal failed: %v", err)
				}
				back()
			}
		}
		time.Sleep(12 * time.Hour)
	}
}

func (a *App) PanelURL() string {
	c := a.store.Cfg
	scheme := "http"
	if a.tls || (c.CertFile != "" && c.KeyFile != "") {
		scheme = "https"
	}
	host := c.Domain
	if host == "" {
		host = c.PublicHost
	}
	if host == "" {
		host = "SERVER_IP"
	}
	return scheme + "://" + host + portOf(c.Listen) + c.BasePath
}

func portOf(listen string) string {
	if i := strings.LastIndex(listen, ":"); i >= 0 {
		return listen[i:]
	}
	return ""
}
