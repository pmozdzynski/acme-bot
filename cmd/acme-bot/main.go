package main

import (
	"context"
	"flag"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"example.com/acme-bot/internal/acme"
	"example.com/acme-bot/internal/api"
	"example.com/acme-bot/internal/audit"
	"example.com/acme-bot/internal/authstore"
	"example.com/acme-bot/internal/config"
	"example.com/acme-bot/internal/notify"
	"example.com/acme-bot/internal/renew"
	"example.com/acme-bot/internal/store"
	"example.com/acme-bot/internal/ui"
)

func main() {
	configPath := flag.String("config", "/etc/acme-bot/config.yaml", "path to config file")
	allowLocalUserCreate := flag.Bool("allow-local-user-create", false,
		"show Admin → Users form to create local accounts (default: hidden)")
	flag.Parse()

	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Fatalf("config: %v", err)
	}
	if *allowLocalUserCreate {
		cfg.UI.AllowLocalUserCreate = true
	}
	authstore.DefaultNotifyEmail = cfg.Email

	if _, err := os.Stat(cfg.DNS.TSIGFile); err != nil {
		log.Fatalf("TSIG key file %s: %v (must match BIND masters)", cfg.DNS.TSIGFile, err)
	}

	st, err := store.New(cfg.DataDir)
	if err != nil {
		log.Fatalf("store: %v", err)
	}

	as, err := authstore.New(cfg.DataDir)
	if err != nil {
		log.Fatalf("authstore: %v", err)
	}

	adminUser := strings.TrimSpace(os.Getenv("ACME_BOT_BOOTSTRAP_ADMIN_USER"))
	if adminUser == "" {
		adminUser = strings.TrimSpace(cfg.UI.BootstrapAdminUser)
	}
	if adminUser == "" {
		adminUser = "admin"
	}
	adminPass := os.Getenv("ACME_BOT_BOOTSTRAP_ADMIN_PASSWORD")
	if adminPass == "" {
		adminPass = cfg.UI.BootstrapAdminPassword
	}
	if err := as.BootstrapAdmin(adminUser, adminPass); err != nil {
		log.Fatalf("bootstrap admin: %v", err)
	}

	al, err := audit.New(cfg.DataDir)
	if err != nil {
		log.Fatalf("audit: %v", err)
	}

	issuer := acme.NewIssuer(cfg, st, as)
	notifier := notify.New(as, st, al)
	web, err := ui.New(cfg, st, issuer, as, al, notifier)
	if err != nil {
		log.Fatalf("ui: %v", err)
	}
	srv := api.New(cfg, st, issuer, as, web, al)

	go renew.New(cfg, st, as, issuer, al, notifier).Start(context.Background())

	httpSrv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	log.Printf("acme-bot listening on %s (staging=%v zone=%s tsig=%s nameservers=%v ui=on renew=%s allow_local_user_create=%v)",
		cfg.Listen, cfg.LetsEncrypt.Staging, cfg.DNS.ZoneAcme, cfg.DNS.TSIGFile, cfg.DNS.UpdateNameservers(), cfg.Renew.Interval, cfg.UI.AllowLocalUserCreate)
	if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("server: %v", err)
	}
}
