package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/mirza-src/vouch/internal/broker"
	"github.com/mirza-src/vouch/internal/channel"
	"github.com/mirza-src/vouch/internal/channel/telegram"
	"github.com/mirza-src/vouch/internal/policy"
	"github.com/mirza-src/vouch/internal/sshproxy"
)

func main() {
	defaultConfig := os.Getenv("VOUCH_CONFIG")
	if defaultConfig == "" {
		defaultConfig = "config.yaml"
	}
	configPath := flag.String("config", defaultConfig, "path to vouchd YAML config")
	flag.Parse()

	cfg, err := policy.LoadConfig(*configPath)
	if err != nil {
		log.Fatalf("load config: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var channels []channel.Channel
	var tgChan *telegram.Channel

	if cfg.Telegram.BotTokenEnv != "" && len(cfg.Telegram.AllowedChatIDs) > 0 {
		token := os.Getenv(cfg.Telegram.BotTokenEnv)
		if token == "" {
			log.Printf("warning: telegram env var %s is empty; telegram channel disabled", cfg.Telegram.BotTokenEnv)
		} else {
			tgChan, err = telegram.New(telegram.Options{
				BotToken:       token,
				AllowedChatIDs: cfg.Telegram.AllowedChatIDs,
			})
			if err != nil {
				log.Fatalf("init telegram channel: %v", err)
			}
			channels = append(channels, tgChan)
		}
	}

	eng := policy.NewEngine(cfg.Rules)
	brk := broker.New(broker.Options{
		Engine:         eng,
		Channels:       channels,
		DefaultTimeout: time.Duration(cfg.DefaultTimeoutSec) * time.Second,
		AuditLogPath:   cfg.AuditLog,
	})

	var wg sync.WaitGroup

	if tgChan != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			log.Printf("telegram channel polling started")
			if err := tgChan.Run(ctx); err != nil && ctx.Err() == nil {
				log.Printf("telegram channel stopped: %v", err)
			}
		}()
	}

	if cfg.SSHProxy.ListenSocket != "" && cfg.SSHProxy.UpstreamSocket != "" {
		proxy, err := sshproxy.New(sshproxy.Options{
			ListenSocket:        cfg.SSHProxy.ListenSocket,
			UpstreamSocket:      cfg.SSHProxy.UpstreamSocket,
			AllowedFingerprints: cfg.SSHProxy.AllowedFingerprints,
			Approver:            brk,
		})
		if err != nil {
			log.Fatalf("init sshproxy: %v", err)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			log.Printf("sshproxy listening on %s -> %s", cfg.SSHProxy.ListenSocket, cfg.SSHProxy.UpstreamSocket)
			if err := proxy.Serve(ctx); err != nil && ctx.Err() == nil {
				log.Printf("sshproxy error: %v", err)
			}
		}()
	}

	if cfg.HTTPAPI.Listen != "" {
		token := ""
		if cfg.HTTPAPI.TokenEnv != "" {
			token = os.Getenv(cfg.HTTPAPI.TokenEnv)
		}
		if token == "" {
			log.Printf("warning: http_api token_env %q is empty or unset; http_api disabled", cfg.HTTPAPI.TokenEnv)
		} else {
			wg.Add(1)
			go func() {
				defer wg.Done()
				log.Printf("http_api listening on %s", cfg.HTTPAPI.Listen)
				err := brk.ServeHTTP(ctx, cfg.HTTPAPI.Listen, broker.HTTPOptions{
					Token:       token,
					WebDir:      cfg.HTTPAPI.WebDir,
					CORSOrigins: cfg.HTTPAPI.CORSOrigins,
				})
				if err != nil && ctx.Err() == nil {
					log.Printf("http_api error: %v", err)
				}
			}()
		}
	}

	log.Printf("vouchd listening on %s", cfg.SocketPath)
	if err := brk.ServeUnix(ctx, cfg.SocketPath); err != nil {
		log.Fatalf("broker serve: %v", err)
	}

	stop()
	wg.Wait()
	log.Printf("vouchd shut down cleanly")
}
