package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/mirza-src/vouch/internal/mcp"
	"github.com/mirza-src/vouch/internal/protocol"
	"github.com/mirza-src/vouch/internal/tools"
)

func main() {
	logger := log.New(os.Stderr, "vouch-mcp: ", log.LstdFlags)

	socketPath := flag.String("socket", protocol.DefaultSocketPath(), "Path to vouchd Unix socket (env: VOUCH_SOCKET)")
	sshAuthSock := flag.String("ssh-auth-sock", os.Getenv("VOUCH_SSH_AUTH_SOCK"), "Optional SSH_AUTH_SOCK passed to git commands (env: VOUCH_SSH_AUTH_SOCK)")
	sudoBin := flag.String("sudo-bin", os.Getenv("VOUCH_SUDO_BIN"), "Optional sudo binary (e.g. vouch-sudo; default: sudo -n) (env: VOUCH_SUDO_BIN)")
	flag.Parse()

	client := protocol.NewClient(*socketPath)
	tb := tools.NewToolbox(client, nil, tools.Config{
		SSHAuthSock: *sshAuthSock,
		SudoBin:     *sudoBin,
	})
	srv := mcp.NewServer(tb, mcp.ServerInfo{
		Name:    "vouch-mcp",
		Version: "0.1.0",
	}, logger)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := srv.Serve(ctx, os.Stdin, os.Stdout); err != nil && !errors.Is(err, context.Canceled) {
		logger.Fatalf("server error: %v", err)
	}
}
