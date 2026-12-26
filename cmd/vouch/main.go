package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/mirza-src/vouch/internal/protocol"
)

func main() {
	if len(os.Args) < 2 || os.Args[1] != "ask" {
		fmt.Fprintf(os.Stderr, "usage: vouch ask --capability <cap> --operation <op> [--target <target>] [--summary <text>] [--socket <path>] [--timeout <sec>]\n")
		os.Exit(2)
	}

	fs := flag.NewFlagSet("ask", flag.ExitOnError)
	capability := fs.String("capability", "", "capability name (e.g. ssh, sudo, generic)")
	operation := fs.String("operation", "", "operation name (e.g. exec, sign_commit)")
	target := fs.String("target", "", "target identifier")
	summary := fs.String("summary", "", "human-readable summary")
	socket := fs.String("socket", "", "vouchd Unix socket path")
	timeoutSec := fs.Int("timeout", 0, "optional approval timeout in seconds")

	if err := fs.Parse(os.Args[2:]); err != nil {
		os.Exit(2)
	}
	if *capability == "" || *operation == "" {
		fmt.Fprintf(os.Stderr, "vouch ask: --capability and --operation are required\n")
		os.Exit(2)
	}

	client := protocol.NewClient(*socket)
	req := protocol.Request{
		Capability: *capability,
		Operation:  *operation,
		Target:     *target,
		Summary:    *summary,
		CallerPID:  os.Getpid(),
		CallerCmd:  strings.Join(os.Args, " "),
		TimeoutSec: *timeoutSec,
	}

	resp, err := client.RequestApproval(context.Background(), req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "vouch: %v\n", err)
		os.Exit(1)
	}
	if resp.Decision != protocol.DecisionAllow {
		fmt.Fprintf(os.Stderr, "denied (%s): %s\n", resp.Channel, resp.Reason)
		os.Exit(1)
	}
	fmt.Printf("allowed (%s): %s\n", resp.Channel, resp.Reason)
}
