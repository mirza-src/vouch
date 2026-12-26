package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"

	"github.com/mirza-src/vouch/internal/protocol"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, "usage: vouch-sudo <cmd> [args...]\n")
		os.Exit(2)
	}

	cmdName := os.Args[1]
	args := os.Args[2:]
	target := strings.TrimSpace(strings.Join(os.Args[1:], " "))

	binaryPath, err := exec.LookPath(cmdName)
	if err != nil {
		fmt.Fprintf(os.Stderr, "vouch-sudo: resolve %q: %v\n", cmdName, err)
		os.Exit(1)
	}

	client := protocol.NewClient(protocol.DefaultSocketPath())
	req := protocol.Request{
		Capability: "sudo",
		Operation:  "exec",
		Target:     target,
		Summary:    fmt.Sprintf("Execute privileged command: %s", target),
		CallerPID:  os.Getpid(),
		CallerCmd:  strings.Join(os.Args, " "),
		Metadata: map[string]string{
			"binary": binaryPath,
		},
	}

	resp, err := client.RequestApproval(context.Background(), req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "vouch-sudo: approval error: %v\n", err)
		os.Exit(1)
	}
	if resp.Decision != protocol.DecisionAllow {
		fmt.Fprintf(os.Stderr, "vouch-sudo: denied (%s): %s\n", resp.Channel, resp.Reason)
		os.Exit(1)
	}

	argv := append([]string{binaryPath}, args...)
	if err := syscall.Exec(binaryPath, argv, os.Environ()); err != nil {
		fmt.Fprintf(os.Stderr, "vouch-sudo: exec %q: %v\n", binaryPath, err)
		os.Exit(1)
	}
}
