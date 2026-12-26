package sshproxy

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/mirza-src/vouch/internal/protocol"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// Approver decides whether an SSH operation is allowed.
type Approver interface {
	Approve(ctx context.Context, req protocol.Request) protocol.Response
}

// Options configures the filtering SSH agent proxy.
type Options struct {
	ListenSocket        string
	UpstreamSocket      string
	AllowedFingerprints []string
	Approver            Approver

	// UpstreamAgent is an optional override (e.g. an in-memory keyring for tests).
	// When set, UpstreamSocket is not dialed.
	UpstreamAgent agent.ExtendedAgent
}

// Proxy is a filtering SSH_AUTH_SOCK proxy that enforces vouch approvals on Sign calls.
type Proxy struct {
	listenSocket   string
	upstreamSocket string
	upstreamAgent  agent.ExtendedAgent
	allowed        map[string]struct{}
	approver       Approver
}

// New creates a new SSH agent Proxy.
func New(opts Options) (*Proxy, error) {
	if opts.Approver == nil {
		return nil, fmt.Errorf("sshproxy approver is required")
	}
	if opts.UpstreamAgent == nil && opts.UpstreamSocket == "" {
		return nil, fmt.Errorf("sshproxy upstream_socket is required")
	}
	allowed := make(map[string]struct{}, len(opts.AllowedFingerprints))
	for _, fp := range opts.AllowedFingerprints {
		fp = strings.TrimSpace(fp)
		if fp != "" {
			allowed[fp] = struct{}{}
		}
	}
	return &Proxy{
		listenSocket:   opts.ListenSocket,
		upstreamSocket: opts.UpstreamSocket,
		upstreamAgent:  opts.UpstreamAgent,
		allowed:        allowed,
		approver:       opts.Approver,
	}, nil
}

// Serve listens on the configured Unix socket until ctx is cancelled.
func (p *Proxy) Serve(ctx context.Context) error {
	if p.listenSocket == "" {
		return fmt.Errorf("sshproxy listen_socket is required")
	}
	if err := os.MkdirAll(filepath.Dir(p.listenSocket), 0o700); err != nil {
		return fmt.Errorf("create sshproxy socket dir: %w", err)
	}
	_ = os.Remove(p.listenSocket)

	ln, err := net.Listen("unix", p.listenSocket)
	if err != nil {
		return fmt.Errorf("listen sshproxy %q: %w", p.listenSocket, err)
	}
	if err := os.Chmod(p.listenSocket, 0o600); err != nil {
		_ = ln.Close()
		return fmt.Errorf("chmod sshproxy %q: %w", p.listenSocket, err)
	}
	defer func() {
		_ = ln.Close()
		_ = os.Remove(p.listenSocket)
	}()

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			continue
		}
		go p.handleConn(ctx, conn)
	}
}

func (p *Proxy) handleConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()

	pid, cmdline := peerCredentials(conn)

	upstream, closer, err := p.connectUpstream()
	if err != nil {
		return
	}
	if closer != nil {
		defer closer.Close()
	}

	ag := &filteringAgent{
		ctx:       ctx,
		upstream:  upstream,
		allowed:   p.allowed,
		approver:  p.approver,
		callerPID: pid,
		callerCmd: cmdline,
	}
	_ = agent.ServeAgent(ag, conn)
}

func (p *Proxy) connectUpstream() (agent.ExtendedAgent, io.Closer, error) {
	if p.upstreamAgent != nil {
		return p.upstreamAgent, nil, nil
	}
	conn, err := net.Dial("unix", p.upstreamSocket)
	if err != nil {
		return nil, nil, err
	}
	return agent.NewClient(conn), conn, nil
}

type filteringAgent struct {
	ctx       context.Context
	upstream  agent.ExtendedAgent
	allowed   map[string]struct{}
	approver  Approver
	callerPID int
	callerCmd string
}

func (a *filteringAgent) isKeyAllowed(pub ssh.PublicKey) bool {
	if len(a.allowed) == 0 {
		return true
	}
	fp := ssh.FingerprintSHA256(pub)
	_, ok := a.allowed[fp]
	return ok
}

func (a *filteringAgent) List() ([]*agent.Key, error) {
	keys, err := a.upstream.List()
	if err != nil {
		return nil, err
	}
	if len(a.allowed) == 0 {
		return keys, nil
	}
	filtered := make([]*agent.Key, 0, len(keys))
	for _, k := range keys {
		pub, err := ssh.ParsePublicKey(k.Blob)
		if err != nil {
			continue
		}
		if a.isKeyAllowed(pub) {
			filtered = append(filtered, k)
		}
	}
	return filtered, nil
}

func (a *filteringAgent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return a.SignWithFlags(key, data, 0)
}

func (a *filteringAgent) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	if !a.isKeyAllowed(key) {
		return nil, fmt.Errorf("ssh key %s is not in allowed_fingerprints", ssh.FingerprintSHA256(key))
	}

	fp := ssh.FingerprintSHA256(key)
	op, meta, summary := classifySignData(data, fp)

	req := protocol.Request{
		Capability: "ssh",
		Operation:  op,
		Target:     fp,
		Summary:    summary,
		CallerPID:  a.callerPID,
		CallerCmd:  a.callerCmd,
		Metadata:   meta,
	}

	resp := a.approver.Approve(a.ctx, req)
	if resp.Decision != protocol.DecisionAllow {
		return nil, fmt.Errorf("ssh %s denied: %s", op, resp.Reason)
	}

	if flags == 0 {
		return a.upstream.Sign(key, data)
	}
	return a.upstream.SignWithFlags(key, data, flags)
}

func (a *filteringAgent) Add(agent.AddedKey) error    { return errors.New("operation not permitted by vouch sshproxy") }
func (a *filteringAgent) Remove(ssh.PublicKey) error  { return errors.New("operation not permitted by vouch sshproxy") }
func (a *filteringAgent) RemoveAll() error            { return errors.New("operation not permitted by vouch sshproxy") }
func (a *filteringAgent) Lock([]byte) error           { return errors.New("operation not permitted by vouch sshproxy") }
func (a *filteringAgent) Unlock([]byte) error         { return errors.New("operation not permitted by vouch sshproxy") }
func (a *filteringAgent) Signers() ([]ssh.Signer, error) {
	return nil, errors.New("Signers not supported")
}
func (a *filteringAgent) Extension(string, []byte) ([]byte, error) {
	return nil, agent.ErrExtensionUnsupported
}

// ParseSSHSIGNamespace checks if data is an SSHSIG payload ("SSHSIG" + uint32 len + namespace)
// and returns (namespace, true) if so.
func ParseSSHSIGNamespace(data []byte) (string, bool) {
	const magic = "SSHSIG"
	if len(data) < len(magic)+4 || !bytes.Equal(data[:len(magic)], []byte(magic)) {
		return "", false
	}
	nsLen := binary.BigEndian.Uint32(data[len(magic) : len(magic)+4])
	if int(nsLen) > len(data)-len(magic)-4 {
		return "", false
	}
	ns := string(data[len(magic)+4 : len(magic)+4+int(nsLen)])
	return ns, true
}

func classifySignData(data []byte, fp string) (operation string, meta map[string]string, summary string) {
	meta = map[string]string{"key_fingerprint": fp}
	if ns, ok := ParseSSHSIGNamespace(data); ok {
		meta["sshsig_namespace"] = ns
		if ns == "git" {
			return "sign_commit", meta, fmt.Sprintf("Sign git commit with SSH key %s", fp)
		}
		if ns != "" {
			return "sign_" + ns, meta, fmt.Sprintf("Sign SSHSIG (%s) with SSH key %s", ns, fp)
		}
		return "sshsig", meta, fmt.Sprintf("Sign SSHSIG with SSH key %s", fp)
	}
	return "ssh_auth", meta, fmt.Sprintf("SSH authentication with key %s", fp)
}

func peerCredentials(conn net.Conn) (int, string) {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return 0, ""
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, ""
	}
	var pid int
	_ = raw.Control(func(fd uintptr) {
		ucred, err := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		if err == nil && ucred != nil {
			pid = int(ucred.Pid)
		}
	})
	if pid <= 0 {
		return 0, ""
	}
	cmdlineBytes, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return pid, ""
	}
	cmdline := strings.TrimSpace(strings.ReplaceAll(string(cmdlineBytes), "\x00", " "))
	return pid, cmdline
}
