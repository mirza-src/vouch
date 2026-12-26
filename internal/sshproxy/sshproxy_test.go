package sshproxy

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mirza-src/vouch/internal/broker"
	"github.com/mirza-src/vouch/internal/policy"
	"github.com/mirza-src/vouch/internal/protocol"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func makeSSHSIGPayload(namespace string) []byte {
	var buf bytes.Buffer
	buf.WriteString("SSHSIG")
	_ = binary.Write(&buf, binary.BigEndian, uint32(len(namespace)))
	buf.WriteString(namespace)
	buf.WriteString("\x00\x00\x00\x00") // reserved
	return buf.Bytes()
}

func TestParseSSHSIGNamespace(t *testing.T) {
	ns, ok := ParseSSHSIGNamespace(makeSSHSIGPayload("git"))
	if !ok || ns != "git" {
		t.Fatalf("got (%q, %v), want (git, true)", ns, ok)
	}
	if _, ok := ParseSSHSIGNamespace([]byte("regular-ssh-auth-payload")); ok {
		t.Fatal("expected false for non-SSHSIG payload")
	}
}

func TestSSHProxyFilterAndSign(t *testing.T) {
	// Create two ed25519 keys in an in-memory keyring.
	_, priv1, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, priv2, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer1, err := ssh.NewSignerFromKey(priv1)
	if err != nil {
		t.Fatal(err)
	}
	signer2, err := ssh.NewSignerFromKey(priv2)
	if err != nil {
		t.Fatal(err)
	}

	kr := agent.NewKeyring().(agent.ExtendedAgent)
	if err := kr.Add(agent.AddedKey{PrivateKey: priv1, Comment: "allowed-key"}); err != nil {
		t.Fatal(err)
	}
	if err := kr.Add(agent.AddedKey{PrivateKey: priv2, Comment: "blocked-key"}); err != nil {
		t.Fatal(err)
	}

	fp1 := ssh.FingerprintSHA256(signer1.PublicKey())

	// Policy: allow sign_commit, deny ssh_auth.
	eng := policy.NewEngine([]policy.Rule{
		{
			Name:       "allow-git-commit-sign",
			Capability: "ssh",
			Operation:  "sign_commit",
			Metadata:   map[string]string{"sshsig_namespace": "git"},
			Action:     protocol.ActionAllow,
		},
		{
			Name:       "deny-ssh-auth",
			Capability: "ssh",
			Operation:  "ssh_auth",
			Action:     protocol.ActionDeny,
			Reason:     "ssh auth blocked in test",
		},
	})
	brk := broker.New(broker.Options{Engine: eng})

	sock := filepath.Join(t.TempDir(), "ssh-proxy.sock")
	proxy, err := New(Options{
		ListenSocket:        sock,
		AllowedFingerprints: []string{fp1},
		Approver:            brk,
		UpstreamAgent:       kr,
	})
	if err != nil {
		t.Fatalf("New proxy: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- proxy.Serve(ctx)
	}()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()

	client := agent.NewClient(conn)

	// 1. List() should only return allowed key (fp1).
	keys, err := client.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(keys) != 1 {
		t.Fatalf("expected 1 filtered key, got %d", len(keys))
	}
	pub, err := ssh.ParsePublicKey(keys[0].Blob)
	if err != nil {
		t.Fatal(err)
	}
	if ssh.FingerprintSHA256(pub) != fp1 {
		t.Fatalf("unexpected key fingerprint %s, want %s", ssh.FingerprintSHA256(pub), fp1)
	}

	// 2. Sign SSHSIG git payload with allowed key -> should succeed.
	sig, err := client.Sign(signer1.PublicKey(), makeSSHSIGPayload("git"))
	if err != nil {
		t.Fatalf("expected git sign_commit to succeed, got error: %v", err)
	}
	if sig == nil || len(sig.Blob) == 0 {
		t.Fatal("expected non-empty signature")
	}

	// 3. Sign regular SSH auth payload with allowed key -> denied by policy.
	if _, err := client.Sign(signer1.PublicKey(), []byte("ssh-userauth-session-data")); err == nil {
		t.Fatal("expected ssh_auth to be denied")
	}

	// 4. Sign with blocked key -> denied by fingerprint filter.
	if _, err := client.Sign(signer2.PublicKey(), makeSSHSIGPayload("git")); err == nil {
		t.Fatal("expected blocked key to be denied")
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("Serve: %v", err)
	}
}
