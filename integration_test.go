package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func isolatedBridge(t *testing.T) (string, string, relayLogin) {
	t.Helper()
	checkout := os.Getenv("SHAREFOLDER_TEST_BRIDGE")
	if checkout == "" {
		t.Skip("SHAREFOLDER_TEST_BRIDGE not set")
	}
	if !filepath.IsAbs(checkout) {
		t.Fatal("Use an absolute path to the isolated Bridge checkout")
	}
	cmd := exec.Command("git", "-C", checkout, "rev-parse", "HEAD")
	b, e := cmd.Output()
	if e != nil || strings.TrimSpace(string(b)) != "b4f24b7ed0f8cfd5a4826c4766f33259cc7110b8" {
		t.Fatal("Bridge checkout is not the expected test revision")
	}
	cmd = exec.Command("git", "-C", checkout, "diff", "--quiet", "HEAD", "--")
	if e = cmd.Run(); e != nil {
		t.Fatal("Bridge checkout must have no modifications")
	}
	dir := t.TempDir()
	d, e := loadDevice(dir)
	if e != nil {
		t.Fatal(e)
	}
	k, e := x509.MarshalPKCS8PrivateKey(d.cert.PrivateKey)
	if e != nil {
		t.Fatal(e)
	}
	cert := filepath.Join(dir, "cert.pem")
	key := filepath.Join(dir, "key.pem")
	for p, data := range map[string][]byte{cert: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: d.cert.Certificate[0]}), key: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k})} {
		if e = os.WriteFile(p, data, 0600); e != nil {
			t.Fatal(e)
		}
	}
	l := relayLogin{User: "sharefolder-test"}
	l.Password, e = token(32)
	if e != nil {
		t.Fatal(e)
	}
	ln, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	addr := ln.Addr().String()
	_, port, _ := net.SplitHostPort(addr)
	ln.Close()
	env := append(os.Environ(), "SRB_STATE_DIR="+dir, "SRB_BRIDGE_NATIVE=0", "PYTHONDONTWRITEBYTECODE=1", "SF_LAB_PASS="+l.Password, "SF_LAB_DIR="+dir)
	init := exec.Command("python3", "-c", `import os; from remote_bridge_credentials import Credentials; Credentials(os.environ['SF_LAB_DIR']).put_user('sharefolder-test',os.environ['SF_LAB_PASS'])`)
	init.Dir = checkout
	init.Env = env
	if e = init.Run(); e != nil {
		t.Fatalf("lab credentials: %v", e)
	}
	proc := exec.Command("python3", "remote_bridge.py", "--host", "127.0.0.1", "--port", port, "--cert", cert, "--key", key, "--credentials-dir", dir)
	proc.Dir = checkout
	proc.Env = env
	proc.Stdout = io.Discard
	proc.Stderr = io.Discard
	if e = proc.Start(); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { proc.Process.Kill(); proc.Wait() })
	for n := 0; n < 80; n++ {
		if c, e := net.DialTimeout("tcp", addr, 90*time.Millisecond); e == nil {
			c.Close()
			return addr, fingerprint(d.cert.Certificate[0]), l
		}
		time.Sleep(80 * time.Millisecond)
	}
	t.Fatal("isolated Bridge did not start")
	return "", "", relayLogin{}
}

func TestRealBridgeRevokeAndReinvite(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test")
	}
	relay, pin, l := isolatedBridge(t)
	a, b, st, spec, want := fixture(t)
	spec.Invite.Direct = ""
	spec.Bind = ""
	spec.Invite.Relay = relay
	spec.Invite.RelayPin = pin
	old, e := st.issue(spec)
	if e != nil {
		t.Fatal(e)
	}
	s, e := newSharing(a, old, l)
	if e != nil {
		t.Fatal(e)
	}
	c := newGuest(b, old.Invite, l)
	defer c.close()
	const name = "/Prueba con acento á.wav"
	code, body, e := req(t, c, "GET", name, http.Header{"Range": {"bytes=9-73"}})
	if e != nil || code != 206 || !bytes.Equal(body, want[9:74]) {
		t.Fatalf("lecture via relay: %v %v", code, e)
	}
	if e = st.revoke(s); e != nil {
		t.Fatal(e)
	}
	st, e = newAccessState(st.dir)
	if e != nil || st.value.Grant != nil {
		t.Fatalf("no durable revoke: %v", e)
	}
	fresh, e := st.issue(spec)
	if e != nil {
		t.Fatal(e)
	}
	s, e = newSharing(a, fresh, l)
	if e != nil {
		t.Fatal(e)
	}
	defer s.close()
	g := newGuest(b, fresh.Invite, l)
	defer g.close()
	code, _, e = req(t, g, "GET", name, nil)
	if code != 200 || e != nil {
		t.Fatalf("new relay invitation: %v %v", code, e)
	}
	ctx, stop := context.WithTimeout(context.Background(), 2*time.Second)
	defer stop()
	obsolete := newGuest(b, old.Invite, l)
	defer obsolete.close()
	r, e := obsolete.request(ctx, "GET", name, nil)
	if e == nil {
		r.Body.Close()
		t.Fatalf("old relay invitation unexpectedly paired: %v", r.StatusCode)
	}
}

func TestRealRcloneOnDemand(t *testing.T) {
	bin := os.Getenv("SF_LAB_RCLONE")
	if bin == "" {
		t.Skip("SF_LAB_RCLONE not set")
	}
	a, b, st, spec, data := fixture(t)
	i, e := st.issue(spec)
	if e != nil {
		t.Fatal(e)
	}
	s, e := newSharing(a, i, relayLogin{})
	if e != nil {
		t.Fatal(e)
	}
	defer s.close()
	g := newGuest(b, i.Invite, relayLogin{})
	defer g.close()
	local := httptest.NewServer(g.localHandler("test-only-mount-password"))
	defer local.Close()
	obscure := exec.Command(bin, "obscure", "-")
	obscure.Stdin = strings.NewReader("test-only-mount-password\n")
	p, e := obscure.Output()
	if e != nil {
		t.Fatal(e)
	}
	ctx, stop := context.WithTimeout(context.Background(), 18*time.Second)
	defer stop()
	c := exec.CommandContext(ctx, bin, "--config", os.DevNull, "cat", "sf:Prueba con acento á.wav", "--offset", "100", "--count", "500")
	c.Env = append(os.Environ(), "RCLONE_CONFIG_SF_TYPE=webdav", "RCLONE_CONFIG_SF_URL="+local.URL, "RCLONE_CONFIG_SF_USER=sharefolder", "RCLONE_CONFIG_SF_PASS="+strings.TrimSpace(string(p)))
	output, e := c.Output()
	if e != nil || !bytes.Equal(output, data[100:600]) {
		t.Fatalf("rclone seek returned %d bytes: %v", len(output), e)
	}
}
