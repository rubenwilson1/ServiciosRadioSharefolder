//go:build windows

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStartupStateRequiresMatchingGrant(t *testing.T) {
	_, _, s, spec, _ := fixture(t)
	g, e := s.issue(spec)
	if e != nil {
		t.Fatal(e)
	}
	b, e := json.Marshal(bootGrant{Room: g.Invite.Room})
	if e != nil {
		t.Fatal(e)
	}
	wrapped, e := sealForWindowsUser(b, true)
	if e != nil {
		t.Fatal(e)
	}
	if bytes.Equal(b, wrapped) {
		t.Fatal("startup authorization not protected")
	}
	if e = storeFile(optionalBootFile(s.dir), wrapped); e != nil {
		t.Fatal(e)
	}
	if _, ok := loadBootGrant(s.dir, &g); !ok {
		t.Fatal("valid startup authorization not restored")
	}
	if e = s.revoke(nil); e != nil {
		t.Fatal(e)
	}
	if _, ok := loadBootGrant(s.dir, s.value.Grant); ok {
		t.Fatal("stale startup authorization restored a revoked grant")
	}
	next, e := s.issue(spec)
	if e != nil {
		t.Fatal(e)
	}
	if _, ok := loadBootGrant(s.dir, &next); ok {
		t.Fatal("stale startup setting authorized a different grant")
	}
}

func TestNativeWinFspMount(t *testing.T) {
	if os.Getenv("SF_NATIVE_MOUNT") != "1" {
		t.Skip("requires isolated Windows runner; can install a driver")
	}
	a, b, s, spec, data := fixture(t)
	largePath := filepath.Join(spec.Folder, "lectura-larga.wav")
	large, e := os.Create(largePath)
	if e != nil {
		t.Fatal(e)
	}
	if e = large.Truncate(64 << 20); e == nil {
		_, e = large.WriteAt(data[:200], 2047)
	}
	large.Close()
	if e != nil {
		t.Fatal(e)
	}
	g, e := s.issue(spec)
	if e != nil {
		t.Fatal(e)
	}
	srv, e := newSharing(a, g, relayLogin{})
	if e != nil {
		t.Fatal(e)
	}
	defer srv.close()
	ctx, stop := context.WithTimeout(context.Background(), 5*time.Minute)
	defer stop()
	rc, e := prepareDependencies(ctx, t.TempDir())
	if e != nil {
		t.Fatalf("native dependency gate: %v", e)
	}
	var drive string
	for _, n := range []string{"R:", "U:", "W:", "Y:"} {
		if driveAvailable(n) {
			drive = n
			break
		}
	}
	if drive == "" {
		t.Fatal("no free lab drive")
	}
	m, e := startMount(ctx, rc, b, g.Invite, relayLogin{}, drive)
	if e != nil {
		t.Fatal(e)
	}
	defer m.close()
	p := filepath.Join(drive+`\`, "lectura-larga.wav")
	f, e := os.Open(p)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.Seek(2047, 0); e != nil {
		f.Close()
		t.Fatal(e)
	}
	out := make([]byte, 200)
	_, e = io.ReadFull(f, out)
	f.Close()
	if e != nil || !bytes.Equal(out, data[:200]) {
		t.Fatalf("native range read: %v", e)
	}
	p2 := filepath.Join(drive+`\`, "no-escribir.txt")
	outf, e := os.Create(p2)
	if e == nil {
		outf.Close()
		t.Fatal("native drive unexpectedly accepts writes")
	}
	if e = s.revoke(srv); e != nil {
		t.Fatal(e)
	}
	time.Sleep(3 * time.Second)
	ef, e := os.Open(p)
	if e == nil {
		_, e = ef.ReadAt(make([]byte, 200), 48<<20)
		ef.Close()
	}
	if e == nil {
		t.Fatal("native read succeeded after revoke")
	}
	if errors.Is(e, io.EOF) {
		t.Fatalf("expected error getting unread bytes, not EOF: %v", e)
	}
}
