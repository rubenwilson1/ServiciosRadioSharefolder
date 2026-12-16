package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func fixture(t *testing.T) (device, device, *accessState, grant, []byte) {
	t.Helper()
	src := t.TempDir()
	dst := t.TempDir()
	root := t.TempDir()
	a, e := loadDevice(src)
	if e != nil {
		t.Fatal(e)
	}
	b, e := loadDevice(dst)
	if e != nil {
		t.Fatal(e)
	}
	content := bytes.Repeat([]byte{13, 2, 9, 20, 54, 38, 97, 153, 241}, 8192)
	if e = os.WriteFile(filepath.Join(root, "Prueba con acento á.wav"), content, 0600); e != nil {
		t.Fatal(e)
	}
	st, e := newAccessState(src)
	if e != nil {
		t.Fatal(e)
	}
	ln, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	addr := ln.Addr().String()
	ln.Close()
	spec := grant{Folder: root, Bind: addr, Invite: invitation{Version: 2, Owner: a.ID, Guest: b.ID, Label: "Audio de prueba", Direct: addr}}
	return a, b, st, spec, content
}
func req(t *testing.T, g *guestClient, method, name string, h http.Header) (int, []byte, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	r, e := g.request(ctx, method, name, h)
	if e != nil {
		return 0, nil, e
	}
	defer r.Body.Close()
	b, e := io.ReadAll(r.Body)
	return r.StatusCode, b, e
}
func TestSharingRevokePauseAndReinvite(t *testing.T) {
	a, b, st, spec, data := fixture(t)
	g, e := st.issue(spec)
	if e != nil {
		t.Fatal(e)
	}
	s, e := newSharing(a, g, relayLogin{})
	if e != nil {
		t.Fatal(e)
	}
	old := newGuest(b, g.Invite, relayLogin{})
	defer old.close()
	name := "/Prueba con acento á.wav"
	for _, r := range []string{"bytes=3-777", "bytes=4096-8191"} {
		c, _, e := req(t, old, "GET", name, http.Header{"Range": {r}})
		if e != nil || c != 206 {
			t.Fatalf("range %v: %v %v", r, c, e)
		}
	}
	c, body, e := req(t, old, "GET", name, http.Header{"Range": {"bytes=3-777"}})
	if e != nil || c != 206 || !bytes.Equal(body, data[3:778]) {
		t.Fatalf("rango: status %v bytes %v err %v", c, len(body), e)
	}
	c, body, e = req(t, old, "PROPFIND", "/", http.Header{"Depth": {"1"}})
	if e != nil || c != 207 || !bytes.Contains(body, []byte("Prueba%20con%20acento")) {
		t.Fatalf("DAV: %v %q %v", c, body, e)
	}
	if c, _, _ := req(t, old, "DELETE", name, nil); c != 405 {
		t.Fatalf("mutación: %v", c)
	}
	stranger, e := loadDevice(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	bad := newGuest(stranger, g.Invite, relayLogin{})
	defer bad.close()
	if c, _, e := req(t, bad, "GET", name, nil); e == nil {
		t.Fatalf("Certificado de tercero: %v", c)
	}
	s.close()
	if c, _, e := req(t, old, "GET", name, nil); e == nil {
		t.Fatalf("pausa: %v", c)
	}
	s, e = newSharing(a, g, relayLogin{})
	if e != nil {
		t.Fatal(e)
	}
	if c, _, e := req(t, old, "GET", name, nil); e != nil || c != 200 {
		t.Fatalf("reanudar con el mismo permiso: %v %v", c, e)
	}
	if e = st.revoke(s); e != nil {
		t.Fatal(e)
	}
	st, e = newAccessState(st.dir)
	if e != nil || st.value.Grant != nil || st.value.Revoked != b.ID {
		t.Fatalf("estado persistente: %v %v", st, e)
	}
	newer, e := st.issue(spec)
	if e != nil {
		t.Fatal(e)
	}
	if newer.Invite.Secret == g.Invite.Secret || newer.Invite.Room == g.Invite.Room {
		t.Fatal("se reutilizaron claves")
	}
	s, e = newSharing(a, newer, relayLogin{})
	if e != nil {
		t.Fatal(e)
	}
	defer s.close()
	oldAfterRestart := newGuest(b, g.Invite, relayLogin{})
	defer oldAfterRestart.close()
	if c, _, e := req(t, oldAfterRestart, "GET", name, nil); c != 403 || e != nil {
		t.Fatalf("invitación retirada: %v %v", c, e)
	}
	fresh := newGuest(b, newer.Invite, relayLogin{})
	defer fresh.close()
	if c, _, e := req(t, fresh, "GET", name, nil); c != 200 || e != nil {
		t.Fatalf("invitación nueva: %v %v", c, e)
	}
}
func TestRevokePersistenceFailureBlocksNewGrant(t *testing.T) {
	a, _, st, spec, _ := fixture(t)
	g, e := st.issue(spec)
	if e != nil {
		t.Fatal(e)
	}
	s, e := newSharing(a, g, relayLogin{})
	if e != nil {
		t.Fatal(e)
	}
	st.save = func(string, []byte) error { return errors.New("simulated read-only directory") }
	if st.revoke(s) == nil || !st.pending || s.ctx.Err() == nil {
		t.Fatal("fallo al guardar debe cortar acceso y avisar")
	}
	if _, e := st.issue(spec); e == nil {
		t.Fatal("se admite nuevo permiso antes de reintento")
	}
	st.save = storeFile
	if st.revoke(nil) != nil || st.pending || st.value.Grant != nil {
		t.Fatal("no se completó el reintento")
	}
}
func TestInvalidStateAndInvitation(t *testing.T) {
	_, _, st, spec, _ := fixture(t)
	g, e := st.issue(spec)
	if e != nil {
		t.Fatal(e)
	}
	if i, e := parseInvite(g.Invite.encode()); e != nil || i != g.Invite {
		t.Fatalf("formato de código: %v", e)
	}
	if _, e := parseInvite(g.Invite.encode() + "!"); e == nil {
		t.Fatal("código inválido aceptado")
	}
	if e = os.WriteFile(filepath.Join(st.dir, "acceso-v2.json"), []byte(`{"version":1,"permiso":{}}`), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = newAccessState(st.dir); e == nil {
		t.Fatal("estado inválido aceptado")
	}
}
func TestLoopbackMountAccessControl(t *testing.T) {
	a, b, st, spec, _ := fixture(t)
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
	local := httptest.NewServer(g.localHandler("test-secret"))
	defer local.Close()
	rq, _ := http.NewRequest("PROPFIND", local.URL+"/", nil)
	rq.Header.Set("Depth", "1")
	r, e := local.Client().Do(rq)
	if e != nil {
		t.Fatal(e)
	}
	r.Body.Close()
	if r.StatusCode != 401 {
		t.Fatalf("DAV local no autenticado: %v", r.StatusCode)
	}
	rq, _ = http.NewRequest("PROPFIND", local.URL+"/", nil)
	rq.SetBasicAuth("sharefolder", "test-secret")
	rq.Header.Set("Depth", "1")
	r, e = local.Client().Do(rq)
	if e != nil {
		t.Fatal(e)
	}
	r.Body.Close()
	if r.StatusCode != 207 {
		t.Fatalf("DAV local autenticado: %v", r.StatusCode)
	}
}

func TestActiveReadCannotCompleteAfterRevoke(t *testing.T) {
	a, b, st, spec, _ := fixture(t)
	const giant = 64 << 20
	f, e := os.Create(filepath.Join(spec.Folder, "largo.wav"))
	if e != nil {
		t.Fatal(e)
	}
	e = f.Truncate(giant)
	f.Close()
	if e != nil {
		t.Fatal(e)
	}
	g, e := st.issue(spec)
	if e != nil {
		t.Fatal(e)
	}
	s, e := newSharing(a, g, relayLogin{})
	if e != nil {
		t.Fatal(e)
	}
	defer s.close()
	guest := newGuest(b, g.Invite, relayLogin{})
	defer guest.close()
	ctx, stop := context.WithTimeout(context.Background(), 6*time.Second)
	defer stop()
	r, e := guest.request(ctx, "GET", "/largo.wav", nil)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Body.Close()
	if _, e = io.ReadFull(r.Body, make([]byte, 4096)); e != nil {
		t.Fatal(e)
	}
	if e = st.revoke(s); e != nil {
		t.Fatal(e)
	}
	if n, e := io.Copy(io.Discard, r.Body); e == nil || n+4096 >= giant {
		t.Fatalf("an active read continued: bytes=%d error=%v", n, e)
	}
}
