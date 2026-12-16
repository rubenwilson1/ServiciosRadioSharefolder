// Copyright 2026 Servicios de Radio. Todos los derechos reservados.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/webdav"
)

const appName = "Servicios de Radio Sharefolder"

var errUnavailable = errors.New("Equipo no disponible o no autorizado")

func token(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
func isToken(s string, n int) bool {
	b, e := base64.RawURLEncoding.DecodeString(s)
	return e == nil && len(b) == n && base64.RawURLEncoding.EncodeToString(b) == s
}
func fingerprint(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func isPin(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 32 && hex.EncodeToString(b) == s
}
func decodeBounded(r io.Reader, v any) error {
	d := json.NewDecoder(r)
	d.DisallowUnknownFields()
	if e := d.Decode(v); e != nil {
		return e
	}
	var extra any
	if e := d.Decode(&extra); e != io.EOF {
		return errors.New("Datos adicionales no permitidos")
	}
	return nil
}

type device struct {
	ID   string
	cert tls.Certificate
}

func loadDevice(dir string) (device, error) {
	name := filepath.Join(dir, "equipo-v2.key")
	seed, err := readSmall(name, 32)
	if errors.Is(err, fs.ErrNotExist) {
		seed = make([]byte, 32)
		if _, err = rand.Read(seed); err != nil {
			return device{}, err
		}
		if err = storeFile(name, seed); err != nil {
			return device{}, err
		}
	} else if err != nil {
		return device{}, err
	}
	if len(seed) != 32 {
		return device{}, errors.New("Identidad local no válida")
	}
	key := ed25519.NewKeyFromSeed(seed)
	pub := key.Public()
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return device{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 125))
	if err != nil {
		return device{}, err
	}
	now := time.Now()
	t := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: appName}, NotBefore: now.Add(-24 * time.Hour), NotAfter: now.AddDate(5, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, t, t, pub, key)
	if err != nil {
		return device{}, err
	}
	return device{fingerprint(spki), tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}}, nil
}
func readSmall(p string, max int) ([]byte, error) {
	f, e := os.Open(p)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if e == nil && len(b) > max {
		e = errors.New("Archivo de configuración demasiado grande")
	}
	return b, e
}
func storeFile(p string, b []byte) error {
	f, e := os.CreateTemp(filepath.Dir(p), ".sharefolder-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, e = f.Write(b); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	return replaceFile(f.Name(), p)
}

type invitation struct {
	Version  int    `json:"v"`
	Owner    string `json:"origen"`
	Guest    string `json:"equipo"`
	Label    string `json:"carpeta"`
	Direct   string `json:"directa,omitempty"`
	Relay    string `json:"bridge,omitempty"`
	RelayPin string `json:"huella_bridge,omitempty"`
	Room     string `json:"sala"`
	Secret   string `json:"clave"`
}

func validAddr(a string) bool {
	h, p, e := net.SplitHostPort(a)
	if e != nil || h == "" || strings.ContainsAny(h, " /\\@?#\r\n\t") {
		return false
	}
	n, e := strconv.Atoi(p)
	return e == nil && n > 0 && n < 65536
}
func (i invitation) valid() bool {
	return i.Version == 2 && isPin(i.Owner) && isPin(i.Guest) && i.Owner != i.Guest && len(i.Label) > 0 && len(i.Label) <= 512 &&
		(i.Direct != "" || i.Relay != "") && (i.Direct == "" || validAddr(i.Direct)) && (i.Relay == "" || validAddr(i.Relay)) &&
		(i.RelayPin == "" || i.Relay != "" && isPin(i.RelayPin)) && isToken(i.Room, 24) && isToken(i.Secret, 32)
}
func (i invitation) encode() string {
	b, _ := json.Marshal(i)
	return "SRSH2." + base64.RawURLEncoding.EncodeToString(b)
}
func parseInvite(s string) (invitation, error) {
	s = strings.TrimSpace(s)
	var i invitation
	if len(s) > 4096 || !strings.HasPrefix(s, "SRSH2.") {
		return i, errors.New("Código no válido o de una versión anterior; se necesita una invitación de esta versión")
	}
	b, e := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(s, "SRSH2."))
	if e != nil || decodeBounded(bytes.NewReader(b), &i) != nil || !i.valid() {
		return i, errors.New("Código de invitación no válido")
	}
	return i, nil
}

type grant struct {
	Folder string     `json:"ruta"`
	Bind   string     `json:"escucha"`
	Invite invitation `json:"invitacion"`
}
type diskState struct {
	Version int    `json:"version"`
	Grant   *grant `json:"permiso,omitempty"`
	Revoked string `json:"retirado,omitempty"`
}
type accessState struct {
	dir     string
	value   diskState
	pending bool
	save    func(string, []byte) error
}

func newAccessState(dir string) (*accessState, error) {
	s := &accessState{dir: dir, value: diskState{Version: 1}, save: storeFile}
	b, e := readSmall(filepath.Join(dir, "acceso-v2.json"), 12288)
	if errors.Is(e, fs.ErrNotExist) {
		return s, nil
	}
	if e != nil {
		return nil, e
	}
	if e = decodeBounded(bytes.NewReader(b), &s.value); e != nil || s.value.Version != 1 || s.value.Revoked != "" && !isPin(s.value.Revoked) || s.value.Grant != nil && (!s.value.Grant.Invite.valid() || s.value.Grant.Folder == "" || s.value.Revoked != "") {
		return nil, errors.New("La configuración de acceso no es válida; no se compartirá ninguna carpeta")
	}
	return s, nil
}
func (s *accessState) write(v diskState) error {
	b, e := json.Marshal(v)
	if e != nil {
		return e
	}
	if e = s.save(filepath.Join(s.dir, "acceso-v2.json"), b); e != nil {
		return e
	}
	s.value = v
	return nil
}
func (s *accessState) issue(g grant) (grant, error) {
	if s.pending {
		return grant{}, errors.New("Primero guarda la retirada pendiente")
	}
	if g.Invite.Room != "" || g.Invite.Secret != "" {
		return grant{}, errors.New("Una invitación nueva no puede reutilizar claves")
	}
	var e error
	g.Invite.Room, e = token(24)
	if e != nil {
		return grant{}, e
	}
	g.Invite.Secret, e = token(32)
	if e != nil {
		return grant{}, e
	}
	if !g.Invite.valid() {
		return grant{}, errors.New("Revisa el equipo y las direcciones de la invitación")
	}
	return g, s.write(diskState{Version: 1, Grant: &g})
}
func (s *accessState) revoke(c *sharing) error {
	if c != nil {
		c.close()
	}
	if s.value.Grant == nil {
		return nil
	}
	id := s.value.Grant.Invite.Guest
	s.pending = true
	e := s.write(diskState{Version: 1, Revoked: id})
	if e == nil {
		s.pending = false
	}
	return e
}

func peerDevice(pin string) func(tls.ConnectionState) error {
	return func(c tls.ConnectionState) error {
		if len(c.PeerCertificates) != 1 || fingerprint(c.PeerCertificates[0].RawSubjectPublicKeyInfo) != pin {
			return errUnavailable
		}
		return nil
	}
}
func sessionTLS(d device, pin string, source bool) *tls.Config {
	c := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{d.cert}, NextProtos: []string{"h2"}, SessionTicketsDisabled: true, VerifyConnection: peerDevice(pin)}
	if source {
		c.ClientAuth = tls.RequireAnyClientCert
	} else {
		c.InsecureSkipVerify = true /* verified against the explicit invitation pin above */
	}
	return c
}

type relayLogin struct{ User, Password string }

func (l relayLogin) valid() bool {
	return l.User != "" && l.Password != "" && len(l.User) <= 256 && len(l.Password) <= 512
}
func relayDial(ctx context.Context, i invitation, l relayLogin, role string) (net.Conn, error) {
	if !l.valid() {
		return nil, errors.New("Faltan credenciales del Bridge de pruebas")
	}
	host, _, _ := net.SplitHostPort(i.Relay)
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host}
	if i.RelayPin != "" {
		cfg.InsecureSkipVerify = true
		cfg.VerifyConnection = func(s tls.ConnectionState) error {
			if len(s.PeerCertificates) < 1 || fingerprint(s.PeerCertificates[0].Raw) != i.RelayPin {
				return errors.New("No coincide la huella del Bridge")
			}
			return nil
		}
	}
	c, e := (&tls.Dialer{Config: cfg, NetDialer: &net.Dialer{KeepAlive: 20 * time.Second}}).DialContext(ctx, "tcp", i.Relay)
	if e != nil {
		return nil, e
	}
	done := context.AfterFunc(ctx, func() { c.Close() })
	defer done()
	end, _ := ctx.Deadline()
	c.SetDeadline(end)
	e = json.NewEncoder(c).Encode(map[string]string{"room": i.Room, "role": role, "user": l.User, "password": l.Password})
	if e == nil {
		var b [3]byte
		_, e = io.ReadFull(c, b[:])
		if e == nil && string(b[:]) != "OK\n" {
			e = errors.New("El Bridge no confirmó el túnel")
		}
	}
	if e == nil {
		e = ctx.Err()
	}
	if e != nil {
		c.Close()
		return nil, e
	}
	c.SetDeadline(time.Time{})
	return c, nil
}

type readOnly struct{ root *os.Root }

func rootName(s string) (string, error) {
	s = strings.TrimPrefix(s, "/")
	if s == "" {
		return ".", nil
	}
	if !fs.ValidPath(s) || strings.ContainsAny(s, "\\:\x00") {
		return "", fs.ErrPermission
	}
	return filepath.Localize(s)
}
func (r readOnly) Mkdir(context.Context, string, os.FileMode) error { return fs.ErrPermission }
func (r readOnly) RemoveAll(context.Context, string) error          { return fs.ErrPermission }
func (r readOnly) Rename(context.Context, string, string) error     { return fs.ErrPermission }
func (r readOnly) Stat(_ context.Context, s string) (os.FileInfo, error) {
	n, e := rootName(s)
	if e != nil {
		return nil, e
	}
	f, e := r.root.Stat(n)
	if e == nil && !f.IsDir() && !f.Mode().IsRegular() {
		return nil, fs.ErrPermission
	}
	return f, e
}
func (r readOnly) OpenFile(ctx context.Context, s string, flags int, _ os.FileMode) (webdav.File, error) {
	if flags != os.O_RDONLY {
		return nil, fs.ErrPermission
	}
	if _, e := r.Stat(ctx, s); e != nil {
		return nil, e
	}
	n, e := rootName(s)
	if e != nil {
		return nil, e
	}
	return r.root.Open(n)
}
func allowed(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != "GET" && r.Method != "HEAD" && r.Method != "PROPFIND" && r.Method != "OPTIONS" {
		w.Header().Set("Allow", "GET, HEAD, PROPFIND, OPTIONS")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return false
	}
	if r.Method == "PROPFIND" {
		dep := r.Header.Get("Depth")
		if dep != "0" && dep != "1" {
			http.Error(w, "Profundidad no admitida", http.StatusForbidden)
			return false
		}
		r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
	}
	return true
}

type sharing struct {
	ctx     context.Context
	cancel  context.CancelFunc
	ln      net.Listener
	root    *os.Root
	mu      sync.Mutex
	sockets map[net.Conn]struct{}
	wg      sync.WaitGroup
}

func newSharing(d device, g grant, l relayLogin) (*sharing, error) {
	if !g.Invite.valid() || g.Invite.Owner != d.ID {
		return nil, errUnavailable
	}
	if !filepath.IsAbs(g.Folder) || filepath.Dir(g.Folder) == g.Folder {
		return nil, errors.New("Elige una carpeta de prueba, no una unidad completa")
	}
	root, e := os.OpenRoot(g.Folder)
	if e != nil {
		return nil, e
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &sharing{ctx: ctx, cancel: cancel, root: root, sockets: make(map[net.Conn]struct{})}
	dav := &webdav.Handler{FileSystem: readOnly{root}, LockSystem: webdav.NewMemLS()}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.ctx.Err() != nil || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+g.Invite.Secret)) != 1 {
			http.Error(w, "No autorizado", http.StatusForbidden)
			return
		}
		if allowed(w, r) {
			dav.ServeHTTP(w, r)
		}
	})
	cfg := sessionTLS(d, g.Invite.Guest, true)
	attach := func(raw net.Conn) {
		s.mu.Lock()
		if s.ctx.Err() != nil || len(s.sockets) >= 16 {
			s.mu.Unlock()
			raw.Close()
			return
		}
		s.sockets[raw] = struct{}{}
		s.wg.Add(1)
		s.mu.Unlock()
		go func() {
			defer s.wg.Done()
			defer raw.Close()
			defer func() { s.mu.Lock(); delete(s.sockets, raw); s.mu.Unlock() }()
			c := tls.Server(raw, cfg)
			c.SetDeadline(time.Now().Add(9 * time.Second))
			if e := c.HandshakeContext(ctx); e != nil {
				return
			}
			c.SetDeadline(time.Time{})
			server := &http2.Server{MaxConcurrentStreams: 32, IdleTimeout: 90 * time.Second, ReadIdleTimeout: 30 * time.Second, PingTimeout: 10 * time.Second}
			server.ServeConn(c, &http2.ServeConnOpts{Context: ctx, Handler: h})
		}()
	}
	if g.Invite.Direct != "" {
		s.ln, e = net.Listen("tcp", g.Bind)
		if e != nil {
			cancel()
			root.Close()
			return nil, e
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			for {
				raw, e := s.ln.Accept()
				if e != nil {
					return
				}
				attach(raw)
			}
		}()
	}
	if g.Invite.Relay != "" {
		if !l.valid() {
			s.close()
			return nil, errors.New("Faltan credenciales del Bridge de pruebas")
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			for ctx.Err() == nil {
				q, stop := context.WithTimeout(ctx, 90*time.Second)
				raw, e := relayDial(q, g.Invite, l, "send")
				stop()
				if e == nil {
					wrap := &finishConn{Conn: raw, done: make(chan struct{})}
					attach(wrap)
					select {
					case <-wrap.done:
					case <-ctx.Done():
						return
					}
				}
				select {
				case <-time.After(time.Second):
				case <-ctx.Done():
					return
				}
			}
		}()
	}
	return s, nil
}

type finishConn struct {
	net.Conn
	once sync.Once
	done chan struct{}
}

func (c *finishConn) Close() error { c.once.Do(func() { close(c.done) }); return c.Conn.Close() }
func (s *sharing) close() {
	s.cancel()
	if s.ln != nil {
		s.ln.Close()
	}
	s.mu.Lock()
	for c := range s.sockets {
		c.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
	s.root.Close()
}

type guestClient struct {
	transport *http2.Transport
	invite    invitation
	cancel    context.CancelFunc
	mu        sync.Mutex
	conns     map[*guestConn]struct{}
	life      context.Context
}
type guestConn struct {
	net.Conn
	g *guestClient
}

func (c *guestConn) Close() error {
	c.g.mu.Lock()
	delete(c.g.conns, c)
	c.g.mu.Unlock()
	return c.Conn.Close()
}
func newGuest(d device, i invitation, l relayLogin) *guestClient {
	life, cancel := context.WithCancel(context.Background())
	g := &guestClient{invite: i, cancel: cancel, life: life, conns: make(map[*guestConn]struct{})}
	g.transport = &http2.Transport{ReadIdleTimeout: 15 * time.Second, PingTimeout: 6 * time.Second, IdleConnTimeout: 80 * time.Second, StrictMaxConcurrentStreams: true}
	g.transport.DialTLSContext = func(p context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
		ctx, stop := context.WithTimeout(p, 12*time.Second)
		defer stop()
		done := context.AfterFunc(life, stop)
		defer done()
		try := func(ctx context.Context, viaRelay bool) (net.Conn, error) {
			var raw net.Conn
			var e error
			if viaRelay {
				raw, e = relayDial(ctx, i, l, "receive")
			} else {
				raw, e = (&net.Dialer{KeepAlive: 20 * time.Second}).DialContext(ctx, "tcp", i.Direct)
			}
			if e != nil {
				return nil, e
			}
			c := tls.Client(raw, sessionTLS(d, i.Owner, false))
			if e = c.HandshakeContext(ctx); e != nil {
				c.Close()
				return nil, e
			}
			g.mu.Lock()
			defer g.mu.Unlock()
			if life.Err() != nil {
				c.Close()
				return nil, errUnavailable
			}
			out := &guestConn{c, g}
			g.conns[out] = struct{}{}
			return out, nil
		}
		if i.Direct != "" {
			q, f := context.WithTimeout(ctx, 2500*time.Millisecond)
			c, e := try(q, false)
			f()
			if e == nil {
				return c, nil
			}
		}
		if i.Relay != "" {
			if c, e := try(ctx, true); e == nil {
				return c, nil
			}
		}
		return nil, errUnavailable
	}
	return g
}
func (g *guestClient) close() {
	g.cancel()
	g.transport.CloseIdleConnections()
	g.mu.Lock()
	defer g.mu.Unlock()
	for c := range g.conns {
		c.Conn.Close()
		delete(g.conns, c)
	}
}
func (g *guestClient) request(ctx context.Context, verb, name string, headers http.Header) (*http.Response, error) {
	u := &url.URL{Scheme: "https", Host: "sharefolder.invalid", Path: name}
	r, e := http.NewRequestWithContext(ctx, verb, u.String(), nil)
	if e != nil {
		return nil, e
	}
	for k, v := range headers {
		r.Header[k] = v
	}
	r.Header.Set("Authorization", "Bearer "+g.invite.Secret)
	return g.transport.RoundTrip(r)
}
func (g *guestClient) localHandler(secret string) http.Handler {
	target := &url.URL{Scheme: "https", Host: "sharefolder.invalid"}
	p := &httputil.ReverseProxy{Transport: g.transport, Rewrite: func(r *httputil.ProxyRequest) {
		r.SetURL(target)
		r.Out.Header.Set("Authorization", "Bearer "+g.invite.Secret)
	}, ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
		http.Error(w, "Equipo no disponible", http.StatusServiceUnavailable)
	}}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user != "sharefolder" || subtle.ConstantTimeCompare([]byte(pass), []byte(secret)) != 1 {
			w.Header().Set("WWW-Authenticate", `Basic realm="Sharefolder"`)
			http.Error(w, "No autorizado", http.StatusUnauthorized)
			return
		}
		if allowed(w, r) {
			p.ServeHTTP(w, r)
		}
	})
}

func localPath(p string) (string, error) {
	p = filepath.Clean(strings.TrimSpace(p))
	p, e := filepath.EvalSymlinks(p)
	if e != nil {
		return "", e
	}
	if !filepath.IsAbs(p) || filepath.Dir(p) == p {
		return "", errors.New("Elige una carpeta local, no una unidad completa")
	}
	if e = ensureLocalPath(p); e != nil {
		return "", e
	}
	return p, nil
}
func normalizeBind(port string) (string, error) {
	v, e := strconv.Atoi(strings.TrimSpace(port))
	if e != nil || v < 1024 || v > 65535 {
		return "", fmt.Errorf("El puerto debe estar entre 1024 y 65535")
	}
	return net.JoinHostPort("0.0.0.0", strconv.Itoa(v)), nil
}
func labelFor(p string) string { return path.Base(filepath.ToSlash(p)) }
