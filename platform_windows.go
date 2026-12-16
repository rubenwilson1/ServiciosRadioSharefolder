//go:build windows

package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"debug/pe"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const rcloneZipURL = "https://github.com/rclone/rclone/releases/download/v1.76.1/rclone-v1.76.1-windows-amd64.zip"
const rcloneZipHash = "dd427474e0cdb8bf1461c742340c893f153ec7bede92e5c1c80659248ec1dfa8"
const rcloneHash = "a85e45ea173c71fba29698c784a2af6173a3baafc522e67b409c3de6c4ad80c7"
const winfspURL = "https://github.com/winfsp/winfsp/releases/download/v2.2/winfsp-2.2.26323.msi"
const winfspHash = "36ce01f9eedbbe6842b7fb4bedc79d7d4f71983e8aceb6877b46a07b331c7e19"

func replaceFile(src, dst string) error {
	a, e := windows.UTF16PtrFromString(src)
	if e != nil {
		return e
	}
	b, e := windows.UTF16PtrFromString(dst)
	if e != nil {
		return e
	}
	return windows.MoveFileEx(a, b, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
}
func ensureLocalPath(p string) error {
	root := filepath.VolumeName(p) + `\`
	ptr, e := windows.UTF16PtrFromString(root)
	if e != nil {
		return e
	}
	t := windows.GetDriveType(ptr)
	if t != windows.DRIVE_FIXED && t != windows.DRIVE_REMOVABLE {
		return errors.New("Elige una carpeta local; no se admiten unidades de red")
	}
	return nil
}
func newLock(name string) (windows.Handle, error) {
	p, e := windows.UTF16PtrFromString(name)
	if e != nil {
		return 0, e
	}
	h, e := windows.CreateMutex(nil, false, p)
	if e != nil && h != 0 {
		windows.CloseHandle(h)
	}
	return h, e
}
func quietly(cmd *exec.Cmd) *exec.Cmd {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	return cmd
}
func powershell(ctx context.Context, script string, args ...string) ([]byte, error) {
	dir, e := windows.GetSystemDirectory()
	if e != nil {
		return nil, e
	}
	exe := filepath.Join(dir, "WindowsPowerShell", "v1.0", "powershell.exe")
	cmd := quietly(exec.CommandContext(ctx, exe, "-NoProfile", "-NonInteractive", "-Command", script))
	cmd.Env = append(os.Environ(), args...)
	return cmd.Output()
}
func bootStamp(ctx context.Context) (string, error) {
	o, e := powershell(ctx, `$ErrorActionPreference='Stop'; (Get-CimInstance -ClassName Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().Ticks`)
	s := strings.TrimSpace(string(o))
	if e != nil || len(s) < 10 || len(s) > 25 || strings.ContainsFunc(s, func(r rune) bool { return r < '0' || r > '9' }) {
		return "", errors.New("No se pudo comprobar el arranque de Windows")
	}
	return s, nil
}
func validSignature(file string) error {
	p, e := windows.UTF16PtrFromString(file)
	if e != nil {
		return e
	}
	f := windows.WinTrustFileInfo{Size: uint32(unsafe.Sizeof(windows.WinTrustFileInfo{})), FilePath: p}
	w := windows.WinTrustData{Size: uint32(unsafe.Sizeof(windows.WinTrustData{})), UIChoice: windows.WTD_UI_NONE, RevocationChecks: windows.WTD_REVOKE_WHOLECHAIN, UnionChoice: windows.WTD_CHOICE_FILE, StateAction: windows.WTD_STATEACTION_VERIFY, FileOrCatalogOrBlobOrSgnrOrCert: unsafe.Pointer(&f), ProvFlags: windows.WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT | windows.WTD_DISABLE_MD2_MD4, UIContext: windows.WTD_UICONTEXT_INSTALL}
	e = windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, &w)
	w.StateAction = windows.WTD_STATEACTION_CLOSE
	_ = windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, &w)
	if e != nil {
		return fmt.Errorf("Windows no pudo comprobar la firma del instalador oficial de WinFsp: %w", e)
	}
	return nil
}

type depState uint8

const (
	missing depState = iota
	ready
	incompatible
)

func inspectWinFsp(ctx context.Context) (depState, string) {
	k, e := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services`, registry.ENUMERATE_SUB_KEYS)
	if e != nil {
		return incompatible, "No se pudieron revisar los servicios de WinFsp"
	}
	n, e := k.ReadSubKeyNames(-1)
	k.Close()
	if e != nil {
		return incompatible, "No se pudieron enumerar los servicios de WinFsp"
	}
	marker, driver := false, false
	for _, v := range n {
		s := strings.ToLower(v)
		if s == "winfsp" || strings.HasPrefix(s, "winfsp+") {
			marker, driver = true, true
		} else if strings.HasPrefix(s, "winfsp.") {
			marker = true
		}
	}
	dirs := map[string]string{}
	for _, view := range []uint32{registry.WOW64_32KEY, registry.WOW64_64KEY} {
		k, e := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\WinFsp`, registry.QUERY_VALUE|view)
		if errors.Is(e, registry.ErrNotExist) {
			continue
		}
		if e != nil {
			return incompatible, "No se pudo verificar el registro de WinFsp"
		}
		marker = true
		s, _, e := k.GetStringValue("InstallDir")
		k.Close()
		if e != nil || !filepath.IsAbs(s) {
			return incompatible, "WinFsp está registrado, pero la instalación no se pudo verificar"
		}
		dirs[strings.ToLower(filepath.Clean(s))] = s
	}
	if !marker {
		return missing, "WinFsp Core x64 2.2 no está instalado"
	}
	if !driver || len(dirs) != 1 {
		return incompatible, "WinFsp parece incompleto o hay instalaciones distintas; no se ha modificado"
	}
	for _, v := range dirs {
		dll := filepath.Join(v, "bin", "winfsp-x64.dll")
		p, e := pe.Open(dll)
		if e != nil {
			return incompatible, "No se pudo abrir la biblioteca x64 de WinFsp"
		}
		machine := p.Machine
		p.Close()
		if machine != pe.IMAGE_FILE_MACHINE_AMD64 {
			return incompatible, "La biblioteca WinFsp no es x64"
		}
		var handle windows.Handle
		size, e := windows.GetFileVersionInfoSize(dll, &handle)
		if e != nil || size == 0 || size > 2<<20 {
			return incompatible, "No se pudo leer la versión de la biblioteca WinFsp"
		}
		version := make([]byte, size)
		if e = windows.GetFileVersionInfo(dll, 0, size, unsafe.Pointer(&version[0])); e != nil {
			return incompatible, "No se pudo leer la versión de la biblioteca WinFsp"
		}
		var info *[13]uint32
		var n uint32
		if e = windows.VerQueryValue(unsafe.Pointer(&version[0]), `\`, unsafe.Pointer(&info), &n); e != nil || n < 52 || info == nil || info[0] != 0xfeef04bd || (info[2] != 0x00020002 && info[4] != 0x00020002) {
			return incompatible, "Se detectó un WinFsp distinto del Core 2.2 de esta prueba; no se ha modificado"
		}
	}
	return ready, "WinFsp Core x64 2.2 detectado"
}

func verifyBinary(p, want string, limit int64) bool {
	f, e := os.Open(p)
	if e != nil {
		return false
	}
	defer f.Close()
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(f, limit+1))
	return e == nil && n <= limit && hex.EncodeToString(h.Sum(nil)) == want
}
func rcloneFrom(dir string) string {
	candidates := []string{filepath.Join(dir, "rclone.exe")}
	if e := os.Getenv("ProgramFiles"); e != "" {
		candidates = append(candidates, filepath.Join(e, "rclone", "rclone.exe"))
	}
	if e, p := exec.LookPath("rclone.exe"); p == nil && filepath.IsAbs(e) {
		candidates = append(candidates, e)
	}
	for _, p := range candidates {
		if verifyBinary(p, rcloneHash, 150<<20) {
			return p
		}
	}
	return ""
}
func fetchPinned(ctx context.Context, u, want string, limit int64) ([]byte, error) {
	c := &http.Client{Timeout: 2 * time.Minute, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if len(via) > 4 || r.URL.Scheme != "https" || r.URL.User != nil {
			return errors.New("Redirección no segura")
		}
		switch strings.ToLower(r.URL.Hostname()) {
		case "github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com":
			return nil
		default:
			return errors.New("Redirección fuera del proveedor")
		}
	}}
	r, e := http.NewRequestWithContext(ctx, "GET", u, nil)
	if e != nil {
		return nil, e
	}
	res, e := c.Do(r)
	if e != nil {
		return nil, e
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return nil, fmt.Errorf("El proveedor devolvió HTTP %d", res.StatusCode)
	}
	b, e := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if e != nil {
		return nil, e
	}
	if int64(len(b)) > limit || fingerprint(b) != want {
		return nil, errors.New("La descarga no coincide con la huella oficial fijada")
	}
	return b, nil
}
func extractRclone(b []byte) ([]byte, error) {
	z, e := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if e != nil {
		return nil, e
	}
	var found []byte
	for _, f := range z.File {
		if f.Name != "rclone-v1.76.1-windows-amd64/rclone.exe" {
			continue
		}
		if found != nil || f.UncompressedSize64 > 150<<20 {
			return nil, errors.New("Contenido inesperado en el ZIP de rclone")
		}
		in, e := f.Open()
		if e != nil {
			return nil, e
		}
		found, e = io.ReadAll(io.LimitReader(in, (150<<20)+1))
		in.Close()
		if e != nil || len(found) > 150<<20 || fingerprint(found) != rcloneHash {
			return nil, errors.New("No coincide la huella del binario de rclone")
		}
	}
	if found == nil {
		return nil, errors.New("No se encontró rclone oficial en el ZIP")
	}
	return found, nil
}

type shellInfo struct {
	size, mask                  uint32
	hwnd                        windows.HWND
	verb, file, parameters, dir *uint16
	show                        int32
	instance                    windows.Handle
	list                        uintptr
	class                       *uint16
	key                         windows.Handle
	hotkey                      uint32
	icon, process               windows.Handle
}

func elevateMSI(msi string) (uint32, error) {
	dir, e := windows.GetSystemDirectory()
	if e != nil {
		return 0, e
	}
	pf, e := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion`, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if e != nil {
		return 0, e
	}
	common, _, e := pf.GetStringValue("CommonFilesDir")
	pf.Close()
	if e != nil || !filepath.IsAbs(common) || filepath.Dir(common) == common {
		return 0, errors.New("No se pudo localizar la carpeta protegida de archivos comunes de Windows")
	}
	verb := windows.StringToUTF16Ptr("runas")
	exe := windows.StringToUTF16Ptr(filepath.Join(dir, "WindowsPowerShell", "v1.0", "powershell.exe"))
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
	// Verify again after copying into a directory that only administrators can modify.
	// msiexec must never read an elevated package from the user's writable profile.
	script := `$ErrorActionPreference='Stop'; $folder=$null; $code=25011; try {
 $stage = Join-Path ` + quote(common) + ` ('Sharefolder-Setup-' + [Guid]::NewGuid().ToString('N'));
 $folder = [IO.Directory]::CreateDirectory($stage).FullName;
 $code=25012; $pkg = Join-Path $folder 'winfsp.msi';
 [IO.File]::Copy(` + quote(msi) + `, $pkg, $false);
 $code=25013;
 $sha=[Security.Cryptography.SHA256]::Create(); $stream=[IO.File]::OpenRead($pkg);
 try { $hash=[BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','').ToLowerInvariant(); }
 finally { $stream.Dispose(); $sha.Dispose(); };
 if ($hash -ne ` + quote(winfspHash) + `) { $code=25015; throw 'Hash mismatch'; }
 # El mismo SHA obliga a instalar exactamente los bytes ya verificados por WinVerifyTrust.
 $code=25014; $arg = '/i "' + $pkg + '" /qn /norestart ADDLOCAL=F.Main,F.User';
 $msiProcess = Start-Process -FilePath ` + quote(filepath.Join(dir, "msiexec.exe")) + ` -ArgumentList $arg -Wait -PassThru;
 $code = $msiProcess.ExitCode;
 } catch { } finally { if ($folder) { Remove-Item -LiteralPath $folder -Recurse -Force -ErrorAction SilentlyContinue; } }; exit $code`
	wide := utf16.Encode([]rune(script))
	buf := make([]byte, 2*len(wide))
	for i, u := range wide {
		binary.LittleEndian.PutUint16(buf[2*i:], u)
	}
	params := windows.StringToUTF16Ptr("-NoProfile -NonInteractive -EncodedCommand " + base64.StdEncoding.EncodeToString(buf))
	info := shellInfo{mask: 0x40 | 0x400 | 0x100, verb: verb, file: exe, parameters: params, show: 0}
	info.size = uint32(unsafe.Sizeof(info))
	f := windows.NewLazySystemDLL("shell32.dll").NewProc("ShellExecuteExW")
	r, _, er := f.Call(uintptr(unsafe.Pointer(&info)))
	if r == 0 {
		return 0, er
	}
	if info.process == 0 {
		return 0, errors.New("No se pudo comprobar el proceso del instalador")
	}
	defer windows.CloseHandle(info.process)
	if _, e = windows.WaitForSingleObject(info.process, windows.INFINITE); e != nil {
		return 0, e
	}
	var code uint32
	e = windows.GetExitCodeProcess(info.process, &code)
	return code, e
}
func restartState(ctx context.Context, dir string) (bool, error) {
	p := filepath.Join(dir, "winfsp-reinicio")
	b, e := readSmall(p, 32)
	if errors.Is(e, fs.ErrNotExist) {
		return false, nil
	}
	if e != nil {
		return false, e
	}
	old := strings.TrimSpace(string(b))
	if len(old) < 10 || strings.ContainsFunc(old, func(r rune) bool { return r < '0' || r > '9' }) {
		return false, errors.New("No se pudo leer el estado de reinicio de WinFsp")
	}
	now, e := bootStamp(ctx)
	return old == now, e
}
func prepareDependencies(ctx context.Context, dir string) (string, error) {
	if pending, e := restartState(ctx, dir); e != nil {
		return "", e
	} else if pending {
		return "", errors.New("Windows necesita reiniciar antes de montar la unidad")
	}
	state, msg := inspectWinFsp(ctx)
	if state == incompatible {
		return "", errors.New(msg)
	}
	rc := rcloneFrom(dir)
	if rc == "" {
		b, e := fetchPinned(ctx, rcloneZipURL, rcloneZipHash, 100<<20)
		if e != nil {
			return "", e
		}
		bin, e := extractRclone(b)
		if e != nil {
			return "", e
		}
		p := filepath.Join(dir, "rclone.exe")
		if e = storeFile(p, bin); e != nil {
			return "", e
		}
		if !verifyBinary(p, rcloneHash, 150<<20) {
			return "", errors.New("No se pudo comprobar rclone tras guardar")
		}
		rc = p
	}
	if state == ready {
		return rc, nil
	}
	b, e := fetchPinned(ctx, winfspURL, winfspHash, 32<<20)
	if e != nil {
		return "", e
	}
	folder, e := os.MkdirTemp(dir, "winfsp-oficial-")
	if e != nil {
		return "", e
	}
	defer os.RemoveAll(folder)
	msi := filepath.Join(folder, "winfsp-2.2.26323.msi")
	if e = os.WriteFile(msi, b, 0600); e != nil {
		return "", e
	}
	if e = validSignature(msi); e != nil {
		return "", e
	}
	if !verifyBinary(msi, winfspHash, 32<<20) {
		return "", errors.New("El instalador de WinFsp cambió durante la comprobación")
	}
	state, msg = inspectWinFsp(ctx)
	if state == ready {
		return rc, nil
	}
	if state == incompatible {
		return "", errors.New(msg)
	}
	stamp, e := bootStamp(ctx)
	if e != nil {
		return "", e
	}
	guard := filepath.Join(dir, "winfsp-reinicio")
	if e = storeFile(guard, []byte(stamp)); e != nil {
		return "", e
	}
	code, e := elevateMSI(msi)
	if errors.Is(e, windows.ERROR_CANCELLED) {
		os.Remove(guard)
		return "", errors.New("Se canceló el permiso de administrador. Compartir sigue disponible")
	}
	if e != nil {
		return "", e
	}
	if code == 3010 || code == 1641 {
		return "", errors.New("Windows necesita reiniciar para terminar de instalar WinFsp. No se reiniciará automáticamente")
	}
	if code == 25011 || code == 25012 || code == 25013 || code == 25015 {
		os.Remove(guard)
		return "", fmt.Errorf("Se detuvo la comprobación protegida de WinFsp (código %d); no se ejecutó el MSI", code)
	}
	if code == 25014 {
		return "", errors.New("No se pudo confirmar el inicio de Windows Installer para WinFsp")
	}
	if code != 0 {
		return "", fmt.Errorf("WinFsp no se pudo instalar (código %d); Windows puede requerir reinicio", code)
	}
	if state, msg = inspectWinFsp(ctx); state != ready {
		return "", errors.New(msg + "; si se instaló el controlador no se retiró automáticamente")
	}
	if e = os.Remove(guard); e != nil {
		return "", e
	}
	return rc, nil
}

func driveAvailable(letter string) bool {
	if len(letter) != 2 || letter[1] != ':' || letter[0] < 'D' || letter[0] > 'Z' {
		return false
	}
	bits, e := windows.GetLogicalDrives()
	return e == nil && (bits&(1<<uint(letter[0]-'A'))) == 0
}
func driveMounted(letter string) bool {
	p, e := windows.UTF16PtrFromString(letter + `\`)
	if e != nil {
		return false
	}
	kind := windows.GetDriveType(p)
	return kind != windows.DRIVE_UNKNOWN && kind != windows.DRIVE_NO_ROOT_DIR
}

type mounted struct {
	guest  *guestClient
	server *http.Server
	cmd    *exec.Cmd
	exit   chan struct{}
	letter string
}

func startMount(ctx context.Context, rc string, d device, i invitation, l relayLogin, letter string) (*mounted, error) {
	if !driveAvailable(letter) {
		return nil, errors.New("La letra no está libre")
	}
	g := newGuest(d, i, l)
	testctx, stop := context.WithTimeout(ctx, 16*time.Second)
	r, e := g.request(testctx, "PROPFIND", "/", http.Header{"Depth": {"0"}})
	if e == nil {
		r.Body.Close()
		if r.StatusCode != 207 {
			e = errUnavailable
		}
	}
	stop()
	if e != nil {
		g.close()
		return nil, errUnavailable
	}
	secret, e := token(32)
	if e != nil {
		g.close()
		return nil, e
	}
	o := quietly(exec.CommandContext(ctx, rc, "--config", "NUL", "obscure", "-"))
	o.Stdin = strings.NewReader(secret + "\n")
	pw, e := o.Output()
	if e != nil {
		g.close()
		return nil, errors.New("No se pudo preparar rclone")
	}
	ln, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		g.close()
		return nil, e
	}
	sv := &http.Server{Handler: g.localHandler(secret), ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 40 * time.Second, MaxHeaderBytes: 32 << 10}
	go sv.Serve(ln)
	args := []string{"--config", "NUL", "mount", "sf:", letter, "--read-only", "--vfs-cache-mode", "off", "--dir-cache-time", "2s", "--poll-interval", "0", "--attr-timeout", "1s", "--volname", "Sharefolder"}
	c := quietly(exec.Command(rc, args...))
	for _, v := range os.Environ() {
		if !strings.HasPrefix(strings.ToUpper(v), "RCLONE_") {
			c.Env = append(c.Env, v)
		}
	}
	c.Env = append(c.Env, "RCLONE_CONFIG_SF_TYPE=webdav", "RCLONE_CONFIG_SF_URL=http://"+ln.Addr().String(), "RCLONE_CONFIG_SF_VENDOR=other", "RCLONE_CONFIG_SF_USER=sharefolder", "RCLONE_CONFIG_SF_PASS="+strings.TrimSpace(string(pw)))
	m := &mounted{guest: g, server: sv, cmd: c, exit: make(chan struct{}), letter: letter}
	if e = c.Start(); e != nil {
		sv.Close()
		g.close()
		return nil, e
	}
	go func() { c.Wait(); close(m.exit) }()
	timer := time.NewTimer(24 * time.Second)
	defer timer.Stop()
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-m.exit:
			m.close()
			return nil, errors.New("rclone terminó antes de montar la unidad")
		case <-ctx.Done():
			m.close()
			return nil, ctx.Err()
		case <-timer.C:
			m.close()
			return nil, errors.New("Windows no mostró la unidad a tiempo")
		case <-tick.C:
			if driveMounted(letter) {
				return m, nil
			}
		}
	}
}
func (m *mounted) close() { m.server.Close(); m.guest.close(); m.cmd.Process.Kill(); <-m.exit }
