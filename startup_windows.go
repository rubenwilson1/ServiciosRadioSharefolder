//go:build windows

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const startupKey = `Software\Microsoft\Windows\CurrentVersion\Run`
const startupName = "ServiciosDeRadioSharefolderPruebaRclone"

type bootGrant struct {
	Room  string
	Relay relayLogin
}

func optionalBootFile(dir string) string { return filepath.Join(dir, "inicio-autorizado.dpapi") }
func sealForWindowsUser(b []byte, encode bool) ([]byte, error) {
	if len(b) == 0 || len(b) > 8192 {
		return nil, errors.New("Estado de inicio no válido")
	}
	in := windows.DataBlob{Size: uint32(len(b)), Data: &b[0]}
	var out windows.DataBlob
	var err error
	if encode {
		err = windows.CryptProtectData(&in, nil, nil, 0, nil, 1, &out)
	} else {
		err = windows.CryptUnprotectData(&in, nil, nil, 0, nil, 1, &out)
	}
	if err != nil {
		return nil, err
	}
	if out.Data == nil || out.Size == 0 || out.Size > 8192 {
		return nil, errors.New("No se pudo leer el estado protegido")
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return append([]byte(nil), unsafe.Slice(out.Data, out.Size)...), nil
}
func loadBootGrant(dir string, g *grant) (relayLogin, bool) {
	if g == nil {
		return relayLogin{}, false
	}
	b, e := readSmall(optionalBootFile(dir), 8192)
	if e != nil {
		return relayLogin{}, false
	}
	b, e = sealForWindowsUser(b, false)
	if e != nil {
		return relayLogin{}, false
	}
	var a bootGrant
	if decodeBounded(bytes.NewReader(b), &a) != nil || a.Room != g.Invite.Room || g.Invite.Relay != "" && !a.Relay.valid() {
		return relayLogin{}, false
	}
	return a.Relay, true
}
func setBootGrant(dir string, g *grant, l relayLogin) error {
	if g == nil {
		e := os.Remove(optionalBootFile(dir))
		if errors.Is(e, fs.ErrNotExist) {
			e = nil
		}
		k, er := registry.OpenKey(registry.CURRENT_USER, startupKey, registry.SET_VALUE)
		if er == nil {
			defer k.Close()
			er = k.DeleteValue(startupName)
		}
		if errors.Is(er, registry.ErrNotExist) {
			er = nil
		}
		return errors.Join(e, er)
	}
	exe, e := os.Executable()
	if e != nil || strings.Contains(exe, `"`) {
		return errors.New("Ruta de Sharefolder no válida para inicio automático")
	}
	b, e := json.Marshal(bootGrant{g.Invite.Room, l})
	if e != nil {
		return e
	}
	b, e = sealForWindowsUser(b, true)
	if e != nil {
		return e
	}
	if e = storeFile(optionalBootFile(dir), b); e != nil {
		return e
	}
	k, _, e := registry.CreateKey(registry.CURRENT_USER, startupKey, registry.SET_VALUE)
	if e != nil {
		os.Remove(optionalBootFile(dir))
		return e
	}
	defer k.Close()
	if e = k.SetStringValue(startupName, `"`+exe+`" --reanudar-autorizado`); e != nil {
		os.Remove(optionalBootFile(dir))
	}
	return e
}
