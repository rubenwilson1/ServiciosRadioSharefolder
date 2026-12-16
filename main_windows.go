//go:build windows

package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
	"golang.org/x/sys/windows"
)

func notice(owner walk.Form, s string) {
	walk.MsgBox(owner, appName, s, walk.MsgBoxOK|walk.MsgBoxIconInformation)
}
func failure(owner walk.Form, s string) {
	walk.MsgBox(owner, appName, s, walk.MsgBoxOK|walk.MsgBoxIconWarning)
}
func consent(owner walk.Form, s string) bool {
	return walk.MsgBox(owner, appName, s, walk.MsgBoxYesNo|walk.MsgBoxDefButton2|walk.MsgBoxIconQuestion) == walk.DlgCmdYes
}
func field(title string, ptr **walk.LineEdit, text string, max int, locked, password bool) Composite {
	return Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{Label{Text: title, MinSize: Size{Width: 235}}, LineEdit{AssignTo: ptr, Text: text, MaxLength: max, ReadOnly: locked, PasswordMode: password, Accessibility: Accessibility{Name: title}}}}
}
func buttons(children ...Widget) Composite {
	return Composite{Layout: HBox{MarginsZero: true}, Children: append(children, HSpacer{})}
}
func button(s string, p **walk.PushButton, f func()) PushButton {
	return PushButton{AssignTo: p, Text: s, OnClicked: f}
}
func likelyLAN() string {
	ifaces, e := net.Interfaces()
	if e != nil {
		return ""
	}
	var found string
	for _, i := range ifaces {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			ip, _, _ := net.ParseCIDR(a.String())
			if ip.To4() == nil || !ip.IsPrivate() {
				continue
			}
			if found != "" && found != ip.String() {
				return ""
			}
			found = ip.String()
		}
	}
	if found == "" {
		return ""
	}
	return net.JoinHostPort(found, "8785")
}

func main() {
	runtime.LockOSThread()
	boot := len(os.Args) == 2 && os.Args[1] == "--reanudar-autorizado"
	if len(os.Args) > 1 && !boot {
		return
	} // Do not act on flags inherited from older candidates.
	lock, e := newLock(`Local\ServiciosDeRadio.Sharefolder.Prototipo`)
	if e != nil {
		failure(nil, "Sharefolder ya está abierto en esta sesión o no se pudo comprobar su estado.")
		return
	}
	defer windows.CloseHandle(lock)
	base := os.Getenv("LOCALAPPDATA")
	if !filepath.IsAbs(base) {
		failure(nil, "No se encontró la carpeta privada de Windows.")
		return
	}
	dir := filepath.Join(base, "ServiciosDeRadio", "Sharefolder-Reconstruccion")
	if e = os.MkdirAll(dir, 0700); e != nil {
		failure(nil, "No se pudo abrir la carpeta privada de Sharefolder.")
		return
	}
	d, e := loadDevice(dir)
	if e != nil {
		failure(nil, "No se pudo cargar la identidad privada del equipo: "+e.Error())
		return
	}
	st, e := newAccessState(dir)
	if e != nil {
		failure(nil, "No se pudo verificar el permiso guardado. No se ha compartido ninguna carpeta. "+e.Error())
		return
	}
	var mw *walk.MainWindow
	var folder, guest, direct, port, bridge, bridgePin, srcUser, srcPass, shareStatus, guestCode, mountLetter, dstUser, dstPass, mountStatus *walk.LineEdit
	var start, resume, pause, revoke, who, copyInvite, doMount, stopMount, explorer, requirements *walk.PushButton
	var active *sharing
	var auto *walk.CheckBox
	var current *mounted
	var closing, working bool
	var workCancel context.CancelFunc
	var currentCode string
	shareText := "Sin carpeta compartida"
	if st.value.Grant != nil && st.value.Grant.Invite.Owner == d.ID {
		shareText = "Permiso guardado. No hay carpeta compartida hasta reanudar."
	}
	if st.value.Revoked != "" {
		shareText = "Acceso quitado. Hace falta una invitación nueva."
	}
	bootLogin, bootOK := loadBootGrant(dir, st.value.Grant)
	refresh := func() {
		has := st.value.Grant != nil && st.value.Grant.Invite.Owner == d.ID
		start.SetEnabled(active == nil && !st.pending)
		resume.SetEnabled(active == nil && has && !st.pending)
		pause.SetEnabled(active != nil)
		auto.SetEnabled(active == nil && !st.pending)
		revoke.SetEnabled(has)
		who.SetEnabled(has || st.value.Revoked != "")
		copyInvite.SetEnabled(active != nil && currentCode != "")
		doMount.SetEnabled(!working && current == nil)
		stopMount.SetEnabled(current != nil)
		explorer.SetEnabled(current != nil)
		requirements.SetEnabled(!working)
	}
	beginShare := func(reuse bool) {
		if active != nil || st.pending {
			return
		}
		var g grant
		var err error
		l := relayLogin{strings.TrimSpace(srcUser.Text()), srcPass.Text()}
		if reuse {
			if st.value.Grant == nil || st.value.Grant.Invite.Owner != d.ID {
				return
			}
			g = *st.value.Grant
			if p, e := localPath(g.Folder); e != nil || !strings.EqualFold(p, g.Folder) {
				failure(mw, "La carpeta guardada ha cambiado o no está disponible. Crea una invitación nueva.")
				return
			}
			if !consent(mw, "¿Reanudar la carpeta guardada sin cambiar su invitación?\n\n"+g.Folder+"\n\nEquipo: "+g.Invite.Guest) {
				return
			}
		} else {
			p, err := localPath(folder.Text())
			if err != nil {
				failure(mw, "No se puede compartir esa carpeta local. "+err.Error())
				return
			}
			listen, err := normalizeBind(port.Text())
			if err != nil {
				failure(mw, err.Error())
				return
			}
			i := invitation{Version: 2, Owner: d.ID, Guest: strings.ToLower(strings.TrimSpace(guest.Text())), Label: labelFor(p), Direct: strings.TrimSpace(direct.Text()), Relay: strings.TrimSpace(bridge.Text()), RelayPin: strings.ToLower(strings.TrimSpace(bridgePin.Text()))}
			if i.Relay != "" && !l.valid() {
				failure(mw, "Escribe las credenciales del Bridge de pruebas o deja vacíos sus campos.")
				return
			}
			if st.value.Grant != nil && !consent(mw, "¿Crear un permiso nuevo y dejar sin efecto la invitación anterior?") {
				return
			}
			g, err = st.issue(grant{Folder: p, Bind: listen, Invite: i})
			if err != nil {
				failure(mw, err.Error())
				return
			}
		}
		if reuse && !l.valid() && bootOK {
			l = bootLogin
		}
		active, err = newSharing(d, g, l)
		if err != nil {
			shareStatus.SetText("Carpeta sin compartir. Se puede reanudar el permiso guardado.")
			refresh()
			failure(mw, "No se pudo compartir: "+err.Error())
			return
		}
		if auto.Checked() {
			err = setBootGrant(dir, &g, l)
		} else {
			err = setBootGrant(dir, nil, relayLogin{})
		}
		bootLogin, bootOK = loadBootGrant(dir, st.value.Grant)
		if err != nil {
			failure(mw, "La carpeta está compartida, pero no se pudo guardar el ajuste de inicio de Windows.")
		}
		srcPass.SetText("")
		currentCode = g.Invite.encode()
		shareStatus.SetText("Carpeta compartida en modo lectura")
		refresh()
		copyInvite.SetFocus()
		notice(mw, "Carpeta compartida en modo lectura. Ya puedes copiar la invitación para ese equipo.")
	}
	pauseShare := func() {
		if active == nil {
			return
		}
		active.close()
		active = nil
		currentCode = ""
		shareStatus.SetText("En pausa. La invitación se conserva.")
		if e := setBootGrant(dir, nil, relayLogin{}); e != nil {
			failure(mw, "La conexión se cerró, pero no se pudo desactivar el inicio automático. Puedes quitar el acceso para invalidar la invitación.")
		}
		bootLogin, bootOK = loadBootGrant(dir, st.value.Grant)
		auto.SetChecked(bootOK)
		refresh()
		resume.SetFocus()
	}
	remove := func() {
		if st.value.Grant == nil {
			return
		}
		g := st.value.Grant
		if !st.pending && !consent(mw, fmt.Sprintf("¿Quitar el acceso a esta carpeta?\n\nCarpeta: %s\n\nEquipo: %s\n\nSe cortarán sus conexiones y el código anterior dejará de funcionar. No se borran los archivos que ya copió.", g.Folder, g.Invite.Guest)) {
			return
		}
		x := active
		active = nil
		currentCode = ""
		srcPass.SetText("")
		disarmErr := setBootGrant(dir, nil, relayLogin{})
		bootLogin, bootOK = relayLogin{}, false
		auto.SetChecked(false)
		if e := st.revoke(x); e != nil {
			shareStatus.SetText("Conexión cortada. No se guardó la retirada.")
			refresh()
			revoke.SetFocus()
			msg := "Acceso cortado ahora, pero no se guardó la retirada. Vuelve a pulsar Quitar acceso antes de cerrar."
			if disarmErr != nil {
				msg += " Tampoco se pudo desactivar el inicio automático."
			}
			failure(mw, msg)
			return
		}
		shareStatus.SetText("Acceso quitado. Hace falta una invitación nueva.")
		refresh()
		start.SetFocus()
		notice(mw, "Acceso quitado. La invitación anterior ya no funciona.")
	}
	copyValue := func(s string) {
		if e := walk.Clipboard().SetText(s); e != nil {
			failure(mw, "No se pudo copiar al portapapeles.")
			return
		}
		notice(mw, "Copiado al portapapeles.")
	}
	showAccess := func() {
		if g := st.value.Grant; g != nil {
			prefix := "Equipo autorizado"
			if st.pending {
				prefix = "Acceso cortado. Retirada pendiente de guardar"
			}
			notice(mw, prefix+":\n"+g.Invite.Guest+"\n\nCarpeta:\n"+g.Folder)
		} else if st.value.Revoked != "" {
			notice(mw, "Acceso quitado para este equipo:\n"+st.value.Revoked)
		}
	}
	check := func() {
		if working {
			return
		}
		working = true
		refresh()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		workCancel = cancel
		go func() {
			defer cancel()
			_, msg := inspectWinFsp(ctx)
			if rcloneFrom(dir) != "" {
				msg += "\nrclone oficial x64 1.76.1 detectado."
			} else {
				msg += "\nrclone oficial x64 1.76.1 no detectado."
			}
			mw.Synchronize(func() {
				if closing {
					return
				}
				working = false
				refresh()
				notice(mw, msg+"\nSolo hace falta para montar una unidad. Compartir no requiere estos componentes.")
			})
		}()
	}
	mount := func() {
		if working || current != nil {
			return
		}
		i, e := parseInvite(guestCode.Text())
		if e != nil {
			failure(mw, e.Error())
			return
		}
		if i.Guest != d.ID {
			failure(mw, "Esta invitación es para otro equipo.")
			return
		}
		letter := strings.ToUpper(strings.TrimSpace(mountLetter.Text()))
		if len(letter) == 1 {
			letter += ":"
		}
		if !driveAvailable(letter) {
			failure(mw, "Elige una letra libre entre D y Z.")
			return
		}
		if !consent(mw, "¿Confías en la huella del origen? Verifícala con quien comparte la carpeta.\n\nCarpeta: "+i.Label+"\nHuella: "+i.Owner) {
			return
		}
		l := relayLogin{strings.TrimSpace(dstUser.Text()), dstPass.Text()}
		if i.Relay != "" && l.valid() && !consent(mw, "La invitación puede usar este Bridge de pruebas:\n\n"+i.Relay+"\n\nConfirma que es el servidor al que pertenecen las credenciales que escribiste. Si no lo reconoces, elige No.") {
			return
		}
		if i.Direct == "" && !l.valid() {
			failure(mw, "Esta invitación requiere credenciales del Bridge de pruebas.")
			return
		}
		dstPass.SetText("")
		working = true
		refresh()
		mountStatus.SetText("Comprobando conexión y requisitos para montar la unidad")
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
		workCancel = cancel
		go func() {
			defer cancel()
			var m *mounted
			probe := newGuest(d, i, l)
			q, stop := context.WithTimeout(ctx, 17*time.Second)
			res, e := probe.request(q, "PROPFIND", "/", http.Header{"Depth": {"0"}})
			if e == nil {
				res.Body.Close()
				if res.StatusCode != 207 {
					e = errUnavailable
				}
			}
			stop()
			probe.close()
			if e == nil {
				var rc string
				rc, e = prepareDependencies(ctx, dir)
				if e == nil {
					m, e = startMount(ctx, rc, d, i, l, letter)
				}
			} else {
				e = errUnavailable
			}
			mw.Synchronize(func() {
				if closing {
					if m != nil {
						m.close()
					}
					return
				}
				working = false
				current = m
				refresh()
				if e != nil {
					mountStatus.SetText(e.Error())
					doMount.SetFocus()
					failure(mw, e.Error())
					return
				}
				mountStatus.SetText("Unidad " + letter + " montada, solo lectura")
				explorer.SetFocus()
				notice(mw, "Unidad "+letter+" montada. Puedes abrirla en el Explorador.")
			})
		}()
	}
	unmount := func() {
		if current == nil {
			return
		}
		m := current
		current = nil
		m.close()
		mountStatus.SetText("Unidad desmontada")
		refresh()
		doMount.SetFocus()
	}
	openDrive := func() {
		if current == nil {
			return
		}
		dir, e := windows.GetWindowsDirectory()
		if e != nil {
			return
		}
		if e = exec.Command(filepath.Join(dir, "explorer.exe"), current.letter+`\`).Start(); e != nil {
			failure(mw, "No se pudo abrir el Explorador.")
		}
	}
	choose := func() {
		dlg := walk.FileDialog{Title: "Elige una carpeta local de prueba"}
		ok, e := dlg.ShowBrowseFolder(mw)
		if e != nil {
			failure(mw, "No se pudo abrir el selector de carpetas.")
			return
		}
		if ok {
			folder.SetText(dlg.FilePath)
			guest.SetFocus()
		}
	}
	tabs := TabWidget{Pages: []TabPage{
		{Title: "&Compartir carpeta", Layout: VBox{}, Children: []Widget{
			buttons(button("Copiar mi &identificador", nil, func() { copyValue(d.ID) }), button("Elegir &carpeta", nil, choose)),
			field("Carpeta local", &folder, "", 4096, false, false), field("Identificador del equipo invitado", &guest, "", 64, false, false),
			field("Dirección directa (equipo:puerto)", &direct, likelyLAN(), 300, false, false), field("Puerto de escucha local", &port, "8785", 5, false, false),
			GroupBox{Title: "Bridge de pruebas, opcional", Layout: VBox{}, Children: []Widget{field("Dirección del Bridge", &bridge, "", 300, false, false), field("Huella del certificado Bridge", &bridgePin, "", 64, false, false), field("Usuario del Bridge del origen", &srcUser, "", 256, false, false), field("Contraseña del Bridge del origen", &srcPass, "", 512, false, true)}},
			CheckBox{AssignTo: &auto, Text: "Reanudar esta carpeta al iniciar Windows", Checked: bootOK},
			buttons(button("Crear &invitación", &start, func() { beginShare(false) }), button("&Reanudar", &resume, func() { beginShare(true) }), button("&Pausar", &pause, pauseShare)),
			buttons(button("Copiar có&digo", &copyInvite, func() { copyValue(currentCode) }), button("&Ver equipo autorizado", &who, showAccess), button("&Quitar acceso", &revoke, remove)),
			field("Estado de la carpeta", &shareStatus, shareText, 512, true, false), VSpacer{},
		}},
		{Title: "Co&nectar unidad", Layout: VBox{}, Children: []Widget{
			field("Código de invitación", &guestCode, "", 4096, false, false), field("Letra de unidad", &mountLetter, "R:", 2, false, false),
			field("Usuario del Bridge del invitado", &dstUser, "", 256, false, false), field("Contraseña del Bridge del invitado", &dstPass, "", 512, false, true),
			buttons(button("&Montar unidad", &doMount, mount), button("&Abrir en el Explorador", &explorer, openDrive), button("&Desmontar", &stopMount, unmount)),
			buttons(button("Comprobar re&quisitos", &requirements, check), button("Consultar &estado", nil, func() { notice(mw, mountStatus.Text()) })),
			field("Estado de la unidad", &mountStatus, "Sin unidad montada", 512, true, false), VSpacer{},
		}},
	}}
	if e = (MainWindow{AssignTo: &mw, Title: appName + " (prueba)", MinSize: Size{Width: 790, Height: 640}, Size: Size{Width: 850, Height: 690}, Layout: VBox{}, Children: []Widget{tabs}}).Create(); e != nil {
		failure(nil, "No se pudo abrir Sharefolder: "+e.Error())
		return
	}
	mw.Closing().Attach(func(cancel *bool, _ walk.CloseReason) {
		if working {
			*cancel = true
			failure(mw, "Espera a que termine la comprobación en curso.")
			return
		}
		if st.pending && !consent(mw, "La retirada no se guardó. La conexión está cortada, pero el permiso antiguo puede seguir en el archivo de configuración. ¿Salir de todos modos?") {
			*cancel = true
			return
		}
		closing = true
		if workCancel != nil {
			workCancel()
		}
		if current != nil {
			current.close()
		}
		if active != nil {
			active.close()
		}
	})
	if boot && bootOK && st.value.Grant != nil && st.value.Grant.Invite.Owner == d.ID {
		g := *st.value.Grant
		if p, e := localPath(g.Folder); e == nil && strings.EqualFold(p, g.Folder) {
			if s, e := newSharing(d, g, bootLogin); e == nil {
				active = s
				currentCode = g.Invite.encode()
				shareStatus.SetText("Carpeta reanudada en modo lectura")
			} else {
				shareStatus.SetText("No se pudo reanudar la carpeta guardada")
			}
		}
	}
	refresh()
	mw.Run()
}
