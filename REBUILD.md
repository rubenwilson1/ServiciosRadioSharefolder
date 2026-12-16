# Reconstrucción y verificación

Sharefolder 0.2.2 experimental es una reconstrucción de la prueba 0.2.1. No comparte el SHA-256 de aquella aplicación, `8ee95837a6e44677690a17541c3b2537b62b61916d0b7872a9a70eed8993bb9c`. El artefacto nuevo tiene nombre distinto. No copia permisos antiguos: la identidad y los códigos de los participantes se generan con el nuevo protocolo. El asistente usa la ruta de instalación y la entrada de desinstalación de 0.2.

## Compilar

En Linux, instala Go (versión de `go.mod`), Python 3 y NSIS 3.08 o posterior. Ejecuta `go test -race ./...` y luego `bash build.sh`. Este script crea el ejecutable Windows amd64, el WAV sintético y un NSIS con SHA-256. El recurso `rsrc_windows_amd64.syso` se generó con `go run github.com/tc-hib/go-winres@v0.3.3 simply --arch amd64 --manifest gui --product-version 0.2.2.0 --file-version 0.2.2.0 --product-name 'Servicios de Radio Sharefolder' --file-description 'Sharefolder (prueba de reconstrucción)' --copyright 'Copyright 2026 Servicios de Radio' --original-filename Sharefolder.exe`. No empaqueta binarios de WinFsp ni de rclone.

`SHAREFOLDER_TEST_BRIDGE` puede apuntar a una copia limpia del Bridge en `b4f24b7ed0f8cfd5a4826c4766f33259cc7110b8`. La prueba inicia un proceso en loopback con credenciales efímeras y certificado temporal; no contacta con un Bridge desplegado. `SF_LAB_RCLONE` puede apuntar al binario oficial de rclone Linux 1.76.1 comprobado contra los SHA oficiales.

## Prueba de aceptación pendiente en escritorio Windows con NVDA

Solo desde una instantánea restaurable, con archivos sintéticos y fuera de emisión. Si SmartScreen impide abrir el EXE, no se desactiva ni se elude. El instalador no tiene firma.

- Instalar sobre 0.2 y comprobar que reutiliza una carpeta, una entrada de desinstalación y un acceso directo. Comprobar orden de foco, Tab, Shift+Tab y aceleradores en las dos pestañas. NVDA debe decir el propósito de cada control y distinguir el estado de cada pestaña. Si se instala desde cero, comprobar que abre el asistente y no pide rol ni UAC de WinFsp.
- Compartir en el primero sin dependencias y conectar desde el segundo. Probar dependencia ausente, reutilización, versión incompatible, cancelación de UAC y petición de reinicio sin reinicio automático. Verificar que al reiniciar un Windows que requería reinicio, el acceso se puede montar, y que Sharefolder se puede usar para compartir sin instalar el controlador.
- Abrir WAV desde el Explorador, adelantar a distintas posiciones y leer mientras el mismo PC comparte otra carpeta. Pausar el origen y reanudar con el mismo código sin desmontar el invitado. Verificar que no queda una copia completa del archivo en el equipo invitado.
- Quitar acceso durante una lectura. Con teclado, comprobar que NVDA anuncia la carpeta, el equipo y que No es la opción inicial; comprobar el aviso al aceptar. El equipo antiguo no puede volver a montar ni pedir bytes nuevos, ni después de reiniciar ambos equipos. Datos ya recibidos pueden quedar en el búfer.
- Comprobar que un fallo guardando la retirada anuncia que solo se cortó la sesión y permite reintentar. Verificar la opción de reanudación al iniciar Windows con un permiso activo, y que pausar o retirar la deshabilita. Reinvitar de forma explícita y comprobar que el nuevo código funciona y el anterior no. Desinstalar y usar la instantánea para volver al estado anterior al controlador.
- Repetir entre dos redes de prueba y con Bridge separado antes de afirmar compatibilidad CGNAT. Una compilación en CI, la ejecución en Wine o una prueba en loopback no cubren NVDA ni estas dos redes.
