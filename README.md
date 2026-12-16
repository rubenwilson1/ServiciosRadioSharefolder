# Servicios de Radio Sharefolder

Prototipo experimental para Windows x64. Permite invitar a un equipo a una carpeta local de solo lectura. Los archivos permanecen en el equipo que comparte: si se apaga, dejan de estar disponibles. El diseño admite conexión directa y un Bridge de prueba sin copia de archivos.

Este repositorio contiene la reconstrucción 0.2.2, no el binario exacto de la primera prueba. Consulta [la guía](GUIA.txt) y [la lista de comprobación](REBUILD.md). No usar para carpetas de emisión ni para datos reales.

## Motor y pruebas

`go test -race ./...` comprueba lectura parcial, el control por equipo, el rechazo de operaciones de escritura, el corte al pausar y revocar, la revocación persistente y la invitación nueva. Un permiso por carpeta activa en esta prueba. Pausar conserva el permiso; quitar acceso cierra las conexiones y deja obsoleta la invitación. No puede borrar lo que el otro equipo ya recibió.

Copyright 2026 Servicios de Radio. Todos los derechos reservados. Publicar este repositorio no concede una licencia general para modificar, redistribuir o revender el software. Los componentes de terceros conservan sus propias licencias.
