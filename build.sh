#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p build/licencias
export CGO_ENABLED=0

go mod verify
GOOS=windows GOARCH=amd64 go vet ./...
GOOS=windows GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags '-H windowsgui' -o build/Sharefolder.exe .
licenses=(golang.org/x/net golang.org/x/sys golang.org/x/text github.com/lxn/walk github.com/lxn/win gopkg.in/Knetic/govaluate.v3)
for module in "${licenses[@]}"; do
  folder=$(go list -m -f '{{.Dir}}' "$module")
  if [[ -z "$folder" ]]; then
    go mod download "$module"
    folder=$(go list -m -f '{{.Dir}}' "$module")
  fi
  install -m 0644 -- "$folder/LICENSE" "build/licencias/${module//\//_}-LICENSE"
done
python3 - <<'PY'
from math import pi, sin
from struct import pack
from wave import open as wav_open
with wav_open('build/Audio de prueba.wav', 'wb') as audio:
    audio.setparams((1, 2, 16000, 0, 'NONE', 'not compressed'))
    for sec in range(90):
        hz = (330, 440, 550)[sec // 30]
        samples = (int(1800 * sin(2 * pi * hz * k / 16000)) for k in range(16000))
        audio.writeframesraw(pack('<16000h', *samples))
PY
"${MAKENSIS:-makensis}" -V3 single.nsi
sha256sum build/Sharefolder.exe Servicios-de-Radio-Sharefolder-0.2.2-Setup-experimental-reconstruccion-x64.exe
