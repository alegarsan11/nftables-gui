#!/usr/bin/env bash
# Arranca nftables-gui en Arch Linux (y derivadas con pacman).
#   - Instala con pacman lo que falte (nftables, python).
#   - Prepara un entorno virtual con acceso al módulo nftables del sistema.
#   - Lanza el parser como root (puerto 8000) y la interfaz web (puerto 5000).
#
# Uso: ./run-arch.sh [--no-pacman]
#   --no-pacman   no instala paquetes del sistema
#   VENV_DIR=/ruta ./run-arch.sh   usa otro entorno virtual (por defecto ./venv)
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="${VENV_DIR:-$ROOT_DIR/venv}"
PARSER_PORT=8000
FRONTEND_PORT=5000
INSTALL_SYSTEM_DEPS=1

info() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31mError:\033[0m %s\n' "$*" >&2; exit 1; }

for arg in "$@"; do
    case "$arg" in
        --no-pacman) INSTALL_SYSTEM_DEPS=0 ;;
        -h|--help) sed -n '2,10p' "$0"; exit 0 ;;
        *) die "Opción desconocida: $arg (usa --help)" ;;
    esac
done

command -v pacman >/dev/null 2>&1 || die "Este script es para Arch Linux (no se encontró pacman)."

if [[ $EUID -eq 0 ]]; then SUDO=(); else SUDO=(sudo); fi

# --- Paquetes del sistema ---------------------------------------------------
if (( INSTALL_SYSTEM_DEPS )); then
    missing=()
    for pkg in nftables python; do
        pacman -Q "$pkg" >/dev/null 2>&1 || missing+=("$pkg")
    done
    if (( ${#missing[@]} )); then
        info "Instalando paquetes del sistema: ${missing[*]}"
        "${SUDO[@]}" pacman -S --needed "${missing[@]}"
    fi
fi

python -c 'import nftables' 2>/dev/null \
    || die "Python no encuentra el módulo nftables. Instala o actualiza el paquete: sudo pacman -S nftables"

# --- Entorno virtual ----------------------------------------------------------
if ! grep -qs '^include-system-site-packages = true' "$VENV_DIR/pyvenv.cfg"; then
    info "Preparando el entorno virtual en $VENV_DIR (con acceso a los paquetes del sistema)"
    python -m venv --system-site-packages "$VENV_DIR"
fi
PY="$VENV_DIR/bin/python"

stamp="$VENV_DIR/.requirements.stamp"
want="$(sha256sum "$ROOT_DIR/requirements.txt" | cut -d' ' -f1) $("$PY" -c 'import platform; print(platform.python_version())')"
if [[ "$(cat "$stamp" 2>/dev/null)" != "$want" ]]; then
    info "Instalando dependencias de Python"
    "$PY" -m pip install -q -r "$ROOT_DIR/requirements.txt"
    printf '%s\n' "$want" > "$stamp"
fi

"$PY" -c 'import hug, nftables' \
    || die "No se pudo importar hug/nftables en el entorno virtual (mira el error de arriba)."

# --- Arranque -------------------------------------------------------------------
port_open() { (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }

wait_for_port() {
    local port=$1 pid=$2
    for _ in {1..30}; do
        port_open "$port" && return 0
        [[ -d /proc/$pid ]] || return 1
        sleep 1
    done
    return 1
}

for port in "$PARSER_PORT" "$FRONTEND_PORT"; do
    if port_open "$port"; then
        die "El puerto $port ya está en uso. ¿Hay otra instancia de nftables-gui en marcha?"
    fi
done

if (( ${#SUDO[@]} )); then
    info "El parser necesita permisos de root para gestionar nftables"
    sudo -v
fi

PIDS=()
stop() {
    local pid=$1
    kill "$pid" 2>/dev/null && return 0
    if (( ${#SUDO[@]} )); then sudo -n kill "$pid" 2>/dev/null || true; fi
    return 0
}
cleanup() {
    trap - EXIT
    if (( ${#PIDS[@]} )); then
        info "Parando nftables-gui"
        for pid in "${PIDS[@]}"; do stop "$pid"; done
        wait 2>/dev/null || true
    fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM

info "Arrancando el parser (puerto $PARSER_PORT)"
( cd "$ROOT_DIR/nftables-parser" && exec "${SUDO[@]}" "$PY" -B "$VENV_DIR/bin/hug" -f main.py ) &
PIDS+=("$!")
wait_for_port "$PARSER_PORT" "${PIDS[0]}" || die "El parser no arrancó (mira los mensajes de arriba)."

info "Arrancando la interfaz web (puerto $FRONTEND_PORT)"
( cd "$ROOT_DIR/nftables-frontend" && exec "$PY" app.py ) &
PIDS+=("$!")
wait_for_port "$FRONTEND_PORT" "${PIDS[1]}" || die "La interfaz web no arrancó (mira los mensajes de arriba)."

cat <<EOF

  nftables-gui en marcha:  http://localhost:$FRONTEND_PORT
  Usuario por defecto:     default / defaultpassword
  Pulsa Ctrl+C para pararlo.

EOF

wait -n "${PIDS[@]}" || true
info "Uno de los procesos ha terminado; parando el resto."
