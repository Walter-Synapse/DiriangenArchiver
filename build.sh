#!/usr/bin/env bash
set -euo pipefail

SCRIPT_PATH="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")"
PROJECT_ROOT="$(dirname "$SCRIPT_PATH")"
cd "$PROJECT_ROOT"

IN_TERMINAL=0
ACTION=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --in-terminal)
            IN_TERMINAL=1
            shift
            ;;
        --build|--run|--test|--clean)
            ACTION="${1#--}"
            shift
            ;;
        *)
            echo "Opción desconocida: $1"
            exit 1
            ;;
    esac
done

# Si se ejecutó por doble clic (sin terminal interactiva), abrir una terminal visible.
if [[ $IN_TERMINAL -eq 0 && ! -t 1 ]]; then
    if [[ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]]; then
        ARGS=(--in-terminal)
        [[ -n "$ACTION" ]] && ARGS+=("--$ACTION")

        if command -v konsole &>/dev/null; then
            exec konsole -e "$SCRIPT_PATH" "${ARGS[@]}"
        elif command -v kitty &>/dev/null; then
            exec kitty "$SCRIPT_PATH" "${ARGS[@]}"
        elif command -v alacritty &>/dev/null; then
            exec alacritty -e "$SCRIPT_PATH" "${ARGS[@]}"
        elif command -v gnome-terminal &>/dev/null; then
            exec gnome-terminal -- "$SCRIPT_PATH" "${ARGS[@]}"
        elif command -v xfce4-terminal &>/dev/null; then
            exec xfce4-terminal -e "$SCRIPT_PATH ${ARGS[*]}"
        elif command -v x-terminal-emulator &>/dev/null; then
            exec x-terminal-emulator -e "$SCRIPT_PATH" "${ARGS[@]}"
        elif command -v xterm &>/dev/null; then
            exec xterm -e "$SCRIPT_PATH" "${ARGS[@]}"
        fi
    fi

    if command -v notify-send &>/dev/null; then
        notify-send "Diriangen Archiver" "No se encontró un emulador de terminal para ejecutar build.sh."
    fi
    exit 1
fi

pause_if_opened_terminal() {
    if [[ $IN_TERMINAL -eq 1 ]]; then
        echo ""
        read -rp "Presioná Enter para cerrar esta ventana..." _
    fi
}
trap pause_if_opened_terminal EXIT

export CARGO_TARGET_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/diriangen-archiver-target"

echo -e "\e[36m==================================================\e[0m"
echo -e "\e[36m  Diriangen Archiver — Constructor (100% Rust)    \e[0m"
echo -e "\e[36m==================================================\e[0m"
echo -e "Proyecto : $PROJECT_ROOT"
echo -e "Caché    : $CARGO_TARGET_DIR"
echo ""

if ! command -v cargo &>/dev/null; then
    echo -e "\e[31m[ERROR] Se requiere Cargo / Rust instalado.\e[0m"
    exit 1
fi

if [[ -z "$ACTION" ]]; then
    echo "¿Qué querés hacer?"
    echo "  [1] Compilar binarios --release en ./releases/"
    echo "  [2] Compilar --release y abrir Diriangen Archiver (GUI)"
    echo "  [3] Ejecutar pruebas, clippy y verificación de formato"
    echo "  [4] Limpiar caché incremental ($CARGO_TARGET_DIR)"
    echo "  [5] Salir"
    echo ""
    read -rp "Elegí una opción [1-5] (Enter = 1): " CHOICE
    case "${CHOICE:-1}" in
        1) ACTION="build" ;;
        2) ACTION="run" ;;
        3) ACTION="test" ;;
        4) ACTION="clean" ;;
        5) exit 0 ;;
        *)
            echo -e "\e[31mOpción inválida: '$CHOICE'\e[0m"
            exit 1
            ;;
    esac
fi

acquire_lock() {
    exec 9>"/tmp/diriangen-archiver-build.lock"
    if ! flock -n 9; then
        echo -e "\e[31m[AVISO] Ya hay otra compilación de Diriangen Archiver en curso.\e[0m"
        echo "Esperá a que termine o revisá procesos activos con: ps aux | grep cargo"
        exit 1
    fi
}

do_build() {
    acquire_lock
    mkdir -p ./releases "$CARGO_TARGET_DIR"
    echo -e "\e[33mCompilando binarios --release...\e[0m"
    START_TIME=$(date +%s)

    CARGO_BUILD_JOBS=4 nice -n 19 cargo build --release --workspace

    cp -f "$CARGO_TARGET_DIR/release/diriangen-gui" ./releases/diriangen-gui
    cp -f "$CARGO_TARGET_DIR/release/diriangen-cli" ./releases/diriangen-cli

    END_TIME=$(date +%s)
    ELAPSED=$((END_TIME - START_TIME))
    echo ""
    echo -e "\e[32m✔ Compilación exitosa en ${ELAPSED}s!\e[0m"
    ls -lh ./releases/diriangen-gui ./releases/diriangen-cli
}

case "$ACTION" in
    build)
        do_build
        ;;
    run)
        do_build
        echo -e "\e[33mIniciando ./releases/diriangen-gui...\e[0m"
        nohup ./releases/diriangen-gui >/dev/null 2>&1 9>&- &
        ;;
    test)
        acquire_lock
        echo -e "\e[33mEjecutando tests, clippy y fmt...\e[0m"
        CARGO_BUILD_JOBS=4 nice -n 19 cargo test --workspace
        CARGO_BUILD_JOBS=4 nice -n 19 cargo clippy --workspace --all-targets -- -D warnings
        cargo fmt --check
        echo -e "\e[32m✔ Todas las verificaciones en verde.\e[0m"
        ;;
    clean)
        acquire_lock
        if [[ -d "$CARGO_TARGET_DIR" ]]; then
            rm -rf "$CARGO_TARGET_DIR"
            echo -e "\e[32m✔ Caché eliminada: $CARGO_TARGET_DIR\e[0m"
        else
            echo "La caché ya estaba limpia ($CARGO_TARGET_DIR no existe)."
        fi
        ;;
esac
