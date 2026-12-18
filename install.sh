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
        --install)
            ACTION="install-user"
            shift
            ;;
        --build)
            ACTION="build-install-user"
            shift
            ;;
        --system)
            if [[ "$ACTION" == "uninstall-user" ]]; then
                ACTION="uninstall-system"
            else
                ACTION="install-system"
            fi
            shift
            ;;
        --uninstall)
            if [[ "$ACTION" == "install-system" ]]; then
                ACTION="uninstall-system"
            else
                ACTION="uninstall-user"
            fi
            shift
            ;;
        -h|--help)
            echo "Uso: ./install.sh [--install | --build | --system | --uninstall]"
            exit 0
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
        case "$ACTION" in
            install-user) ARGS+=(--install) ;;
            build-install-user) ARGS+=(--build) ;;
            install-system) ARGS+=(--system) ;;
            uninstall-user) ARGS+=(--uninstall) ;;
            uninstall-system) ARGS+=(--system --uninstall) ;;
        esac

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
        notify-send "Diriangen Archiver" "No se encontró un emulador de terminal para ejecutar install.sh."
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

echo -e "\e[36m==================================================\e[0m"
echo -e "\e[36m  Diriangen Archiver — Instalador Linux           \e[0m"
echo -e "\e[36m==================================================\e[0m"
echo -e "Proyecto : $PROJECT_ROOT"
echo ""

if [[ -z "$ACTION" ]]; then
    echo "¿Qué querés hacer?"
    echo "  [1] Instalar para mi usuario (~/.local, sin sudo)"
    echo "  [2] Recompilar --release e instalar para mi usuario (~/.local)"
    echo "  [3] Instalar para todo el sistema (/usr/local, requiere sudo)"
    echo "  [4] Desinstalar de mi usuario (~/.local)"
    echo "  [5] Desinstalar de todo el sistema (/usr/local, requiere sudo)"
    echo "  [6] Salir"
    echo ""
    read -rp "Elegí una opción [1-6] (Enter = 1): " CHOICE
    case "${CHOICE:-1}" in
        1) ACTION="install-user" ;;
        2) ACTION="build-install-user" ;;
        3) ACTION="install-system" ;;
        4) ACTION="uninstall-user" ;;
        5) ACTION="uninstall-system" ;;
        6) exit 0 ;;
        *)
            echo -e "\e[31mOpción inválida: '$CHOICE'\e[0m"
            exit 1
            ;;
    esac
fi

ARCHIVE_MIMES=(
    application/zip
    application/x-rar
    application/vnd.rar
    application/x-7z-compressed
    application/x-tar
    application/gzip
    application/x-compressed-tar
    application/x-xz
    application/x-xz-compressed-tar
    application/zstd
    application/x-zstd-compressed-tar
    application/x-bzip2
    application/x-bzip2-compressed-tar
)

run_install() {
    local SYSTEM="$1"
    local FORCE_BUILD="$2"
    local SUDO=""
    local BIN_DIR DATA_DIR

    if [[ "$SYSTEM" -eq 1 ]]; then
        BIN_DIR="/usr/local/bin"
        DATA_DIR="/usr/local/share"
        [[ $EUID -ne 0 ]] && SUDO="sudo"
    else
        BIN_DIR="${HOME}/.local/bin"
        DATA_DIR="${XDG_DATA_HOME:-${HOME}/.local/share}"
    fi

    local GUI_BIN="${PROJECT_ROOT}/releases/diriangen-gui"
    local CLI_BIN="${PROJECT_ROOT}/releases/diriangen-cli"

    if [[ "$FORCE_BUILD" -eq 1 || ! -x "$GUI_BIN" || ! -x "$CLI_BIN" ]]; then
        echo -e "\e[33mCompilando binarios --release con ./build.sh...\e[0m"
        "${PROJECT_ROOT}/build.sh" --build
    fi

    local APP_DIR="${DATA_DIR}/applications"
    local ICON_SVG_DIR="${DATA_DIR}/icons/hicolor/scalable/apps"
    local ICON_PNG_DIR="${DATA_DIR}/icons/hicolor/256x256/apps"
    local MIME_ICON_DIR="${DATA_DIR}/icons/hicolor/scalable/mimetypes"
    local DOLPHIN6_DIR="${DATA_DIR}/kio/servicemenus"
    local DOLPHIN5_DIR="${DATA_DIR}/kservices5/ServiceMenus"

    echo -e "\e[33mInstalando binarios en ${BIN_DIR}...\e[0m"
    $SUDO install -Dm755 "$GUI_BIN" "${BIN_DIR}/diriangen-gui"
    $SUDO install -Dm755 "$CLI_BIN" "${BIN_DIR}/diriangen-cli"

    echo -e "\e[33mInstalando iconos y entrada de escritorio (.desktop)...\e[0m"
    if [[ -f "${PROJECT_ROOT}/assets/diriangen-icon.svg" ]]; then
        $SUDO install -Dm644 "${PROJECT_ROOT}/assets/diriangen-icon.svg" "${ICON_SVG_DIR}/diriangen-archiver.svg"
    fi
    if [[ -f "${PROJECT_ROOT}/assets/diriangen-icon.png" ]]; then
        $SUDO install -Dm644 "${PROJECT_ROOT}/assets/diriangen-icon.png" "${ICON_PNG_DIR}/diriangen-archiver.png"
    fi
    $SUDO install -Dm644 "${PROJECT_ROOT}/packaging/linux/diriangen-archiver.desktop" "${APP_DIR}/diriangen-archiver.desktop"

    echo -e "\e[33mInstalando icono de archivos comprimidos (.rar, .zip, .7z, .tar.*)...\e[0m"
    local ARCHIVE_MIME_SVG="${PROJECT_ROOT}/assets/diriangen-archive-mime.svg"
    if [[ -f "$ARCHIVE_MIME_SVG" ]]; then
        for mime in "${ARCHIVE_MIMES[@]}"; do
            local icon_name="${mime//\//-}.svg"
            $SUDO install -Dm644 "$ARCHIVE_MIME_SVG" "${MIME_ICON_DIR}/${icon_name}"
        done
        $SUDO install -Dm644 "$ARCHIVE_MIME_SVG" "${MIME_ICON_DIR}/package-x-generic.svg"
    fi

    echo -e "\e[33mAsociando .rar, .zip, .7z, .tar.* con Diriangen Archiver...\e[0m"
    if command -v xdg-mime >/dev/null 2>&1; then
        for mime in "${ARCHIVE_MIMES[@]}"; do
            xdg-mime default diriangen-archiver.desktop "$mime" 2>/dev/null || true
        done
    fi

    echo -e "\e[33mInstalando menú contextual de Dolphin (KDE)...\e[0m"
    local SERVICEMENU="${PROJECT_ROOT}/packaging/linux/dolphin/diriangen-archiver-servicemenu.desktop"
    if [[ -f "$SERVICEMENU" ]]; then
        $SUDO install -Dm755 "$SERVICEMENU" "${DOLPHIN6_DIR}/diriangen-archiver-servicemenu.desktop"
        $SUDO install -Dm755 "$SERVICEMENU" "${DOLPHIN5_DIR}/diriangen-archiver-servicemenu.desktop"
    fi

    command -v update-desktop-database >/dev/null 2>&1 && $SUDO update-desktop-database "$APP_DIR" 2>/dev/null || true
    command -v gtk-update-icon-cache >/dev/null 2>&1 && $SUDO gtk-update-icon-cache -f -t "${DATA_DIR}/icons/hicolor" 2>/dev/null || true
    command -v kbuildsycoca6 >/dev/null 2>&1 && kbuildsycoca6 --noincremental 2>/dev/null || true
    command -v kbuildsycoca5 >/dev/null 2>&1 && kbuildsycoca5 --noincremental 2>/dev/null || true

    echo ""
    echo -e "\e[32m✔ Diriangen Archiver instalado y asociado a .rar/.zip/.7z/.tar.*!\e[0m"
    echo "  GUI: ${BIN_DIR}/diriangen-gui"
    echo "  CLI: ${BIN_DIR}/diriangen-cli"

    if [[ ":$PATH:" != *":${BIN_DIR}:"* ]]; then
        echo ""
        echo -e "\e[33mAviso: ${BIN_DIR} no está en tu PATH actual.\e[0m"
        echo "Agregá esta línea a tu ~/.bashrc o ~/.zshrc:"
        echo "  export PATH=\"${BIN_DIR}:\$PATH\""
    fi
}

run_uninstall() {
    local SYSTEM="$1"
    local SUDO=""
    local BIN_DIR DATA_DIR

    if [[ "$SYSTEM" -eq 1 ]]; then
        BIN_DIR="/usr/local/bin"
        DATA_DIR="/usr/local/share"
        [[ $EUID -ne 0 ]] && SUDO="sudo"
    else
        BIN_DIR="${HOME}/.local/bin"
        DATA_DIR="${XDG_DATA_HOME:-${HOME}/.local/share}"
    fi

    local APP_DIR="${DATA_DIR}/applications"
    local ICON_SVG_DIR="${DATA_DIR}/icons/hicolor/scalable/apps"
    local ICON_PNG_DIR="${DATA_DIR}/icons/hicolor/256x256/apps"
    local MIME_ICON_DIR="${DATA_DIR}/icons/hicolor/scalable/mimetypes"
    local DOLPHIN6_DIR="${DATA_DIR}/kio/servicemenus"
    local DOLPHIN5_DIR="${DATA_DIR}/kservices5/ServiceMenus"

    echo -e "\e[33mDesinstalando Diriangen Archiver de ${BIN_DIR} y ${DATA_DIR}...\e[0m"
    $SUDO rm -f \
        "${BIN_DIR}/diriangen-gui" \
        "${BIN_DIR}/diriangen-cli" \
        "${APP_DIR}/diriangen-archiver.desktop" \
        "${ICON_SVG_DIR}/diriangen-archiver.svg" \
        "${ICON_PNG_DIR}/diriangen-archiver.png" \
        "${MIME_ICON_DIR}/package-x-generic.svg" \
        "${DOLPHIN6_DIR}/diriangen-archiver-servicemenu.desktop" \
        "${DOLPHIN5_DIR}/diriangen-archiver-servicemenu.desktop"

    for mime in "${ARCHIVE_MIMES[@]}"; do
        $SUDO rm -f "${MIME_ICON_DIR}/${mime//\//-}.svg"
    done

    command -v update-desktop-database >/dev/null 2>&1 && $SUDO update-desktop-database "$APP_DIR" 2>/dev/null || true
    command -v gtk-update-icon-cache >/dev/null 2>&1 && $SUDO gtk-update-icon-cache -f -t "${DATA_DIR}/icons/hicolor" 2>/dev/null || true
    command -v kbuildsycoca6 >/dev/null 2>&1 && kbuildsycoca6 --noincremental 2>/dev/null || true
    command -v kbuildsycoca5 >/dev/null 2>&1 && kbuildsycoca5 --noincremental 2>/dev/null || true
    echo -e "\e[32m✔ Desinstalación completada.\e[0m"
}

case "$ACTION" in
    install-user)       run_install 0 0 ;;
    build-install-user) run_install 0 1 ;;
    install-system)     run_install 1 0 ;;
    uninstall-user)     run_uninstall 0 ;;
    uninstall-system)   run_uninstall 1 ;;
esac
