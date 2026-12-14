#!/bin/sh
# Установка ZaliConnector (zc) одной строкой, без компиляции: скачивает готовый бинарник.
#
#   curl -fsSL https://zc.zalikus.org/install.sh | sh
#
# Переменные:
#   ZC_REPO         owner/repo: качать с GitHub Releases вместо zc.zalikus.org (например zalikuska/ZaliConnector)
#   ZC_BASE_URL     любой каталог с zc-<target>.tar.gz (свой хостинг, зеркало)
#   ZC_VERSION      версия, например v0.1.1 (по умолчанию — последняя)
#   ZC_RELAY_TOKEN  токен релея: сохранится в ~/.config/zc/config (тогда флаги не нужны)
#   ZC_INSTALL_DIR  куда ставить (по умолчанию ~/.local/bin, для root — /usr/local/bin)
set -eu

REPO="${ZC_REPO:-}"

say() { printf '%s\n' "$*"; }
die() { printf 'zc install: %s\n' "$*" >&2; exit 1; }


case "$(uname -s)" in
  Darwin) os="apple-darwin" ;;
  Linux)  os="unknown-linux-musl" ;;
  *) die "неподдерживаемая ОС: $(uname -s)" ;;
esac
case "$(uname -m)" in
  arm64|aarch64) arch="aarch64" ;;
  x86_64|amd64)  arch="x86_64" ;;
  *) die "неподдерживаемая архитектура: $(uname -m)" ;;
esac
target="$arch-$os"

if [ -n "${ZC_BASE_URL:-}" ]; then
  base="$ZC_BASE_URL"
elif [ -n "$REPO" ]; then
  if [ -n "${ZC_VERSION:-}" ]; then
    base="https://github.com/$REPO/releases/download/$ZC_VERSION"
  else
    base="https://github.com/$REPO/releases/latest/download"
  fi
else
  base="https://zc.zalikus.org/${ZC_VERSION:-latest}"
fi

if [ -n "${ZC_INSTALL_DIR:-}" ]; then
  dir="$ZC_INSTALL_DIR"
elif [ "$(id -u)" = 0 ]; then
  dir="/usr/local/bin"
else
  dir="$HOME/.local/bin"
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT INT TERM

say "→ ZaliConnector: скачиваю zc-$target"
if command -v curl >/dev/null 2>&1; then
  fetch() { curl -fsSL "$1" -o "$2"; }
elif command -v wget >/dev/null 2>&1; then
  fetch() { wget -qO "$2" "$1"; }
else
  die "нужен curl или wget"
fi

fetch "$base/zc-$target.tar.gz" "$tmp/zc.tar.gz" || die "не удалось скачать $base/zc-$target.tar.gz"

# проверка контрольной суммы, если есть чем и есть с чем сверять
if fetch "$base/zc-$target.tar.gz.sha256" "$tmp/zc.sha256" 2>/dev/null; then
  want="$(cut -d' ' -f1 "$tmp/zc.sha256")"
  if command -v sha256sum >/dev/null 2>&1; then got="$(sha256sum "$tmp/zc.tar.gz" | cut -d' ' -f1)"
  elif command -v shasum  >/dev/null 2>&1; then got="$(shasum -a 256 "$tmp/zc.tar.gz" | cut -d' ' -f1)"
  else got="$want"; fi
  [ "$want" = "$got" ] || die "контрольная сумма не совпала"
fi

tar -xzf "$tmp/zc.tar.gz" -C "$tmp"
mkdir -p "$dir"
install -m 755 "$tmp/zc" "$dir/zc"

say "✓ установлено: $dir/zc ($("$dir/zc" --version))"
if [ -n "${ZC_RELAY_TOKEN:-}" ]; then
  "$dir/zc" config --token "$ZC_RELAY_TOKEN" >/dev/null && say "✓ токен релея сохранён"
fi
if [ -n "${ZC_SSH_KEY:-}" ]; then
  "$dir/zc" authorize "$ZC_SSH_KEY" && say "✓ ssh-ключ добавлен в authorized_keys" || say "! ssh-ключ не добавлен"
fi
# если фоновый сервис уже установлен — перезапускаем его на новой версии (иначе работает старый бинарник)
if "$dir/zc" service restart >/dev/null 2>&1; then say "✓ фоновый сервис перезапущен на новой версии"; fi
case ":$PATH:" in
  *":$dir:"*) ;;
  *) say "! $dir нет в PATH. Добавьте в ~/.zshrc или ~/.bashrc:"
     say "    export PATH=\"$dir:\$PATH\"" ;;
esac
say "Дальше: zc host   — на машине, к которой подключаются; zc connect / zc ssh — с клиента."
