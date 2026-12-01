#!/bin/bash
# Выкладка ZaliConnector на сервер: бинарники релиза GitHub + install.sh + страница.
#
#   deploy/deploy.sh [версия]         # версия по умолчанию — последний релиз; сервер: ssh-алиас zm
#   SERVER=zm WEBROOT=/var/www/zc deploy/deploy.sh v0.1.1
#   SSH_OPTS="-o BindAddress=$(ipconfig getifaddr en0)" deploy/deploy.sh   # если VPN уводит ssh не туда
#
# На сервере раскладывает так:
#   $WEBROOT/install.sh, install.ps1, index.html
#   $WEBROOT/<версия>/zc-<target>.tar.gz|.zip (+ .sha256)
#   $WEBROOT/latest/…                  (копия последней версии)
set -euo pipefail

SERVER="${SERVER:-zm}"
WEBROOT="${WEBROOT:-/var/www/zc}"
SSH_OPTS="${SSH_OPTS:-}"
SSH="ssh $SSH_OPTS"
REPO="${REPO:-zalikuska/ZaliConnector}"
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"

VERSION="${1:-$(gh release view --repo "$REPO" --json tagName --jq .tagName)}"
echo "→ версия $VERSION, сервер $SERVER:$WEBROOT"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/$VERSION"

gh release download "$VERSION" --repo "$REPO" --dir "$tmp/$VERSION" --pattern 'zc-*'
n=$(ls "$tmp/$VERSION"/*.tar.gz "$tmp/$VERSION"/*.zip | wc -l | tr -d ' ')
[ "$n" -eq 5 ] || { echo "ожидалось 5 архивов (4 tar.gz + zip), скачано $n" >&2; exit 1; }

# сверяем суммы до загрузки
( cd "$tmp/$VERSION" && for f in *.tar.gz *.zip; do
    want="$(cut -d' ' -f1 "$f.sha256")"; got="$(shasum -a 256 "$f" | cut -d' ' -f1)"
    [ "$want" = "$got" ] || { echo "битая сумма: $f" >&2; exit 1; }
  done )
echo "✓ суммы сошлись"

cp "$ROOT/install.sh" "$ROOT/install.ps1" "$HERE/index.html" "$tmp/"

$SSH "$SERVER" "mkdir -p '$WEBROOT/$VERSION' '$WEBROOT/latest'"
rsync -a -e "$SSH" "$tmp/$VERSION/" "$SERVER:$WEBROOT/$VERSION/"
rsync -a -e "$SSH" --delete "$tmp/$VERSION/" "$SERVER:$WEBROOT/latest/"
rsync -a -e "$SSH" "$tmp/install.sh" "$tmp/install.ps1" "$tmp/index.html" "$SERVER:$WEBROOT/"
$SSH "$SERVER" "chown -R root:root '$WEBROOT' && chmod -R a+rX '$WEBROOT'"
echo "✓ выложено. Проверка: curl -fsSL https://zc.zalikus.org/install.sh | sh"
