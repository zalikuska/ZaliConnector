#!/bin/bash
# Сборка macOS-бинарников локально (в CI macOS не собираем) и загрузка в релиз GitHub.
#
#   git tag v0.1.4 && git push --tags     # CI соберёт Linux и Windows
#   deploy/release-macos.sh v0.1.4        # собрать macOS здесь и добавить в тот же релиз
#   deploy/deploy.sh v0.1.4               # выложить всё на сервер
set -euo pipefail

VERSION="${1:?укажите версию, например v0.1.4}"
REPO="${REPO:-zalikuska/ZaliConnector}"
cd "$(dirname "$0")/.."

# собираем ровно тот код, что в теге
if [ "$(git describe --tags --exact-match 2>/dev/null || true)" != "$VERSION" ]; then
  echo "HEAD не совпадает с тегом $VERSION: сделайте 'git checkout $VERSION' (или сначала закоммитьте и поставьте тег)" >&2
  exit 1
fi
gh release view "$VERSION" --repo "$REPO" >/dev/null 2>&1 || { echo "релиза $VERSION ещё нет: дождитесь сборки CI" >&2; exit 1; }

out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT
for T in aarch64-apple-darwin x86_64-apple-darwin; do
  echo "→ сборка $T"
  rustup target add "$T" >/dev/null 2>&1 || true
  cargo build --release --locked --target "$T"
  name="zc-$T"
  tar -czf "$out/$name.tar.gz" -C "target/$T/release" zc
  ( cd "$out" && shasum -a 256 "$name.tar.gz" > "$name.tar.gz.sha256" )
done
gh release upload "$VERSION" "$out"/* --repo "$REPO" --clobber
echo "✓ macOS-архивы добавлены в релиз $VERSION"
