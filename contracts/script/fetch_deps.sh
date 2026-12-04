#!/usr/bin/env bash
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
lib="$here/lib"
mkdir -p "$lib"
while IFS=$'\t' read -r path url sha licence; do
  case "$path" in ''|\#*) continue ;; esac
  if [ "$path" = "@zisk_ref" ]; then zisk_ref="$url"; continue; fi
  url="${url//\{zisk_ref\}/${zisk_ref:-}}"
  case "$path" in /*|*..*) echo "FATAL: unsafe path in lock: $path" >&2; exit 1 ;; esac
  dest="$lib/$path"
  if [ -f "$dest" ] && [ "$(sha256sum "$dest" | cut -d' ' -f1)" = "$sha" ]; then
    echo "ok      $path"
  else
    mkdir -p "$(dirname "$dest")"
    curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --retry 3 -o "$dest.part" "$url"
    got="$(sha256sum "$dest.part" | cut -d' ' -f1)"
    if [ "$got" != "$sha" ]; then
      rm -f "$dest.part"
      echo "FATAL: sha256 mismatch for $path: expected $sha got $got" >&2
      exit 1
    fi
    mv "$dest.part" "$dest"
    echo "fetched $path ($licence)"
    case "$path" in *.tar.gz) rm -rf "$lib/${path%.tar.gz}" ;; esac
  fi
  case "$path" in
    *.tar.gz)
      d="$lib/${path%.tar.gz}"
      if [ ! -f "$d/src/Test.sol" ]; then
        tmp="$(mktemp -d "$lib/.extract.XXXXXX")"
        tar -xzf "$dest" -C "$tmp" --strip-components=1
        rm -rf "$d"
        mv "$tmp" "$d"
        echo "extract $path"
      fi ;;
  esac
done < "${DEPS_LOCK:-$here/deps.lock}"
