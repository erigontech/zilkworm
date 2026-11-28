#!/usr/bin/env bash
# test-fixtures: download, verify, and extract pinned test fixture tarballs.
#
# For each entry KEY in the manifest, ensures:
#   CACHE_DIR/KEY.tar.gz   downloaded & sha256-verified against the manifest
#   CACHE_DIR/KEY/         extracted contents
#   CACHE_DIR/KEY/.sha256  sentinel file recording the verified sha256
#
# Re-running is a no-op when the sentinel already matches. Tarballs are kept
# alongside the extracted dirs so re-extraction (after `make clean` or a
# manual rm of CACHE_DIR/KEY/) doesn't re-download. The trade-off is roughly
# 2x local disk usage vs. extracted-only; CI caches only *.tar.gz to stay
# under cache budget and re-extracts on each run.
#
# Usage: tools/test-fixtures.sh [--download-only] [MANIFEST [CACHE_DIR [KEY...]]]
#   --download-only   download & sha256-verify the tarballs, skip extraction
#   MANIFEST defaults to test-fixtures.json
#   CACHE_DIR defaults to test-fixtures-cache
#   KEY...    optional manifest keys; default = all keys
set -euo pipefail

download_only=false
if [[ "${1:-}" == "--download-only" ]]; then
	download_only=true
	shift
fi

manifest="${1:-test-fixtures.json}"
cache="${2:-test-fixtures-cache}"
keys=("${@:3}")

for tool in python3 curl tar; do
	command -v "$tool" >/dev/null 2>&1 || { echo "test-fixtures: $tool not found in PATH" >&2; exit 1; }
done
if ! command -v sha256sum >/dev/null 2>&1 && ! command -v shasum >/dev/null 2>&1; then
	echo "test-fixtures: neither sha256sum nor shasum found in PATH" >&2
	exit 1
fi

sha256() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | awk '{print $1}'
	else
		shasum -a 256 "$1" | awk '{print $1}'
	fi
}

mkdir -p "$cache"

# Read & parse the manifest up-front so parse errors abort the script
# (process substitution would mask them under `set -e`). python3 instead of
# jq: the CI image guarantees python3.
if ! manifest_entries=$(python3 - "$manifest" "${keys[@]}" <<'PYEOF'
import json, sys
manifest, keys = sys.argv[1], sys.argv[2:]
entries = json.load(open(manifest))
for name in sorted(entries):
    if keys and name not in keys:
        continue
    e = entries[name]
    paths = e.get('paths', [])
    print(f"{name}\t{e['url']}\t{e['sha256']}\t{' '.join(paths)}")
PYEOF
); then
	echo "test-fixtures: failed to parse manifest $manifest" >&2
	exit 1
fi
if [[ -z "$manifest_entries" ]] && (( ${#keys[@]} > 0 )); then
	echo "test-fixtures: no manifest entries matched keys: ${keys[*]}" >&2
	exit 1
fi

# Clean up the in-progress iteration's tmp paths on any exit (including
# Ctrl-C / SIGTERM) so a leftover .tmp doesn't accumulate across runs.
# The :+ expansions keep the trap a no-op while the paths are still unset.
tar_path=""
out_dir=""
trap 'rm -f "${tar_path:+${tar_path}.tmp}" 2>/dev/null; rm -rf "${out_dir:+${out_dir}.tmp}" 2>/dev/null' EXIT

# Tarballs seen this run, by their verified sha256: two manifest keys that pin
# the same tarball (eest_stable and eest_engine share one) download it once and
# extract their own paths from the same file.
declare -A sha_to_tar=()

# ensure_tarball NAME URL WANT: download & verify $tar_path unless it already
# matches WANT (or another key of this run already verified the same bytes).
ensure_tarball() {
	if [[ -n "${sha_to_tar[$3]:-}" && -f "${sha_to_tar[$3]}" ]]; then
		tar_path="${sha_to_tar[$3]}"
		echo "$1: tarball shared with ${tar_path##*/} (sha256 ${3:0:12})"
		return 0
	fi
	if [[ -f "$tar_path" ]] && [[ "$(sha256 "$tar_path")" == "$3" ]]; then
		sha_to_tar[$3]="$tar_path"
		echo "$1: tarball cached (sha256 ${3:0:12})"
		return 0
	fi
	echo "$1: downloading from $2"
	# Ride out transient upstream 5xx (release CDN) with exponential backoff over a 5-min window.
	curl -fsSL --retry 10 --retry-all-errors --retry-delay 0 \
		--retry-max-time 300 --connect-timeout 30 \
		-o "$tar_path.tmp" "$2"
	local got
	got=$(sha256 "$tar_path.tmp")
	if [[ "$got" != "$3" ]]; then
		rm -f "$tar_path.tmp"
		echo "test-fixtures: $1: sha256 mismatch — want $3 got $got" >&2
		exit 1
	fi
	mv "$tar_path.tmp" "$tar_path"
	sha_to_tar[$3]="$tar_path"
}

while IFS=$'\t' read -r name url want paths_str; do
	tar_path="$cache/${name}.tar.gz"
	out_dir="$cache/${name}"
	sentinel="$out_dir/.sha256"

	if [[ "$download_only" == true ]]; then
		ensure_tarball "$name" "$url" "$want"
		continue
	fi

	if [[ -f "$sentinel" ]] && [[ "$(cat "$sentinel")" == "$want" ]]; then
		echo "$name: cached (sha256 ${want:0:12})"
		# Still a candidate for a later key to share the tarball with.
		if [[ -f "$tar_path" ]] && [[ "$(sha256 "$tar_path")" == "$want" ]]; then
			sha_to_tar[$want]="$tar_path"
		fi
		continue
	fi

	ensure_tarball "$name" "$url" "$want"

	echo "$name: extracting"
	rm -rf "$out_dir.tmp" "$out_dir"
	mkdir -p "$out_dir.tmp"
	# Optional per-entry `paths` allowlist restricts extraction to just those
	# tar members (e.g. only fixtures/blockchain_tests instead of the whole
	# archive), sparing disk. An empty allowlist extracts everything, so
	# entries without `paths` keep their original behavior.
	read -r -a paths_arr <<< "$paths_str"
	if (( ${#paths_arr[@]} )); then
		tar --no-same-owner --no-same-permissions -xzf "$tar_path" -C "$out_dir.tmp" "${paths_arr[@]}"
	else
		tar --no-same-owner --no-same-permissions -xzf "$tar_path" -C "$out_dir.tmp"
	fi
	echo "$want" > "$out_dir.tmp/.sha256"
	mv "$out_dir.tmp" "$out_dir"
	echo "$name: ok"
done <<< "$manifest_entries"
