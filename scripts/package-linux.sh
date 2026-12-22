#!/usr/bin/env bash
# Run from the workspace root after the locked release build.
set -euo pipefail
export LC_ALL=C
out=${1:?provide a new output directory}
mkdir "$out"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
platform=x86_64-unknown-linux-gnu
cargo metadata --offline --locked --format-version 1 --filter-platform "$platform" > "$work/meta.json"
version=$(jq -er '.packages[] | select(.name == "rscapy-cli" and .source == null) | .version' "$work/meta.json")
[[ $(target/release/rscapy --version) == "RScapy $version" ]]
name="rscapy-$version-$platform"
app="$work/$name"
install -Dm755 target/release/rscapy "$app/bin/rscapy"
cp LICENSE-MIT LICENSE-APACHE docs/SECURITY.md docs/development/RELEASE_SCOPE.md "$app/"

# Use the actual CLI graph, not the full workspace or test dependencies.
cargo tree --offline --locked --target "$platform" -p rscapy-cli -e normal,build --prefix none --no-dedupe |
    awk '$2 ~ /^v/ {print $1 "-" substr($2,2)}' | sort -u > "$work/ids"
jq -er --rawfile ids "$work/ids" '
    (.packages | map({key: (.name + "-" + .version), value: .}) | from_entries) as $packages |
    $ids | split("\n")[] | select(length > 0) | . as $id |
    ($packages[$id] // error("missing dependency: " + $id)) | select(.source != null) |
    [$id, (.license // error("no license: " + $id)), .manifest_path, (.repository // "")] | @tsv
' "$work/meta.json" > "$work/packages"
shopt -s nullglob nocaseglob
while IFS=$'\t' read -r id license manifest repo; do
    src=${manifest%/*}
    dest="$app/notices/$id"
    mkdir -p "$dest"
    if [[ $id == rhai_codegen-3.3.0 ]]; then
        src=scripts/licenses/rhai_codegen-3.3.0
    fi
    files=()
    for file in "$src"/{LICENSE,LICENCE,COPYING,COPYRIGHT,NOTICE}*; do
        [[ -f $file && -s $file && ! -L $file ]] || continue
        cp "$file" "$dest/"
        files+=("${file##*/}")
    done
    if (( ${#files[@]} == 0 )); then
        echo "No notice files for $id" >&2
        exit 1
    fi
    list=$(printf '%s\n' "${files[@]}" | sort | paste -sd, -)
    printf '%s\t%s\t%s\t%s\n' "$id" "$license" "$repo" "$list" >> "$app/DEPENDENCIES.tsv"
    if [[ $id == smartstring-1.0.1 ]]; then
        archive="${src/\/registry\/src\//\/registry\/cache\/}.crate"
        echo "3fb72c633efbaa2dd666986505016c32c3044395ceaf881518399d2f4127ee29  $archive" | sha256sum --check --status
        cp "$archive" "$dest/"
    fi
done < "$work/packages"
test -s "$app/notices/smartstring-1.0.1/smartstring-1.0.1.crate"
cat > "$app/NOTICE.txt" <<'EOF'
The unmodified MPL-2.0 smartstring source is included in notices/smartstring-1.0.1/smartstring-1.0.1.crate (tar.gz).
The rhai_codegen 3.3.0 macro crate omits standalone license files. Its upstream license texts are from https://github.com/rhaiscript/rhai/tree/aaf90906bfa7eae090fc236b8572a67528cab3ed (the crate metadata marks its checkout as dirty). No source identity claim is made.
EOF
tar --sort=name --mtime=@0 --owner=0 --group=0 -czf "$out/$name.tar.gz" -C "$work" "$name"
