#!/bin/sh
# Checks C5 to C13 of docs/development/p1/e3-contract.md. Set CARGO_FLAGS=--offline to
# build without the network.
set -eu
cd "$(dirname "$0")/.."

context=spec-sources/spdx-context.jsonld
samples=tests/convert/samples.tsv
work=target/convert-check
expected_samples=7

[ -n "${BOMSMITH:-}" ] || cargo build -q --release ${CARGO_FLAGS:+"$CARGO_FLAGS"} -p bomsmith
bomsmith=${BOMSMITH:-$PWD/target/release/bomsmith}
validate() {
	cargo run -q ${CARGO_FLAGS:+"$CARGO_FLAGS"} -p xtask -- validate-spdx3 "$@"
}

rm -rf "$work"
mkdir -p "$work/again"

count=$(wc -l <"$samples")
if [ "$count" -ne "$expected_samples" ]; then
	echo "expected $expected_samples samples, $samples lists $count" >&2
	exit 1
fi

"$bomsmith" tables | cmp - tests/convert/tables.baseline.tsv
while IFS='	' read -r name input; do
	for form in json tv; do
		"$bomsmith" spdx2-convert json "$form" "$input" >"$work/$name.written"
		"$bomsmith" spdx2-convert "$form" "$form" "$work/$name.written" >"$work/$name.read"
		"$bomsmith" spdx2-convert "$form" "$form" "$work/$name.read" >"$work/$name.read-again"
		for text in read read-again; do
			awk '!(/^Relationship: .* CONTAINS / && seen[$0]++)' "$work/$name.$text" >"$work/$name.$text.once"
		done
		cmp "$work/$name.read.once" "$work/$name.read-again.once"
	done
done <"$samples"
echo "C5 ok: tables match the baseline, $expected_samples samples written as JSON and as tag-value read back"

convert() {
	"$bomsmith" convert "$1" "$context" "$2" "$3.json" "$3.report.json" --nt "$3.nt" --verify >/dev/null
}

converted=0
while IFS='	' read -r name input; do
	"$bomsmith" spdx2-convert json tv "$input" >"$work/$name.spdx"
	convert json "$input" "$work/$name"
	convert tv "$work/$name.spdx" "$work/$name-tv"
	convert json "$input" "$work/again/$name"
	convert tv "$work/$name.spdx" "$work/again/$name-tv"
	converted=$((converted + 2))
done <"$samples"
[ "$converted" -eq $((expected_samples * 2)) ]
echo "C6 ok: $converted conversions"
echo "C8 ok: $converted written documents read back as the converted triples"

convert json tests/convert/full.spdx.json "$work/full"
convert json tests/convert/lossy.spdx.json "$work/lossy"
convert tv tests/convert/lossy.spdx "$work/lossy-tv"
convert json tests/convert/nolicense.spdx.json "$work/nolicense"

set --
while IFS='	' read -r name _; do
	set -- "$@" "$work/$name.nt" "$work/$name-tv.nt"
done <"$samples"
validate "$@" "$work/full.nt" >"$work/validate.txt" || {
	grep '	violation	' "$work/validate.txt" >&2
	exit 1
}
summaries=$(grep -c '	violations=0	' "$work/validate.txt")
[ "$summaries" -eq $((expected_samples * 2 + 1)) ]
echo "C7 ok: $summaries outputs with 0 violations, $(grep -c '	waived	' "$work/validate.txt" || true) waived results"
validate "$work/lossy.nt" >"$work/validate-lossy.txt" || true
echo "C7 note: the malformed fixture gives $(grep -c '	violation	' "$work/validate-lossy.txt" || true) violations (not required to pass)"

python3 scripts/check_convert.py losses "$work/lossy.report.json" tests/convert/lossy.losses.tsv
python3 scripts/check_convert.py losses "$work/lossy-tv.report.json" tests/convert/lossy.spdx.losses.tsv
python3 scripts/check_convert.py losses "$work/nolicense.report.json" tests/convert/nolicense.losses.tsv
echo "C9 ok"

python3 scripts/check_convert.py expect tests/convert/full.spdx.json "$work/full.json" "$work/full.report.json" tests/convert/full.expect.tsv
for output in "$work"/*.json; do
	case $output in *.report.json) continue ;; esac
	python3 scripts/check_convert.py predict "$output" >/dev/null || {
		python3 scripts/check_convert.py predict "$output" >&2 || true
		exit 1
	}
done
echo "C10 ok"

while IFS='	' read -r name _; do
	for form in "$name" "$name-tv"; do
		for ext in json report.json nt; do
			cmp "$work/$form.$ext" "$work/again/$form.$ext"
		done
	done
	cmp "$work/$name.nt" "$work/$name-tv.nt"
done <"$samples"
echo "C12 ok: two runs give the same bytes, and JSON and tag-value inputs give the same triples"

python3 scripts/check_conversion_rules.py
scripts/gen_examples.sh
if [ -n "$(git status --porcelain examples)" ]; then
	git status --porcelain examples >&2
	echo "examples/ differs from the committed files; run scripts/gen_examples.sh and commit" >&2
	exit 1
fi
echo "C13 ok"
