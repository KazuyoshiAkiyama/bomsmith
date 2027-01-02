#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

[ -n "${BOMSMITH:-}" ] || cargo build -q --release ${CARGO_FLAGS:+"$CARGO_FLAGS"} -p bomsmith
bomsmith=${BOMSMITH:-$PWD/target/release/bomsmith}
export SOURCE_DATE_EPOCH=1767225600
context=spec-sources/spdx-context.jsonld
out=examples

rm -rf "$out"
mkdir -p "$out"

{
	cat tests/convert/samples.tsv
	printf 'lossy\ttests/convert/lossy.spdx.json\n'
	printf 'full\ttests/convert/full.spdx.json\n'
} >"$out/.index"

while IFS='	' read -r name input; do
	mkdir -p "$out/$name"
	cp "$input" "$out/$name/input.spdx.json"
	"$bomsmith" convert json "$context" "$input" \
		"$out/$name/output.spdx3.json" "$out/$name/report.json" --verify >/dev/null
	"$bomsmith" convert spdx3 "$context" "$out/$name/output.spdx3.json" \
		"$out/$name/roundtrip.spdx.json" "$out/$name/roundtrip.report.json" --keep-dependency-scope --verify >/dev/null
done <"$out/.index"

python3 scripts/examples_readme.py "$out/.index"
rm "$out/.index"
python3 scripts/conversion_examples.py "$out/conversions"
python3 scripts/command_examples.py "$out/commands"
