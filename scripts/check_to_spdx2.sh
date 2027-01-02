#!/bin/sh
# Rows R5 to R15 of docs/development/p1/e4-contract.md, one line per row. The script stops at
# the first failure and prints the output of the failing command. Set
# CARGO_FLAGS=--offline to build without the network.
set -eu
cd "$(dirname "$0")/.."

context=spec-sources/spdx-context.jsonld
samples=tests/convert/samples.tsv
work=target/to-spdx2
log=$work/last.txt
expected_inputs=15
expected_examples=9
expected_samples=7

rm -rf "$work"
mkdir -p "$work/again" "$work/relabelled" "$work/relabelled-inputs"

run() {
	if ! "$@" </dev/null >"$log" 2>&1; then
		cat "$log" >&2
		echo "failed: $*" >&2
		exit 1
	fi
}

expect_in_log() {
	if ! grep -q "$1" "$log"; then
		cat "$log" >&2
		echo "the output above does not hold '$1'" >&2
		exit 1
	fi
}

run scripts/check_convert.sh
echo "R5 ok $(grep -c ' ok' "$log") checks of check_convert.sh"

bomsmith=${BOMSMITH:-$PWD/target/release/bomsmith}

count=$(wc -l <"$samples")
if [ "$count" -ne "$expected_samples" ]; then
	echo "expected $expected_samples samples, $samples lists $count" >&2
	exit 1
fi
examples=$(ls examples/*/output.spdx3.json | wc -l)
if [ "$examples" -ne "$expected_examples" ]; then
	echo "expected $expected_examples examples, examples/ holds $examples" >&2
	exit 1
fi

{
	cut -f1 "$samples"
	printf 'lossy\nfull\n'
} | while read -r name; do
	printf '%s\texamples/%s/output.spdx3.json\n' "$name" "$name"
done >"$work/inputs.tsv"
{
	printf 'rich\ttests/convert/rich.spdx3.json\n'
	printf 'b25-untyped-end\ttests/regression/files/b25-untyped-end.spdx3.json\n'
	printf 'expanded-licensing\ttests/regression/files/tests-data/expanded-licensing.spdx3.json\n'
	printf 'bomsmith-fmt-spdx3-small\ttests/regression/files/bomsmith-fmt-spdx3/small.spdx3.json\n'
	printf 'yocto-spdx3-image\ttests/regression/files/tests-data/yocto-spdx3/image.spdx.json\n'
	printf 'bomsmith-check-complete\ttests/regression/files/bomsmith-check/complete.spdx3.json\n'
} >>"$work/inputs.tsv"

back() {
	"$bomsmith" convert spdx3 "$context" "$2" "$3/$1.spdx.json" "$3/$1.report.json" --tv "$3/$1.spdx" --verify
}

converted=0
waived=0
tv_ok=0
while IFS='	' read -r name input; do
	run back "$name" "$input" "$work"
	if grep -q 'tvOk=true' "$log"; then tv_ok=$((tv_ok + 1)); fi
	if cut -f1 "$samples" | grep -qx "$name"; then expect_in_log 'tvOk=true'; fi
	run python3 scripts/check_spdx2_schema.py "$work/$name.spdx.json" --report "$work/$name.report.json"
	waived=$((waived + $(sed -n 's/^violations=0	waived=//p' "$log")))
	converted=$((converted + 1))
done <"$work/inputs.tsv"
if [ "$converted" -ne "$expected_inputs" ]; then
	echo "expected $expected_inputs inputs, converted $converted" >&2
	exit 1
fi
echo "R6 ok $converted conversions"
echo "R9 ok $converted outputs with 0 violations, $waived waived results"
if grep -l 'spdx3-to-spdx2/invalid-output' "$work"/*.report.json >&2; then
	echo "a report holds spdx3-to-spdx2/invalid-output" >&2
	exit 1
fi
echo "R10 ok $converted written documents read back, $tv_ok with tvOk=true ($expected_samples samples), no invalid-output loss"

roundtrips=0
for input in examples/*/input.spdx.json; do
	name=$(basename "$(dirname "$input")")
	run "$bomsmith" convert json "$context" "$input" "$work/r7.json" "$work/r7.report" --loss-list "$work/r7.losses"
	run "$bomsmith" restore "$context" "$work/r7.json" "$work/r7.losses" "$work/r7.restored" "$work/r7.report"
	run python3 scripts/check_to_spdx2.py declared "$input" "$work/r7.losses" "$work/r7.restored" "examples/$name/roundtrip.report.json"
	roundtrips=$((roundtrips + 1))
done
[ "$roundtrips" -eq "$expected_examples" ]
echo "R7 ok $roundtrips round trips"

run python3 scripts/expected_results.py
echo "R8 ok $(tail -n 1 "$log")"

rich=$work/rich
run python3 scripts/check_to_spdx2.py losses "$rich.report.json" tests/convert/rich.losses.tsv
run python3 scripts/check_to_spdx2.py synthesized "$rich.report.json" tests/convert/rich.synthesized.tsv
run python3 scripts/check_to_spdx2.py document "$rich.spdx.json" tests/convert/rich.expect.spdx.json
run python3 scripts/check_to_spdx2.py losses examples/lossy/roundtrip.report.json tests/convert/lossy.roundtrip.losses.tsv
run "$bomsmith" rules-to-spdx2
cp "$log" "$work/rules-to-spdx2.tsv"
run python3 scripts/check_to_spdx2.py patterns "$work/rules-to-spdx2.tsv" tests/convert/rich.losses.tsv tests/convert/lossy.roundtrip.losses.tsv
echo "R11 ok the losses, the synthesized fields, and the document of the rich fixture, and the losses of lossy, $(cat "$log")"

run python3 scripts/check_to_spdx2.py markers tests/convert/rich.spdx3.json "$rich.spdx.json" "$rich.report.json"
echo "R12 ok $(grep '^markers=' "$log")"

same_bytes() {
	for ext in spdx.json report.json spdx; do
		if ! cmp -s "$work/$1.$ext" "$2/$1.$ext"; then
			echo "$1.$ext differs between the first run and $3" >&2
			cmp "$work/$1.$ext" "$2/$1.$ext" >&2 || true
			exit 1
		fi
	done
}

while IFS='	' read -r name input; do
	run back "$name" "$input" "$work/again"
	same_bytes "$name" "$work/again" "the second run"
	copy=$work/relabelled-inputs/$name.spdx3.json
	run python3 scripts/check_to_spdx2.py relabel "$input" "$copy"
	run back "$name" "$copy" "$work/relabelled"
	same_bytes "$name" "$work/relabelled" "the run on the relabelled and reversed copy of $input"
done <"$work/inputs.tsv"
run python3 scripts/check_to_spdx2.py checksums "$rich.spdx.json"
two_checksums=$(cut -f1 "$log")
echo "R14 ok two runs and one run on relabelled copies of $converted inputs give the same bytes, the rich fixture has $two_checksums"

run python3 scripts/check_conversion_rules.py
if [ -n "$(git status --porcelain examples)" ]; then
	git status --porcelain examples >&2
	echo "examples/ differs from the committed files; run scripts/gen_examples.sh and commit" >&2
	exit 1
fi
echo "R15 ok the generated tables match the code, and examples/ matches the committed files"

run python3 scripts/test_check_to_spdx2.py
run python3 scripts/test_check_spdx2_schema.py
run python3 scripts/test_round_trip.py
run python3 scripts/test_repeat_purl.py
run python3 scripts/test_assume_library.py
run python3 scripts/test_convert_to_spdx2.py
run python3 scripts/test_loss_list.py
run python3 scripts/test_loss_list_spec.py
run python3 scripts/test_spdx3_reader.py
run python3 scripts/test_check.py
run python3 scripts/test_diff.py
run python3 scripts/test_drift.py
run python3 scripts/test_merge.py
run python3 scripts/test_slice.py
run python3 scripts/test_notice.py
run python3 scripts/test_sign.py
run python3 scripts/test_vex.py
run python3 scripts/test_usage.py
run python3 scripts/test_command_examples.py
run python3 scripts/test_validate.py
run python3 scripts/test_limits.py
run python3 scripts/test_cdx_json.py
run python3 scripts/test_cdx_tables.py
run python3 scripts/test_convert_cdx.py
run python3 scripts/test_convert_to_cdx.py
run python3 scripts/test_large_sbom.py
run python3 scripts/test_model_json.py
echo "tests ok: test_check_to_spdx2.py, test_check_spdx2_schema.py, test_round_trip.py, test_repeat_purl.py, test_assume_library.py, test_convert_to_spdx2.py, test_loss_list.py, test_loss_list_spec.py, test_spdx3_reader.py, test_limits.py, test_check.py, test_diff.py, test_drift.py, test_merge.py, test_slice.py, test_notice.py, test_sign.py, test_vex.py, test_usage.py, test_command_examples.py, test_validate.py, test_cdx_json.py, test_cdx_tables.py, test_convert_cdx.py, test_convert_to_cdx.py, test_large_sbom.py, test_model_json.py"
