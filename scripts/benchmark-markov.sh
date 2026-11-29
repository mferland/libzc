#!/bin/sh

set -eu

usage() {
	cat <<'EOF'
Usage: benchmark-markov.sh [-h|--help]

Run a fixed-length Markov attack with 1, 2, 4, and auto-selected workers.
The training corpus ranks 'z' last as a starting byte, making the seven-byte
password a stable late-candidate workload.

Environment:
  YAZC=PATH          yazc executable (default: src/yazc)
  RUNS=N             repetitions for each worker count (default: 1)
EOF
}

case "${1:-}" in
	'') ;;
	-h|--help)
		usage
		exit 0
		;;
	*)
		echo "unknown option: $1" >&2
		usage >&2
		exit 2
		;;
esac

ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
YAZC=${YAZC:-$ROOT/src/yazc}
RUNS=${RUNS:-1}
CORPUS=$ROOT/data/markov-benchmark.txt
ARCHIVE=$ROOT/data/bruteforce-7char.zip

case "$RUNS" in
	''|*[!0-9]*) echo "RUNS must be a positive integer" >&2; exit 2 ;;
esac
if [ "$RUNS" -lt 1 ]; then
	echo "RUNS must be a positive integer" >&2
	exit 2
fi

for input in "$YAZC" "$CORPUS" "$ARCHIVE"; do
	if [ ! -e "$input" ]; then
		echo "required input not found: $input" >&2
		exit 1
	fi
done

tmpdir=$(mktemp -d "${TMPDIR:-/tmp}/yazc-markov-benchmark.XXXXXX")
trap 'rm -rf "$tmpdir"' EXIT HUP INT TERM

run_workload() {
	threads=$1
	samples=$tmpdir/$threads.samples
	: > "$samples"

	printf 'workers: %s\n' "$threads"
	i=1
	while [ "$i" -le "$RUNS" ]; do
		if ! "$YAZC" dictionary --markov -S -d "$CORPUS" \
			--markov-threshold 26 --min-length 7 --length 7 \
			--threads "$threads" "$ARCHIVE" \
			>"$tmpdir/$threads.$i.out" \
			2>"$tmpdir/$threads.$i.err"; then
			echo "  run $i failed:" >&2
			cat "$tmpdir/$threads.$i.err" >&2
			cat "$tmpdir/$threads.$i.out" >&2
			exit 1
		fi

		if ! grep -q '^Password is: zzzzzzz$' \
			"$tmpdir/$threads.$i.out"; then
			echo "  run $i returned an unexpected password" >&2
			exit 1
		fi

		awk '
			/^Attack runtime:/ { runtime = $3 }
			/^Estimated passwords tested:/ { candidates = $4 }
			END {
				if (!runtime || !candidates) exit 1
				print runtime, candidates
			}' "$tmpdir/$threads.$i.out" >> "$samples"
		i=$((i + 1))
	done

	awk -v runs="$RUNS" '
		BEGIN { min = -1; max = 0; runtime = 0; candidates = 0 }
		{
			if (min < 0 || $1 < min) min = $1
			if ($1 > max) max = $1
			runtime += $1
			candidates += $2
		}
		END {
			average = runtime / runs
			printf "  runs: %d, min: %.6f secs, max: %.6f secs, average: %.6f secs\n",
			       runs, min, max, average
			printf "  average candidates: %.0f, average rate: %.3f million/sec\n",
			       candidates / runs, candidates / runtime / 1000000
		}' "$samples"
}

echo "yazc Markov attack performance report"
echo "Executable: $YAZC"
echo "Runs: $RUNS"
echo "Corpus: $CORPUS"
echo "Archive: $ARCHIVE"
echo

for threads in 1 2 4 auto; do
	run_workload "$threads"
	echo
done
