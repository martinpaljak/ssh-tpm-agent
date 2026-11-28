#!/bin/bash
# Usage: bench.sh before|after [agent flags...]
# Runs one agent build under strace on a private socket, makes N signatures.
set -euo pipefail

readonly S=${BENCH_DIR:?set BENCH_DIR to a directory with bin/agent-NAME and keys/id_ecdsa}
readonly N=20

case "${1:-}" in
	before|after|winner|combined|faster|safe|danger) readonly NAME=$1 ;;
	*) echo "usage: $0 before|after [flags]" >&2; exit 2 ;;
esac
shift

readonly AGENT=$S/bin/agent-$NAME
readonly OUT=$S/out/$NAME
readonly SOCK=$OUT/agent.sock
readonly PUB=$S/keys/id_ecdsa.pub
readonly MSG=$OUT/msg

[[ -x $AGENT && -f $PUB ]] || { echo "missing $AGENT or $PUB" >&2; exit 1; }
[[ ! -e $OUT ]] || { echo "$OUT exists, remove it first" >&2; exit 1; }
mkdir -p "$OUT"
echo data > "$MSG"

strace -f -tt -T -e trace=openat,read,write,close -o "$OUT/strace" \
	"$AGENT" -l "$SOCK" --key-dir "$S/keys" "$@" >"$OUT/agent.log" 2>&1 &
readonly PID=$!
# strace does not forward SIGTERM to the program it started: signal the agent,
# the only child of this strace, and strace exits with it.
cleanup() {
	local child
	child=$(pgrep -P "$PID" -x "agent-$NAME" || true)
	[[ -n $child ]] && kill "$child"
	wait "$PID" 2>/dev/null || true
}
trap cleanup EXIT

for _ in $(seq 50); do [[ -S $SOCK ]] && break; sleep 0.1; done
[[ -S $SOCK ]] || { echo "agent socket did not appear" >&2; cat "$OUT/agent.log" >&2; exit 1; }

export SSH_AUTH_SOCK=$SOCK
ssh-add -L | grep -qF "$(cut -d' ' -f2 "$PUB")" || { echo "test key not listed by agent" >&2; exit 1; }

for i in $(seq "$N"); do
	t0=$(date +%s%N)
	ssh-keygen -Y sign -n file -f "$PUB" "$MSG" >/dev/null 2>"$OUT/sign.err" </dev/null
	t1=$(date +%s%N)
	mv "$MSG.sig" "$OUT/sig.$i"
	echo $(( (t1 - t0) / 1000000 )) >> "$OUT/times_ms"
done
echo "$NAME: $N signatures done"
