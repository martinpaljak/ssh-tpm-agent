"""Summarise TPM commands in an strace -f -tt -T log.

Tracks which fds are /dev/tpm*, decodes the command code of each write(), and
charges to it the time of that write() and of the read() of its response.
Joins the "<unfinished ...>" and "<... resumed>" halves strace -f prints when
threads interleave. Commands less than GAP seconds apart form one burst.
"""
import ast
import collections
import re
import sys

GAP = 0.005
CC = {0x131: "CreatePrimary", 0x151: "PolicySecret", 0x157: "Load",
      0x15D: "Sign", 0x165: "FlushContext", 0x173: "ReadPublic",
      0x176: "StartAuthSession", 0x17A: "GetCapability", 0x17F: "PolicyPCR",
      0x189: "PolicyGetDigest"}

HEAD = re.compile(r'^(\d+) (\d+):(\d+):([\d.]+) (.*)$')
CALL = re.compile(r'^(\w+)\((\d+|AT_FDCWD)(?:, ("(?:[^"\\]|\\.)*"(?:\.\.\.)?))?.*\) += (-?\d+).*<([\d.]+)>$')
UNFINISHED = " <unfinished ...>"
RESUMED = re.compile(r'^<\.\.\. \w+ resumed>(.*)$')


def ts(h, m, s):
    return int(h) * 3600 + int(m) * 60 + float(s)


pending = {}  # pid -> (time, first half of the call)
calls = []    # (time, complete call text)
for line in open(sys.argv[1], encoding="utf-8", errors="replace"):
    m = HEAD.match(line.rstrip("\n"))
    if not m:
        continue
    pid, h, mi, s, rest = m.groups()
    t = ts(h, mi, s)
    if rest.endswith(UNFINISHED):
        pending[pid] = (t, rest.removesuffix(UNFINISHED))
    elif r := RESUMED.match(rest):
        if pid in pending:
            t0, first = pending.pop(pid)
            calls.append((t0, first + r.group(1)))
    else:
        calls.append((t, rest))
calls.sort(key=lambda c: c[0])

tpmfds, cmds = set(), []
for t, text in calls:
    m = CALL.match(text)
    if not m:
        continue
    call, fd, arg, ret, dur = m.groups()
    if call == "openat" and '"/dev/tpm' in text and int(ret) >= 0:
        tpmfds.add(int(ret))
    elif fd == "AT_FDCWD" or int(fd) not in tpmfds:
        continue
    elif call == "close":
        tpmfds.discard(int(fd))
    elif call == "write":
        raw = ast.literal_eval("b" + arg.removesuffix("..."))
        code = int.from_bytes(raw[6:10], "big")
        cmds.append([t, CC.get(code, hex(code)), float(dur)])
    elif call == "read" and cmds:
        cmds[-1][2] += float(dur)

bursts = []
for t, name, d in cmds:
    if not bursts or t - bursts[-1]["end"] >= GAP:
        bursts.append({"cmds": [], "tpm": 0.0, "end": t})
    b = bursts[-1]
    b["cmds"].append(name)
    b["tpm"] += d
    b["end"] = t + d

print(f"{len(cmds)} TPM commands, {sum(c[2] for c in cmds):.3f} s in TPM")
for name, n in collections.Counter(c[1] for c in cmds).most_common():
    tot = sum(c[2] for c in cmds if c[1] == name)
    print(f"  {name:16} {n:4}  avg {tot / n * 1000:7.1f} ms")
print(f"{len(bursts)} bursts (TPM ms, commands), identical ones merged:")
for (names, ms), n in collections.Counter(
        (" ".join(b["cmds"]), round(b["tpm"] * 1000, -1)) for b in bursts).items():
    print(f"  {n:3} x ~{ms:6.0f} ms  {names}")
