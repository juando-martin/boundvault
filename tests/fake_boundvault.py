# SPDX-License-Identifier: GPL-3.0-or-later
"""Stand-in for `boundvault`: answers from FAKE/world.json, notes its arguments."""
import json, os, signal, sys, time
top = os.environ["FAKE"]; args = sys.argv[1:]
with open(f"{top}/log", "a") as f: f.write(" ".join(args) + "\n")
world = json.load(open(f"{top}/world.json"))
def out(x, status=0): print(json.dumps(x)); sys.exit(status)
key = " ".join(a for a in args if a not in ("--json",))
if "--watch" in args:
    parent = os.getppid(); print("{}", flush=True)
    while os.getppid() == parent: time.sleep(.5)        # a window that was killed leaves nothing running
    sys.exit()
if args[:2] == ["source", "show"]:
    name = args[args.index("--drive") + 1] if "--drive" in args else ""
    out(world["shown"].get(name) if name else world["source"])
if args[0] == "status": out(world["status"], int("result" in world["status"]))
if args[:2] == ["source", "apply"]:
    json.dump(json.load(sys.stdin), open(f"{top}/steps", "w")); time.sleep(0 if "--dry-run" in args else world.get("write", 0)); out(world["apply"])
if args[0] == "seal" and "--dry-run" in args:
    a = world["preview"]["*"]; out(a, int(a["result"] != "ok"))
if args[0] == "seal":
    stop = []; signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
    places = [a for a in args[1:] if a.startswith("/")]
    say = lambda s, m: print(json.dumps({"step": s, "mountpoint": m}), file=sys.stderr, flush=True)
    say("passphrase", places[0])
    for _ in range(int(world.get("wait", 5))):
        time.sleep(.1)
        if stop: out({"result": "cancelled", "error": "cancelled"}, 1)
    each = []
    for m in places:
        say("writing", m); time.sleep(world.get("write", .3)); say("reading-back", m); time.sleep(.1); say("done", m)
        each.append({"result": "ok", "mountpoint": m, "drive": {"name": m.rsplit("/")[-1].lower()}, "sequence": 5})
    if world.get("seal_fails"): out({"result": "no-passphrase", "error": "the passphrase was wrong"}, 9)
    out(each[0] if len(places) == 1 else {"result": "ok", "drives": each})
a = world.get("other", {}).get(args[0], {"result": "ok"}); out(a, 0 if a["result"] == "ok" else 1)
