"""A stand-in for `adb` that answers from a dict of canned outputs.

The scenario file (JSON) maps a shell command (or a prefix ending in '*') to its
output, so tests exercise the real parsing code without a phone.
"""
import json
import os
import shutil
import sys


def main():
    scen = json.load(open(os.environ["FAKE_ADB_SCENARIO"]))
    args = sys.argv[1:]
    if args[:1] == ["-s"]:
        args = args[2:]
    if args == ["devices"]:
        print("List of devices attached\nR5CW00TEST\tdevice")
        return 0
    if args[:1] == ["pull"]:
        src = scen.get("files", {}).get(args[1])
        if not src:
            print("remote object does not exist", file=sys.stderr)
            return 1
        shutil.copy(src, args[2])
        return 0
    if args[:1] == ["shell"]:
        cmd = args[1]
        shell = scen["shell"]
        if cmd in shell:
            sys.stdout.write(shell[cmd])
            return 0
        for k, v in shell.items():
            if k.endswith("*") and cmd.startswith(k[:-1]):
                sys.stdout.write(v)
                return 0
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
