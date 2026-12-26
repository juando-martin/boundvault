# SPDX-License-Identifier: GPL-3.0-or-later
"""Run all tests, spread over processes: python3 tests/run.py [WORD...]

Each test has its own world, so they do not depend on each other. With words,
only tests whose name has one of them. `python3 -m unittest discover -s tests`
runs the same tests one after another."""
import concurrent.futures
import os
import pathlib
import subprocess
import sys
import time
import unittest

HERE = pathlib.Path(__file__).resolve().parent


def names(suite):
    for test in suite:
        if isinstance(test, unittest.TestSuite):
            yield from names(test)
        else:
            yield test.id()


def run(name):
    start = time.monotonic()
    done = subprocess.run([sys.executable, "-m", "unittest", name], cwd=HERE, text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return name, done.returncode, time.monotonic() - start, done.stdout


def main(words):
    sys.path.insert(0, str(HERE))
    tests = [n for n in names(unittest.defaultTestLoader.discover(str(HERE)))
             if not words or any(w in n for w in words)]
    tests.sort(key=lambda n: "kill_at_every_step" not in n)     # the longest first
    failed, times = 0, []
    with concurrent.futures.ThreadPoolExecutor(max(2, (os.cpu_count() or 2) // 2)) as pool:
        for name, status, seconds, output in pool.map(run, tests):
            times.append((seconds, name))
            if status:
                failed += 1
                print(f"FAILED {name}\n{output}")
    print("slowest:", ", ".join(f"{n.rpartition('.')[2]} {s:.1f} s"
                                for s, n in sorted(times, reverse=True)[:4]))
    print(f"{len(tests)} tests, {failed} failed")
    return 1 if failed or not tests else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
