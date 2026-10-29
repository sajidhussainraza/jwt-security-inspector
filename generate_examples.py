#!/usr/bin/env python3
"""Regenerate examples.txt with fresh timestamps.

JWT expiry is time-based, so a static "valid" example token would
expire an hour after it was written. Run this before trying the
examples, or use `python3 jwt_inspector.py --test` for checks that
do not depend on the wall clock.

Usage: python3 generate_examples.py
"""

import datetime

from jwt_inspector import _builtin_examples


def main():
    stamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
    with open("examples.txt", "w", encoding="utf-8") as handle:
        handle.write(
            "# Generated %s. The valid token expires 1 hour after "
            "generation;\n"
            "# regenerate with: python3 generate_examples.py\n\n" % stamp)
        for name, token, expected in _builtin_examples():
            handle.write("# %s -> expected verdict: %s\n%s\n\n"
                         % (name, expected, token))
    print("examples.txt regenerated (%s)." % stamp)


if __name__ == "__main__":
    main()
