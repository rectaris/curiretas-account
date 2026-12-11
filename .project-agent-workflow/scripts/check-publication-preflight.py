#!/bin/sh
""":"
exec /usr/bin/python3 -I -S -B "$0" "$@"
":"""
"""Collect explicit target facts through the canonical isolated entrypoint."""

import sys

sys.dont_write_bytecode = True


def main(argv=None):
    if not sys.flags.isolated or not sys.flags.no_site:
        print('{"schema_version":1,"record_type":"publication_preflight","result":"unavailable",'
              '"error":"invoke directly or with python3 -I -S -B"}')
        return 2

    import json
    import os
    from pathlib import Path
    import stat
    from types import ModuleType

    try:
        entrypoint = Path(__file__).absolute()
        directory = entrypoint.parent
        package = directory / "project_workflow"
        flat = directory / "publication_preflight.py"
        installed = not package.is_dir()
        target = flat if installed else package / "publication_preflight.py"
        alternative = package if installed else flat
        if alternative.exists() or alternative.is_symlink():
            raise ValueError("publication preflight layout is ambiguous")
        paths = (entrypoint, target, *target.parents)
        if any(path.is_symlink() for path in paths):
            raise ValueError("canonical publication preflight paths must not be symlinks")
        descriptor = os.open(target, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
        with os.fdopen(descriptor, "rb") as stream:
            before = os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode) or before.st_size > 1024 * 1024:
                raise ValueError("canonical publication preflight module is unavailable or oversized")
            raw = stream.read(1024 * 1024 + 1)
            after = os.fstat(stream.fileno())
            if (len(raw) > 1024 * 1024
                    or (before.st_size, before.st_mtime_ns, before.st_ctime_ns) !=
                    (after.st_size, after.st_mtime_ns, after.st_ctime_ns)
                    or not os.path.samestat(after, target.stat(follow_symlinks=False))
                    or any(path.is_symlink() for path in paths)):
                raise ValueError("canonical publication preflight module changed during reading")
    except (OSError, ValueError) as error:
        print(json.dumps({"schema_version": 1, "record_type": "publication_preflight",
                          "result": "unavailable", "error": str(error)}, sort_keys=True))
        return 2

    module = ModuleType("_publication_preflight_entry")
    module.__file__ = str(target)
    sys.modules[module.__name__] = module
    exec(compile(raw, str(target), "exec"), module.__dict__)
    return module.main(argv)


if __name__ == "__main__":
    raise SystemExit(main())
