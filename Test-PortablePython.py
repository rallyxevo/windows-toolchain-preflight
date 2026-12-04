"""Synthetic Windows runtime checks. All inputs and writes stay in job scratch."""

import ctypes
import errno
import hashlib
import importlib.util
import json
import msvcrt
import os
from pathlib import Path
import sqlite3
import stat
import struct
import subprocess
import sys


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def loaded_path(name):
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GetModuleHandleW.argtypes = (ctypes.c_wchar_p,)
    kernel.GetModuleHandleW.restype = ctypes.c_void_p
    kernel.GetModuleFileNameW.argtypes = (ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_uint)
    kernel.GetModuleFileNameW.restype = ctypes.c_uint
    handle = kernel.GetModuleHandleW(name)
    buffer = ctypes.create_unicode_buffer(32768)
    require(handle, f"Expected native module has not loaded: {name}")
    require(0 < kernel.GetModuleFileNameW(handle, buffer, len(buffer)) < len(buffer), name)
    return Path(buffer.value).resolve()


def fingerprint(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def child(*args):
    request = [sys.executable, "-I", "-S", "-B", __file__, *map(str, args)]
    result = subprocess.run(request, capture_output=True, text=True, timeout=6, check=True)
    return json.loads(result.stdout)


def inspect_lock(path):
    with path.open("r+b", buffering=0) as file:
        identity = os.fstat(file.fileno())
        try:
            msvcrt.locking(file.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError as exc:
            require(exc.errno in {errno.EACCES, errno.EAGAIN, errno.EDEADLK}, "Unexpected lock error")
            status = "blocked"
        else:
            msvcrt.locking(file.fileno(), msvcrt.LK_UNLCK, 1)
            status = "acquired"
    return {"status": status, "identity": [identity.st_dev, identity.st_ino]}


def validate_plain_path(root, relative):
    parts = Path(relative).parts
    require(bool(parts) and not Path(relative).anchor and ".." not in parts, "Path escapes scratch")
    path = root
    for part in parts:
        path /= part
        if os.lstat(path).st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError("Reparse point rejected")
    return path


def run(scratch):
    package = Path(sys.executable).resolve().parent
    require(sys.version_info[:3] == (3, 12, 14) and struct.calcsize("P") == 8, "Unexpected runtime")
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode, "Unsafe Python flags")
    require(Path(sys.base_prefix).resolve() == package, "Unexpected package prefix")
    require(all(Path(item).resolve().is_relative_to(package) for item in sys.path), "Unpinned import path")
    require(hashlib.sha256(b"abc").hexdigest() == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "SHA-256 failed")
    require(all(importlib.util.find_spec(name) is None for name in ("_ssl", "_hashlib", "_tkinter")), "Unexpected extension")

    db = scratch / "synthetic.sqlite3"
    with sqlite3.connect(db) as connection:
        source, = connection.execute("SELECT sqlite_source_id()").fetchone()
        require(sqlite3.sqlite_version == "3.49.1", "Unexpected SQLite version")
        require(source.endswith("873d4e274b4988d260ba8354a9718324a1c26187a4ab4c1cc0227c03d0f10e70"), "Unexpected SQLite source")
        options = sorted(row[0] for row in connection.execute("PRAGMA compile_options"))
        connection.execute("CREATE TABLE demo (value TEXT NOT NULL)")
        connection.execute("INSERT INTO demo VALUES ('kept')")
        connection.commit()
        connection.execute("INSERT INTO demo VALUES ('rollback')")
        connection.rollback()
    connection.close()
    connection = sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)
    try:
        try:
            connection.execute("DELETE FROM demo")
        except sqlite3.OperationalError as exc:
            require(exc.sqlite_errorcode == sqlite3.SQLITE_READONLY, "Wrong SQLite failure")
        else:
            raise RuntimeError("Read-only SQLite accepted a write")
    finally:
        connection.close()
    require(child("read-db", db) == [["kept"]], "Independent SQLite reopen disagreed")

    sentinel = validate_plain_path(scratch, "sentinel.txt")
    baseline = fingerprint(sentinel)
    try:
        validate_plain_path(scratch, "alias/guard.txt")
    except ValueError as exc:
        require(str(exc) == "Reparse point rejected", "Unexpected path failure")
    else:
        raise RuntimeError("The scratch junction was accepted")
    with sentinel.open("r+b", buffering=0) as file:
        identity = os.fstat(file.fileno())
        msvcrt.locking(file.fileno(), msvcrt.LK_NBLCK, 1)
        try:
            blocked = child("lock", sentinel)
        finally:
            msvcrt.locking(file.fileno(), msvcrt.LK_UNLCK, 1)
    acquired = child("lock", sentinel)
    expected = [identity.st_dev, identity.st_ino]
    require(blocked == {"status": "blocked", "identity": expected}, "Contender acquired the owned lock")
    require(acquired == {"status": "acquired", "identity": expected}, "Released lock could not be acquired")
    require(fingerprint(sentinel) == baseline, "Sentinel bytes changed")
    require((scratch / "protected/guard.txt").read_bytes() == b"untouched", "Junction target changed")

    observed = {"python.exe": fingerprint(Path(sys.executable))}
    for name in ("python312.dll", "sqlite3.dll", "libffi-8.dll", "_ctypes.pyd", "_sqlite3.pyd"):
        module = loaded_path(name)
        require(module == package / name, f"Module came from an unexpected directory: {name}")
        observed[name] = fingerprint(module)
    print(json.dumps({"result": "PASS", "native": observed, "sqlite": sqlite3.sqlite_version,
                      "sqlite_source": source, "sqlite_compile_options": options,
                      "lock_contention": "PASS", "reparse_rejected": True}, sort_keys=True))


if __name__ == "__main__":
    operation, path = sys.argv[1:]
    path = Path(path).resolve()
    if operation == "lock":
        print(json.dumps(inspect_lock(path)))
    elif operation == "read-db":
        connection = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)
        try:
            print(json.dumps(connection.execute("SELECT value FROM demo").fetchall()))
        finally:
            connection.close()
    elif operation == "smoke":
        run(path)
    else:
        raise RuntimeError("Unknown test operation")
