#!/usr/bin/env python3
# Copyright 2026 Render Services, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Boots a nokvm Firecracker, talks to the stand-in guest, snapshots and restores it.

Usage: smoke.py --firecracker PATH --kernel PATH --rootfs PATH [--workdir DIR] [--no-seccomp]
Runs without /dev/kvm. Exits non-zero on the first failed check.
"""

import argparse
import http.client
import json
import os
import shutil
import socket
import subprocess
import sys
import time


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path, timeout=10):
        super().__init__("localhost", timeout=timeout)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


class VsockHTTPConnection(http.client.HTTPConnection):
    """HTTP to a guest port through Firecracker's vsock UDS ("CONNECT <port>")."""

    def __init__(self, uds, port, timeout=5):
        super().__init__("sandboxserver", timeout=timeout)
        self.uds, self.port = uds, port

    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        s.connect(self.uds)
        s.sendall(f"CONNECT {self.port}\n".encode())
        line = b""
        while not line.endswith(b"\n"):
            chunk = s.recv(1)
            if not chunk:
                raise ConnectionError("vsock closed during CONNECT")
            line += chunk
        if not line.startswith(b"OK "):
            raise ConnectionError(f"vsock CONNECT failed: {line!r}")
        self.sock = s


def api(sock, method, path, body=None):
    conn = UnixHTTPConnection(sock)
    conn.request(method, path, json.dumps(body) if body is not None else None,
                 {"Content-Type": "application/json"})
    resp = conn.getresponse()
    data = resp.read().decode()
    conn.close()
    if resp.status // 100 != 2:
        raise RuntimeError(f"{method} {path} -> {resp.status}: {data}")
    return json.loads(data) if data else None


def guest(uds, method, path, body=None, retries=200):
    last = None
    for _ in range(retries):
        try:
            conn = VsockHTTPConnection(uds, 8080)
            conn.request(method, path, json.dumps(body) if body is not None else None,
                         {"Content-Type": "application/json"})
            resp = conn.getresponse()
            data = resp.read().decode()
            conn.close()
            return resp.status, (json.loads(data) if data else None)
        except (OSError, http.client.HTTPException) as e:
            last = e
            time.sleep(0.05)
    raise RuntimeError(f"guest {method} {path} failed: {last}")


def start_fc(args, workdir, name):
    sock = os.path.join(workdir, f"{name}.sock")
    log = open(os.path.join(workdir, f"{name}.log"), "w")
    cmd = [args.firecracker, "--api-sock", sock, "--level", "Info", "--show-level", "--show-log-origin"]
    if args.no_seccomp:
        cmd.append("--no-seccomp")
    proc = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT)
    for _ in range(200):
        if os.path.exists(sock):
            return proc, sock
        time.sleep(0.05)
    raise RuntimeError(f"{name}: API socket never appeared")


def check(cond, msg):
    if not cond:
        raise AssertionError(msg)
    print(f"ok: {msg}")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--firecracker", required=True)
    p.add_argument("--kernel", required=True)
    p.add_argument("--rootfs", required=True)
    p.add_argument("--workdir", default="/tmp/nokvm-smoke")
    p.add_argument("--no-seccomp", action="store_true")
    p.add_argument("--skip-guest", action="store_true", help="skip stand-in guest checks")
    args = p.parse_args()

    shutil.rmtree(args.workdir, ignore_errors=True)
    os.makedirs(args.workdir)
    vsock = os.path.join(args.workdir, "v.sock")
    procs = []
    try:
        proc, sock = start_fc(args, args.workdir, "boot")
        procs.append(proc)
        api(sock, "PUT", "/boot-source", {"kernel_image_path": args.kernel,
                                          "boot_args": "console=ttyS0 reboot=k panic=1"})
        api(sock, "PUT", "/machine-config", {"vcpu_count": 2, "mem_size_mib": 256})
        api(sock, "PUT", "/drives/rootfs", {"drive_id": "rootfs", "path_on_host": args.rootfs,
                                            "is_root_device": True, "is_read_only": False})
        api(sock, "PUT", "/vsock", {"guest_cid": 3, "uds_path": vsock})
        api(sock, "PUT", "/actions", {"action_type": "InstanceStart"})
        check(api(sock, "GET", "/")["state"] == "Running", "VM is running without /dev/kvm")

        if not args.skip_guest:
            status, act = guest(vsock, "GET", "/activity")
            check(status == 200 and act["ready"] is False, f"guest answers /activity before init: {act}")
            status, _ = guest(vsock, "POST", "/initialize", {"env_vars": {"A": "1"}})
            check(status == 200, "guest accepts /initialize")
            status, act = guest(vsock, "GET", "/activity")
            check(status == 200 and act["ready"] and act.get("idle_since"), f"guest is ready: {act}")

        api(sock, "PATCH", "/vm", {"state": "Paused"})
        check(api(sock, "GET", "/")["state"] == "Paused", "VM paused")
        api(sock, "PATCH", "/vm", {"state": "Resumed"})
        check(api(sock, "GET", "/")["state"] == "Running", "VM resumed")
        api(sock, "PATCH", "/vm", {"state": "Paused"})
        snap, mem = os.path.join(args.workdir, "vmstate.snap"), os.path.join(args.workdir, "memory.snap")
        api(sock, "PUT", "/snapshot/create", {"snapshot_type": "Full", "snapshot_path": snap,
                                              "mem_file_path": mem})
        check(os.path.getsize(mem) == 256 << 20, "full snapshot written")
        proc.kill()
        proc.wait()
        os.remove(vsock)

        proc, sock = start_fc(args, args.workdir, "restore")
        procs.append(proc)
        api(sock, "PUT", "/snapshot/load", {"snapshot_path": snap,
                                            "mem_backend": {"backend_type": "File", "backend_path": mem},
                                            "resume_vm": True})
        check(api(sock, "GET", "/")["state"] == "Running", "restored VM is running")
        if not args.skip_guest:
            status, _ = guest(vsock, "POST", "/resume")
            check(status == 200, "restored guest accepts /resume")
            status, act = guest(vsock, "GET", "/activity")
            check(status == 200 and act["ready"], f"restored guest is still initialized: {act}")
        print("PASS")
    finally:
        for proc in procs:
            proc.kill()


if __name__ == "__main__":
    try:
        main()
    except Exception as e:  # noqa: BLE001
        print(f"FAIL: {e}", file=sys.stderr)
        sys.exit(1)
