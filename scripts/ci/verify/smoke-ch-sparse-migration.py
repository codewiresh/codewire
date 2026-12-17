#!/usr/bin/env python3
"""Live KVM smoke assertion for Cloud Hypervisor MAP_PRIVATE sparse migration.

Boots a 4 GiB `shared=off` Cloud Hypervisor VM as a non-root user with
`--seccomp true` and native Landlock enabled (`landlock_enable=true`),
live-migrates it through a byte-counting Unix-socket relay, and fails closed
if the transferred byte count approaches nominal RAM (default threshold:
1024 MiB for a 4096 MiB guest). This prevents `PageMap::open()` from silently
degrading to a full-RAM transfer under non-root UID + Landlock confinement.
"""
import argparse
import http.client
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, unix_socket, timeout=120):
        super().__init__("localhost", timeout=timeout)
        self.unix_socket = unix_socket

    def connect(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self.unix_socket)
        self.sock = sock


def ch_api(sock_path, method, path, body=None, timeout=120):
    conn = UnixHTTPConnection(sock_path, timeout=timeout)
    headers = {}
    payload = None
    if body is not None:
        payload = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    conn.request(method, path, body=payload, headers=headers)
    resp = conn.getresponse()
    data = resp.read()
    conn.close()
    if resp.status >= 300:
        raise RuntimeError(
            f"CH API {method} {path} -> HTTP {resp.status}: "
            f"{data.decode(errors='replace')}"
        )
    return json.loads(data) if data else None


def wait_for_socket(path, timeout=10.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if os.path.exists(path):
            try:
                ch_api(path, "GET", "/api/v1/vmm.ping", timeout=2)
                return
            except Exception:
                pass
        time.sleep(0.01)
    raise TimeoutError(f"timed out waiting for API socket {path}")


class ByteCountingUdsProxy:
    def __init__(self, listen_path, target_path):
        self.listen_path = listen_path
        self.target_path = target_path
        self.bytes_s2d = 0
        self.bytes_d2s = 0
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        if os.path.exists(listen_path):
            os.unlink(listen_path)
        self._sock.bind(listen_path)
        self._sock.listen(8)
        self._sock.settimeout(0.2)
        self._threads = []
        self._accept_thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._accept_thread.start()

    def _pipe(self, src, dst, is_s2d):
        buf = bytearray(256 * 1024)
        mv = memoryview(buf)
        try:
            while True:
                n = src.recv_into(mv)
                if n == 0:
                    break
                dst.sendall(mv[:n])
                if is_s2d:
                    self.bytes_s2d += n
                else:
                    self.bytes_d2s += n
        except OSError:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    def _handle(self, client):
        upstream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        upstream.connect(self.target_path)
        t1 = threading.Thread(target=self._pipe, args=(client, upstream, True), daemon=True)
        t2 = threading.Thread(target=self._pipe, args=(upstream, client, False), daemon=True)
        t1.start()
        t2.start()
        t1.join()
        t2.join()
        client.close()
        upstream.close()

    def _accept_loop(self):
        while not self._stop.is_set():
            try:
                client, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._handle, args=(client,), daemon=True)
            t.start()
            self._threads.append(t)

    def close(self):
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._accept_thread.join(timeout=2)
        for t in self._threads:
            t.join(timeout=2)
        if os.path.exists(self.listen_path):
            os.unlink(self.listen_path)


def kill_proc(proc, log_f):
    if proc is not None and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    if log_f is not None:
        log_f.close()


def verify_pagemap_readable_non_root():
    uid = os.geteuid()
    if uid == 0:
        raise RuntimeError("smoke-ch-sparse-migration must run as a non-root UID")
    with open("/proc/self/pagemap", "rb") as f:
        sample = f.read(8)
    if len(sample) != 8:
        raise RuntimeError("/proc/self/pagemap did not return an 8-byte entry")
    return uid


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cloud-hypervisor", required=True)
    parser.add_argument("--kernel", required=True)
    parser.add_argument("--initramfs", required=True)
    parser.add_argument("--memory-mib", type=int, default=4096)
    parser.add_argument("--max-sparse-mib", type=float, default=1024.0)
    parser.add_argument("--settle-seconds", type=float, default=2.0)
    parser.add_argument("--scratch-parent", default=None)
    args = parser.parse_args()

    uid = verify_pagemap_readable_non_root()
    workdir = tempfile.mkdtemp(prefix="ch-sparse-smoke-", dir=args.scratch_parent)
    src_proc = dst_proc = src_log = dst_log = None
    proxy = None
    try:
        src_api = os.path.join(workdir, "src.api.sock")
        dst_api = os.path.join(workdir, "dst.api.sock")
        recv_sock = os.path.join(workdir, "recv.sock")
        proxy_sock = os.path.join(workdir, "proxy.sock")
        ckpt_dir = os.path.join(workdir, "checkpoints")
        os.makedirs(ckpt_dir, mode=0o700)

        src_log = open(os.path.join(workdir, "src.log"), "wb")
        src_proc = subprocess.Popen(
            [args.cloud_hypervisor, "--api-socket", src_api, "--seccomp", "true"],
            stdout=src_log,
            stderr=subprocess.STDOUT,
        )
        wait_for_socket(src_api)

        vm_cfg = {
            "cpus": {"boot_vcpus": 1, "max_vcpus": 1},
            "memory": {
                "size": args.memory_mib * 1024 * 1024,
                "shared": False,
                "mergeable": False,
            },
            "payload": {
                "kernel": args.kernel,
                "initramfs": args.initramfs,
                "cmdline": "console=ttyS0 quiet loglevel=1",
            },
            "serial": {"mode": "Null"},
            "console": {"mode": "Off"},
            "landlock_enable": True,
            "landlock_rules": [
                {"path": ckpt_dir, "access": "rw"},
                {"path": workdir, "access": "rw"},
            ],
        }
        ch_api(src_api, "PUT", "/api/v1/vm.create", vm_cfg)
        ch_api(src_api, "PUT", "/api/v1/vm.boot")
        time.sleep(args.settle_seconds)

        info = ch_api(src_api, "GET", "/api/v1/vm.info")
        if info.get("state") != "Running":
            raise RuntimeError(f"source VM not Running before migration: {info.get('state')}")
        if not info.get("config", {}).get("landlock_enable"):
            raise RuntimeError("source VM did not enable native Landlock")

        dst_log = open(os.path.join(workdir, "dst.log"), "wb")
        dst_proc = subprocess.Popen(
            [args.cloud_hypervisor, "--api-socket", dst_api, "--seccomp", "true"],
            stdout=dst_log,
            stderr=subprocess.STDOUT,
        )
        wait_for_socket(dst_api)

        recv_err = []

        def do_receive():
            try:
                ch_api(
                    dst_api,
                    "PUT",
                    "/api/v1/vm.receive-migration",
                    {"receiver_url": f"unix://{recv_sock}"},
                    timeout=180,
                )
            except Exception as exc:
                recv_err.append(exc)

        recv_thread = threading.Thread(target=do_receive, daemon=True)
        recv_thread.start()

        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline and not os.path.exists(recv_sock):
            time.sleep(0.01)
        if not os.path.exists(recv_sock):
            raise TimeoutError("timed out waiting for receiver migration socket")

        proxy = ByteCountingUdsProxy(proxy_sock, recv_sock)
        t0 = time.monotonic()
        ch_api(
            src_api,
            "PUT",
            "/api/v1/vm.send-migration",
            {"destination_url": f"unix://{proxy_sock}"},
            timeout=180,
        )
        recv_thread.join(timeout=30)
        elapsed_s = time.monotonic() - t0
        if recv_err:
            raise recv_err[0]
        bytes_s2d = proxy.bytes_s2d
        proxy.close()
        proxy = None

        dst_info = ch_api(dst_api, "GET", "/api/v1/vm.info")
        if dst_info.get("state") != "Running":
            raise RuntimeError(f"target VM not Running after migration: {dst_info.get('state')}")

        transferred_mib = bytes_s2d / (1024 * 1024)
        print(
            json.dumps(
                {
                    "uid": uid,
                    "landlock_enable": True,
                    "shared": False,
                    "memory_mib": args.memory_mib,
                    "max_sparse_mib": args.max_sparse_mib,
                    "transferred_bytes": bytes_s2d,
                    "transferred_mib": round(transferred_mib, 2),
                    "duration_s": round(elapsed_s, 4),
                    "target_state": dst_info.get("state"),
                }
            ),
            flush=True,
        )
        if bytes_s2d == 0:
            raise RuntimeError("migration transferred 0 bytes")
        if transferred_mib > args.max_sparse_mib:
            raise RuntimeError(
                f"sparse migration degraded: transferred {transferred_mib:.2f} MiB "
                f"> max {args.max_sparse_mib:.2f} MiB (nominal {args.memory_mib} MiB); "
                "check /proc/self/pagemap access under non-root UID and Landlock"
            )
    finally:
        if proxy is not None:
            proxy.close()
        kill_proc(dst_proc, dst_log)
        kill_proc(src_proc, src_log)
        shutil.rmtree(workdir, ignore_errors=True)


if __name__ == "__main__":
    main()
