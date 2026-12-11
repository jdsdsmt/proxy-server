"""Concurrency and stress benchmark for proxy-server.

Drives mixed HTTP GET, HTTP POST, and CONNECT tunnel traffic across increasing
concurrency levels (default: 10, 50, 100, 250) against local origin and echo
servers, reporting throughput, avg/p95/p99 latency, error rate, memory, CPU
time, and Windows handle counts before and after burst traffic.
"""

import argparse
import asyncio
import ctypes
from ctypes import wintypes
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time


class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("PageFaultCount", wintypes.DWORD),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]


def sample_process_metrics(pid: int) -> dict:
    """Return working_set_mb, handles, and cpu_ms for a Windows process."""
    if os.name != "nt":
        return {"working_set_mb": 0.0, "handles": 0, "cpu_ms": 0.0}

    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    PROCESS_VM_READ = 0x0010
    kernel32 = ctypes.windll.kernel32
    psapi = ctypes.windll.psapi

    handle = kernel32.OpenProcess(
        PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, False, pid
    )
    if not handle:
        return {"working_set_mb": 0.0, "handles": 0, "cpu_ms": 0.0}

    try:
        handle_count = wintypes.DWORD()
        kernel32.GetProcessHandleCount(handle, ctypes.byref(handle_count))

        mem = PROCESS_MEMORY_COUNTERS()
        mem.cb = ctypes.sizeof(mem)
        psapi.GetProcessMemoryInfo(handle, ctypes.byref(mem), mem.cb)

        ft_create = wintypes.FILETIME()
        ft_exit = wintypes.FILETIME()
        ft_kernel = wintypes.FILETIME()
        ft_user = wintypes.FILETIME()
        kernel32.GetProcessTimes(
            handle,
            ctypes.byref(ft_create),
            ctypes.byref(ft_exit),
            ctypes.byref(ft_kernel),
            ctypes.byref(ft_user),
        )
        k_100ns = (ft_kernel.dwHighDateTime << 32) | ft_kernel.dwLowDateTime
        u_100ns = (ft_user.dwHighDateTime << 32) | ft_user.dwLowDateTime
        cpu_ms = (k_100ns + u_100ns) / 10_000.0

        return {
            "working_set_mb": mem.WorkingSetSize / (1024.0 * 1024.0),
            "handles": handle_count.value,
            "cpu_ms": cpu_ms,
        }
    finally:
        kernel32.CloseHandle(handle)


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_for_port(port: int, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"proxy failed to listen on 127.0.0.1:{port}")


async def handle_http_origin(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter
) -> None:
    try:
        raw = await reader.readuntil(b"\r\n\r\n")
        content_len = 0
        for line in raw.split(b"\r\n")[1:]:
            if line.lower().startswith(b"content-length:"):
                content_len = int(line.split(b":", 1)[1].strip())
        if content_len > 0:
            await reader.readexactly(content_len)
        body = b"benchmark-ok"
        resp = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: text/plain\r\n"
            + f"Content-Length: {len(body)}\r\n".encode()
            + b"Connection: close\r\n\r\n"
            + body
        )
        writer.write(resp)
        await writer.drain()
    except (asyncio.IncompleteReadError, ConnectionError):
        pass
    finally:
        writer.close()


async def handle_echo_origin(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter
) -> None:
    try:
        while True:
            data = await reader.read(4096)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except ConnectionError:
        pass
    finally:
        writer.close()


def start_origin_loop():
    ready = threading.Event()
    state = {}

    def runner():
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)

        async def setup():
            http_srv = await asyncio.start_server(
                handle_http_origin, "127.0.0.1", 0, backlog=1024
            )
            echo_srv = await asyncio.start_server(
                handle_echo_origin, "127.0.0.1", 0, backlog=1024
            )
            state["http_port"] = http_srv.sockets[0].getsockname()[1]
            state["echo_port"] = echo_srv.sockets[0].getsockname()[1]
            state["http_srv"] = http_srv
            state["echo_srv"] = echo_srv
            state["loop"] = loop
            ready.set()

        loop.run_until_complete(setup())
        loop.run_forever()

    t = threading.Thread(target=runner, daemon=True)
    t.start()
    ready.wait()
    return state


async def single_request(
    proxy_port: int, http_port: int, echo_port: int, kind: int
) -> float:
    t0 = time.perf_counter()
    reader, writer = await asyncio.open_connection("127.0.0.1", proxy_port)
    try:
        mode = kind % 3
        if mode == 0:
            # HTTP GET
            req = (
                f"GET http://127.0.0.1:{http_port}/bench?i={kind} HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{http_port}\r\n\r\n"
            ).encode()
            writer.write(req)
            await writer.drain()
            resp = await reader.read()
            if not resp.startswith(b"HTTP/1.1 200 OK") or not resp.endswith(b"benchmark-ok"):
                raise RuntimeError(f"bad GET response: {resp[:64]!r}")
        elif mode == 1:
            # HTTP POST
            payload = b'{"bench":true}'
            req = (
                f"POST http://127.0.0.1:{http_port}/submit HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{http_port}\r\n"
                f"Content-Length: {len(payload)}\r\n\r\n"
            ).encode() + payload
            writer.write(req)
            await writer.drain()
            resp = await reader.read()
            if not resp.startswith(b"HTTP/1.1 200 OK") or not resp.endswith(b"benchmark-ok"):
                raise RuntimeError(f"bad POST response: {resp[:64]!r}")
        else:
            # CONNECT tunnel echo
            req = (
                f"CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{echo_port}\r\n\r\n"
            ).encode()
            writer.write(req)
            await writer.drain()
            ack = await reader.readuntil(b"\r\n\r\n")
            if not ack.startswith(b"HTTP/1.1 200 Connection Established"):
                raise RuntimeError(f"bad CONNECT ack: {ack!r}")
            ping = b"tunnel-ping"
            writer.write(ping)
            writer.write_eof()
            await writer.drain()
            pong = await reader.readexactly(len(ping))
            if pong != ping:
                raise RuntimeError(f"bad CONNECT echo: {pong!r}")
        return (time.perf_counter() - t0) * 1000.0
    finally:
        writer.close()


async def run_stage(
    proxy_port: int, http_port: int, echo_port: int, concurrency: int, total_requests: int
) -> dict:
    sem = asyncio.Semaphore(concurrency)
    latencies = []
    errors = 0

    async def worker(idx: int):
        nonlocal errors
        async with sem:
            try:
                lat_ms = await single_request(proxy_port, http_port, echo_port, idx)
                latencies.append(lat_ms)
            except Exception:
                errors += 1

    t_start = time.perf_counter()
    await asyncio.gather(*(worker(i) for i in range(total_requests)))
    elapsed = time.perf_counter() - t_start

    latencies.sort()
    ok_count = len(latencies)

    def pct(p: float) -> float:
        if not latencies:
            return 0.0
        idx = min(len(latencies) - 1, int(round((p / 100.0) * (len(latencies) - 1))))
        return latencies[idx]

    return {
        "concurrency": concurrency,
        "requests": total_requests,
        "succeeded": ok_count,
        "errors": errors,
        "error_rate_pct": (errors / total_requests) * 100.0,
        "elapsed_s": elapsed,
        "req_per_s": ok_count / elapsed if elapsed > 0 else 0.0,
        "avg_ms": sum(latencies) / ok_count if ok_count else 0.0,
        "p95_ms": pct(95),
        "p99_ms": pct(99),
    }


def main():
    parser = argparse.ArgumentParser(description="Benchmark proxy-server concurrency")
    parser.add_argument(
        "--binary",
        default=str(Path("target") / "release" / "proxy-server.exe"),
        help="Path to proxy-server executable",
    )
    parser.add_argument(
        "--levels",
        default="10,50,100,250",
        help="Comma-separated concurrency levels (default: 10,50,100,250)",
    )
    parser.add_argument(
        "--requests-per-conn",
        type=int,
        default=4,
        help="Multiplier for total requests per stage (min 100)",
    )
    args = parser.parse_args()

    binary = Path(args.binary)
    if not binary.exists():
        raise FileNotFoundError(f"binary not found: {binary}. Run `cargo build --release` first.")

    levels = [int(x.strip()) for x in args.levels.split(",") if x.strip()]
    origins = start_origin_loop()
    http_port = origins["http_port"]
    echo_port = origins["echo_port"]
    proxy_port = free_port()

    with tempfile.TemporaryDirectory() as tmpdir:
        log_file = Path(tmpdir) / "bench.log"
        proc = subprocess.Popen(
            [
                str(binary),
                "--host",
                "127.0.0.1",
                "--port",
                str(proxy_port),
                "--log",
                str(log_file),
                "--connect-ports",
                f"{echo_port},443",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        try:
            wait_for_port(proxy_port)
            # Warm up Tokio worker threads and IOCP pool before taking baseline metrics.
            asyncio.run(run_stage(proxy_port, http_port, echo_port, 10, 20))
            time.sleep(0.2)
            baseline = sample_process_metrics(proc.pid)
            print(
                f"Benchmarking {binary} on 127.0.0.1:{proxy_port} "
                f"(HTTP origin :{http_port}, echo :{echo_port})"
            )
            print(
                f"Baseline -> Memory: {baseline['working_set_mb']:.2f} MB | "
                f"Handles: {baseline['handles']} | CPU: {baseline['cpu_ms']:.1f} ms\n"
            )
            print(
                f"{'Conc':>5} {'Reqs':>6} {'Err%':>6} {'Req/s':>9} "
                f"{'Avg(ms)':>8} {'P95(ms)':>8} {'P99(ms)':>8} "
                f"{'Mem(MB)':>8} {'Handles':>8} {'CPU(ms)':>9}"
            )
            print("-" * 88)

            for conc in levels:
                total = max(100, conc * args.requests_per_conn)
                res = asyncio.run(run_stage(proxy_port, http_port, echo_port, conc, total))
                m = sample_process_metrics(proc.pid)
                print(
                    f"{res['concurrency']:>5} {res['requests']:>6} {res['error_rate_pct']:>5.2f}% "
                    f"{res['req_per_s']:>9.1f} {res['avg_ms']:>8.2f} {res['p95_ms']:>8.2f} "
                    f"{res['p99_ms']:>8.2f} {m['working_set_mb']:>8.2f} {m['handles']:>8} "
                    f"{m['cpu_ms']:>9.1f}"
                )

            time.sleep(0.5)
            post = sample_process_metrics(proc.pid)
            print(
                f"\nPost-burst (after 500ms settle) -> "
                f"Memory: {post['working_set_mb']:.2f} MB | "
                f"Handles: {post['handles']} (delta {post['handles'] - baseline['handles']:+d}) | "
                f"CPU: {post['cpu_ms']:.1f} ms"
            )
        finally:
            proc.terminate()
            proc.wait(timeout=3)

            async def close_origins():
                origins["http_srv"].close()
                origins["echo_srv"].close()
                await origins["http_srv"].wait_closed()
                await origins["echo_srv"].wait_closed()

            fut = asyncio.run_coroutine_threadsafe(close_origins(), origins["loop"])
            try:
                fut.result(timeout=2)
            except Exception:
                pass
            origins["loop"].call_soon_threadsafe(origins["loop"].stop)


if __name__ == "__main__":
    main()
