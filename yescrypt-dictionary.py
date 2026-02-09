#!/usr/bin/env python3
import argparse
import json
import os
import queue
import sys
import threading
import time
from typing import Optional, Tuple

from pyescrypt import Mode, WrongPassword, WrongPasswordConfiguration, Yescrypt


def detect_mode(hash_bytes: bytes) -> Mode:
    if hash_bytes.startswith(b"$y$"):
        return Mode.MCF
    # Try JSON detection
    if hash_bytes.startswith(b"{"):
        try:
            _ = json.loads(hash_bytes)
            return Mode.JSON
        except Exception:
            pass
    # Fallback to RAW
    return Mode.RAW


def read_hash_arg(value: str) -> bytes:
    b = value.strip().encode()
    if not b:
        raise ValueError("Empty --hash value")
    return b


def worker(
    work_q: "queue.Queue[Optional[bytes]]",
    mode: Mode,
    hash_bytes: bytes,
    found_event: threading.Event,
    stop_event: threading.Event,
    found_holder: list,
    counter_lock: threading.Lock,
    checked_counter: list,
) -> Optional[bytes]:
    # One Yescrypt instance per thread (not thread-safe across threads)
    hasher = Yescrypt(mode=mode)
    while True:
        if found_event.is_set() or stop_event.is_set():
            return None
        try:
            candidate = work_q.get(timeout=0.2)
        except queue.Empty:
            continue
        if candidate is None:
            work_q.task_done()
            return None
        try:
            if mode == Mode.RAW:
                raise ValueError("RAW mode hash requires external salt.")
            hasher.compare(candidate, hash_bytes)
            found_event.set()
            found_holder[0] = candidate
            work_q.task_done()
            return candidate
        except WrongPassword:
            with counter_lock:
                checked_counter[0] += 1
            work_q.task_done()
            continue
        except WrongPasswordConfiguration:
            found_event.set()
            work_q.task_done()
            return None


def progress_reporter(
    done_event: threading.Event,
    counter_lock: threading.Lock,
    checked_counter: list,
    start: float,
    interval: float = 2.0,
) -> None:
    last = 0
    while not done_event.is_set():
        time.sleep(interval)
        with counter_lock:
            current = checked_counter[0]
        rate = (current - last) / interval
        last = current
        elapsed = time.time() - start
        print(f"Checked: {current} | Rate: {rate:.0f}/s | Elapsed: {elapsed:.1f}s", file=sys.stderr)


def crack_hash(
    hash_bytes: bytes,
    threads: int,
    max_queue: int,
) -> Tuple[Optional[bytes], float]:
    mode = detect_mode(hash_bytes)
    if mode == Mode.RAW:
        raise ValueError("RAW mode hash detected; salt not provided. Aborting.")

    found_event = threading.Event()
    done_event = threading.Event()
    eof_event = threading.Event()
    stop_event = threading.Event()
    start = time.time()
    found_holder: list = [None]
    work_q: "queue.Queue[Optional[bytes]]" = queue.Queue(maxsize=max_queue)
    counter_lock = threading.Lock()
    checked_counter = [0]

    workers = [
        threading.Thread(
            target=worker,
            args=(
                work_q,
                mode,
                hash_bytes,
                found_event,
                stop_event,
                found_holder,
                counter_lock,
                checked_counter,
            ),
            daemon=True,
        )
        for _ in range(threads)
    ]
    for t in workers:
        t.start()

    progress_thread = threading.Thread(
        target=progress_reporter,
        args=(done_event, counter_lock, checked_counter, start),
        daemon=True,
    )
    progress_thread.start()

    def producer() -> None:
        try:
            for line in sys.stdin.buffer:
                if found_event.is_set() or stop_event.is_set():
                    break
                w = line.strip()
                if not w:
                    continue
                # Avoid blocking forever if workers already found a match.
                while True:
                    if found_event.is_set() or stop_event.is_set():
                        break
                    try:
                        work_q.put(w, timeout=0.2)
                        break
                    except queue.Full:
                        continue
        finally:
            eof_event.set()

    producer_thread = threading.Thread(target=producer, daemon=True)
    producer_thread.start()

    # Wait for either a match or EOF from stdin.
    while not found_event.is_set() and not eof_event.is_set():
        time.sleep(0.1)

    def stop_workers() -> None:
        stop_event.set()
        # Close stdin to stop upstream producer (e.g., 7z) and unblock reader.
        try:
            sys.stdin.buffer.close()
        except Exception:
            pass
        sent = 0
        while sent < threads:
            try:
                work_q.put(None, timeout=0.2)
                sent += 1
            except queue.Full:
                try:
                    _ = work_q.get_nowait()
                    work_q.task_done()
                except queue.Empty:
                    pass

    if found_event.is_set():
        stop_workers()

    if eof_event.is_set() and not stop_event.is_set():
        stop_workers()
    for t in workers:
        t.join()
    producer_thread.join(timeout=1.0)

    done_event.set()
    return found_holder[0], time.time() - start


def main() -> None:
    parser = argparse.ArgumentParser(description="Yescrypt dictionary attack")
    parser.add_argument("--hash", required=True, help="Yescrypt hash string")
    parser.add_argument(
        "--threads",
        type=int,
        default=max(2, (os.cpu_count() or 2)),
        help="Number of worker threads",
    )
    parser.add_argument(
        "--queue-size",
        type=int,
        default=5000,
        help="Max in-flight candidates in memory",
    )
    args = parser.parse_args()

    hash_bytes = read_hash_arg(args.hash)
    found, elapsed = crack_hash(hash_bytes, args.threads, args.queue_size)

    if found is not None:
        plaintext = found.decode(errors="replace")
        print(f"FOUND: {plaintext}")
        try:
            with open("output.txt", "a", encoding="utf-8") as out:
                out.write(f"{args.hash} : {plaintext}\n")
        except Exception as exc:
            print(f"Warning: failed to write output.txt: {exc}", file=sys.stderr)
    else:
        print("NOT FOUND")
    print(f"Elapsed: {elapsed:.2f}s")


if __name__ == "__main__":
    main()
