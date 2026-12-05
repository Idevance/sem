#!/usr/bin/env python3
"""R3 review probe: HTTP/1.1 TCP proxy with a scripted "lost response" fault.

Purpose
-------
Reproduce the Runner key-rotation unknown-outcome path against a REAL sem-server:
the proxy forwards the request to SEM (SEM commits the rotation), reads SEM's
full response, and then closes the Runner-side socket WITHOUT relaying the
response. From the Runner's point of view the outcome is unknown, so it retries.

Fault rule (opt-in via --drop-match / --drop-count):
  drop the response of the first N requests whose body contains --drop-match.

Everything is logged as JSON lines (one record per request) for audit evidence.
This is review scaffolding only; it is not part of any repository.

Usage:
  python drop_proxy.py --listen 127.0.0.1:18191 --upstream 127.0.0.1:18190 \
      --log proxy-w.jsonl [--drop-match '"runner.key.rotation"' --drop-count 1]
"""
import argparse
import json
import socket
import sys
import threading
import time
import uuid


def parse_addr(text: str):
    host, port = text.rsplit(":", 1)
    return host, int(port)


def read_head(fileobj):
    """Read one HTTP head (status/request line + headers). Returns (first_line, headers, raw)."""
    raw = fileobj.readline()
    if not raw:
        return None
    lines = [raw]
    headers = {}
    while True:
        line = fileobj.readline()
        if not line:
            return None
        lines.append(line)
        if line in (b"\r\n", b"\n"):
            break
        key, _, value = line.decode("latin-1").partition(":")
        headers[key.strip().lower()] = value.strip()
    return lines[0].decode("latin-1").rstrip("\r\n"), headers, b"".join(lines)


def read_body_by_headers(fileobj, headers):
    te = headers.get("transfer-encoding", "").lower()
    if "chunked" in te:
        out = bytearray()
        while True:
            size_line = fileobj.readline()
            if not size_line:
                break
            out += size_line
            size = int(size_line.split(b";")[0].strip() or b"0", 16)
            if size == 0:
                # trailer + final CRLF
                while True:
                    trailer = fileobj.readline()
                    out += trailer
                    if trailer in (b"\r\n", b"\n", b""):
                        break
                break
            chunk = fileobj.read(size)
            out += chunk
            out += fileobj.read(2)  # CRLF after each chunk
        return bytes(out)
    length = int(headers.get("content-length", "0") or "0")
    return fileobj.read(length) if length > 0 else b""


def summarize(body: bytes):
    try:
        doc = json.loads(body.decode("utf-8"))
    except Exception:
        return {}
    out = {"message_type": doc.get("message_type"), "request_id": doc.get("request_id")}
    payload = doc.get("payload")
    if isinstance(payload, dict):
        out["challenge_id"] = payload.get("challenge_id")
        out["new_key_version"] = payload.get("new_key_version")
    return out


class Proxy:
    def __init__(self, args):
        self.listen = parse_addr(args.listen)
        self.upstream = parse_addr(args.upstream)
        self.drop_match = args.drop_match.encode() if args.drop_match else None
        self.drop_budget = args.drop_count
        self.log_path = args.log
        self.lock = threading.Lock()
        self.conn_seq = 0
        self.req_seq = 0
        self.log = open(self.log_path, "a", encoding="utf-8")

    def record(self, **fields):
        fields["ts"] = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + "Z"
        with self.lock:
            self.req_seq += 1
            fields["seq"] = self.req_seq
            line = json.dumps(fields, ensure_ascii=False)
            self.log.write(line + "\n")
            self.log.flush()
            print(line, flush=True)

    def serve(self):
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(self.listen)
        server.listen(16)
        print(f"[proxy] listening {self.listen} -> {self.upstream} "
              f"drop_match={self.drop_match!r} budget={self.drop_budget}", flush=True)
        while True:
            client, peer = server.accept()
            with self.lock:
                self.conn_seq += 1
                conn_id = self.conn_seq
            threading.Thread(target=self.handle, args=(client, conn_id), daemon=True).start()

    def handle(self, client, conn_id):
        client.settimeout(120)
        cfile = client.makefile("rb")
        upstream = None
        ufile = None
        try:
            while True:
                head = read_head(cfile)
                if head is None:
                    return
                first, headers, raw_head = head
                body = read_body_by_headers(cfile, headers)
                summary = summarize(body)
                method, path, _version = first.split(" ")
                host = headers.get("host")

                if upstream is None:
                    upstream = socket.create_connection(self.upstream, timeout=120)
                    ufile = upstream.makefile("rb")

                upstream.sendall(raw_head + body)
                resp_head = read_head(ufile)
                if resp_head is None:
                    # upstream closed a keep-alive connection: retry once on a fresh one
                    upstream.close()
                    upstream = socket.create_connection(self.upstream, timeout=120)
                    ufile = upstream.makefile("rb")
                    upstream.sendall(raw_head + body)
                    resp_head = read_head(ufile)
                status_line, resp_headers, raw_resp_head = resp_head
                status = int(status_line.split(" ")[1])
                resp_body = read_body_by_headers(ufile, resp_headers)

                drop = False
                if (self.drop_budget > 0 and self.drop_match is not None
                        and self.drop_match in body):
                    self.drop_budget -= 1
                    drop = True

                if drop:
                    # SEM has answered (rotation committed); swallow the response.
                    self.record(conn=conn_id, host=host, method=method, path=path,
                                summary=summary, sem_status=status, action="DROPPED_RESPONSE",
                                note="request forwarded, SEM response withheld from runner")
                    return  # closing the socket = "connection reset" for the runner
                self.record(conn=conn_id, host=host, method=method, path=path,
                            summary=summary, sem_status=status, action="relayed")
                client.sendall(raw_resp_head + resp_body)
                if headers.get("connection", "").lower() == "close":
                    return
        except (OSError, ValueError) as exc:
            self.record(conn=conn, event="proxy_error", error=f"{type(exc).__name__}: {exc}")
        finally:
            for sock in (client, upstream):
                try:
                    if sock is not None:
                        sock.close()
                except OSError:
                    pass


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--listen", required=True)
    parser.add_argument("--upstream", required=True)
    parser.add_argument("--log", required=True)
    parser.add_argument("--drop-match", default=None)
    parser.add_argument("--drop-count", type=int, default=0)
    args = parser.parse_args()
    Proxy(args).serve()


if __name__ == "__main__":
    main()
