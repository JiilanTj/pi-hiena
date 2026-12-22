"""Hiena mitmproxy addon: streams captured HTTP flows, WebSocket frames, and drop stats over a unix socket.

Loaded by the Hiena service through `mitmdump --scripts`. All socket writes happen on one background thread with
a bounded queue so a slow or stalled service never blocks proxied traffic; overflow drops are counted and reported
in periodic stats envelopes. Configuration comes from the environment set by the Hiena service:
HIENA_PROXY_SOCKET, HIENA_PROXY_CAPTURE_CAP, HIENA_PROXY_QUEUE_LIMIT.
"""

import base64
import json
import os
import queue
import socket
import threading
import time

from mitmproxy import http

PROTOCOL_VERSION = 1
SOCKET_PATH = os.environ.get("HIENA_PROXY_SOCKET", "")
CAPTURE_CAP = int(os.environ.get("HIENA_PROXY_CAPTURE_CAP", str(32 * 1024 * 1024)))
QUEUE_LIMIT = int(os.environ.get("HIENA_PROXY_QUEUE_LIMIT", "256"))


def _encode_headers(headers) -> list:
    try:
        items = headers.items(multi=True)
    except Exception:
        items = headers.items()
    result = []
    for name, value in items:
        if isinstance(name, bytes):
            name = name.decode("utf-8", "replace")
        if isinstance(value, bytes):
            value = value.decode("utf-8", "replace")
        result.append([str(name), str(value)])
    return result


def _content(message) -> bytes:
    if message is None:
        return b""
    try:
        content = message.get_content(strict=False)
        if content is not None:
            return content
    except Exception:
        pass
    raw = getattr(message, "raw_content", None)
    return raw or b""


def _attach_body(target: dict, content: bytes) -> None:
    if not content:
        return
    size = len(content)
    truncated = size > CAPTURE_CAP
    target["bodyBase64"] = base64.b64encode(content[:CAPTURE_CAP]).decode("ascii")
    target["bodySize"] = size
    target["bodyTruncated"] = truncated


def _mime(response) -> str | None:
    if response is None:
        return None
    value = response.headers.get("content-type")
    if not value:
        return None
    mime = str(value).split(";")[0].strip().lower()
    return mime or None


def _start_ms(flow: http.HTTPFlow) -> int:
    started = getattr(flow.request, "timestamp_start", None)
    if started is None:
        return int(time.time() * 1000)
    return int(started * 1000)


def _duration_ms(flow: http.HTTPFlow) -> int:
    started = getattr(flow.request, "timestamp_start", None)
    if started is None:
        return 0
    ended = None
    if flow.response is not None:
        ended = getattr(flow.response, "timestamp_end", None)
    if ended is None:
        ended = time.time()
    return max(0, int((ended - started) * 1000))


class _Sender:
    def __init__(self) -> None:
        self.queue: queue.Queue = queue.Queue(maxsize=QUEUE_LIMIT)
        self.dropped = 0
        self.lock = threading.Lock()
        self.stop_event = threading.Event()
        self.thread = threading.Thread(target=self._run, name="hiena-proxy-sender", daemon=True)
        self.thread.start()

    def enqueue(self, envelope: dict) -> None:
        try:
            self.queue.put_nowait(envelope)
        except queue.Full:
            with self.lock:
                self.dropped += 1

    def stop(self) -> None:
        self.stop_event.set()
        try:
            self.queue.put_nowait(None)
        except queue.Full:
            pass

    def _dropped(self) -> int:
        with self.lock:
            return self.dropped

    def _connect(self):
        if SOCKET_PATH == "":
            return None
        while not self.stop_event.is_set():
            conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                conn.connect(SOCKET_PATH)
                return conn
            except OSError:
                try:
                    conn.close()
                except OSError:
                    pass
                if self.stop_event.wait(0.1):
                    return None
        return None

    def _send(self, conn, envelope: dict, count_drop: bool) -> bool:
        try:
            payload = json.dumps(envelope, separators=(",", ":")).encode("utf-8") + b"\n"
            conn.sendall(payload)
            return True
        except OSError:
            if count_drop:
                with self.lock:
                    self.dropped += 1
            return False

    def _run(self) -> None:
        conn = None
        last_stats = 0.0
        while not self.stop_event.is_set():
            if conn is None:
                conn = self._connect()
                if conn is None:
                    if self.stop_event.wait(0.2):
                        break
                    continue
                if not self._send(conn, {"type": "hello", "version": PROTOCOL_VERSION, "pid": os.getpid()}, False):
                    conn.close()
                    conn = None
                    continue
            envelope = None
            try:
                envelope = self.queue.get(timeout=0.5)
            except queue.Empty:
                pass
            if envelope is not None:
                if not self._send(conn, envelope, True):
                    conn.close()
                    conn = None
                    continue
            now = time.monotonic()
            if now - last_stats >= 0.5:
                last_stats = now
                if not self._send(
                    conn,
                    {"type": "stats", "droppedFlows": self._dropped(), "queueDepth": self.queue.qsize()},
                    False,
                ):
                    conn.close()
                    conn = None
        if conn is not None:
            try:
                conn.close()
            except OSError:
                pass


class HienaAddon:
    def __init__(self) -> None:
        self.sender = _Sender()
        self._ws_counter = 0

    def _flow_payload(self, flow: http.HTTPFlow) -> dict:
        request = flow.request
        url = request.pretty_url
        if url.startswith("ws://"):
            url = "http://" + url[len("ws://") :]
        elif url.startswith("wss://"):
            url = "https://" + url[len("wss://") :]
        body_request: dict = {
            "method": request.method,
            "url": url,
            "httpVersion": getattr(request, "http_version", None),
            "headers": _encode_headers(request.headers),
        }
        _attach_body(body_request, _content(request))
        response_payload = None
        if flow.response is not None:
            response = flow.response
            response_payload = {
                "status": response.status_code,
                "httpVersion": getattr(response, "http_version", None),
                "mime": _mime(response),
                "headers": _encode_headers(response.headers),
            }
            _attach_body(response_payload, _content(response))
        return {
            "startedAt": _start_ms(flow),
            "durationMs": _duration_ms(flow),
            "request": body_request,
            "response": response_payload,
            "error": None,
        }

    def _ensure_ws_key(self, flow: http.HTTPFlow) -> str | None:
        key = getattr(flow, "_hiena_ws_key", None)
        if key is not None:
            return key
        if flow.response is None:
            return None
        self._ws_counter += 1
        key = f"ws{self._ws_counter}"
        flow._hiena_ws_key = key
        self.sender.enqueue({"type": "ws_open", "key": key, "flow": self._flow_payload(flow)})
        return key

    def response(self, flow: http.HTTPFlow) -> None:
        if getattr(flow, "_hiena_sent", False):
            return
        if flow.response is not None and flow.response.status_code == 101:
            self._ensure_ws_key(flow)
            flow._hiena_sent = True
            return
        flow._hiena_sent = True
        self.sender.enqueue({"type": "flow", "flow": self._flow_payload(flow)})

    def error(self, flow: http.HTTPFlow) -> None:
        if getattr(flow, "_hiena_sent", False):
            return
        flow._hiena_sent = True
        payload = self._flow_payload(flow)
        error = getattr(flow, "error", None)
        message = str(getattr(error, "msg", error) if error is not None else "proxy error")
        payload["error"] = {"code": "protocol_error", "message": message}
        self.sender.enqueue({"type": "flow", "flow": payload})

    def websocket_message(self, flow: http.HTTPFlow) -> None:
        key = self._ensure_ws_key(flow)
        if key is None:
            return
        if flow.websocket is None or len(flow.websocket.messages) == 0:
            return
        message = flow.websocket.messages[-1]
        content = bytes(message.content)
        size = len(content)
        envelope = {
            "type": "ws_message",
            "key": key,
            "direction": "sent" if message.from_client else "received",
            "atMs": int((message.timestamp or time.time()) * 1000),
            "opcode": "text" if message.is_text else "binary",
            "size": size,
            "truncated": size > CAPTURE_CAP,
        }
        if size > 0:
            envelope["bodyBase64"] = base64.b64encode(content[:CAPTURE_CAP]).decode("ascii")
        self.sender.enqueue(envelope)

    def websocket_end(self, flow: http.HTTPFlow) -> None:
        if not hasattr(flow, "_hiena_ws_key"):
            self._ensure_ws_key(flow)

    def done(self) -> None:
        self.sender.stop()


addons = [HienaAddon()]
