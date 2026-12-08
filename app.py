"""
PacketPlain Backend Server.

Provides live Wi-Fi / VLAN packet capture via tshark (`-l -T ek` in promiscuous mode),
.pcap/.pcapng file analysis, educational scenario playback, bilingual EN/VI switching,
and real-time Server-Sent Events (SSE) streaming of plain-language explanations.
"""

from __future__ import annotations

import json
import mimetypes
import os
import queue
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

from explainer import SessionContext, explain_ek_packet
from pcap_fallback import parse_pcap_bytes
from scenarios import SCENARIOS, list_scenarios


BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"


def find_tshark() -> str | None:
    """Locate tshark executable on PATH or standard Windows install paths."""
    found = shutil.which("tshark")
    if found:
        return found
    for path in (r"C:\Program Files\Wireshark\tshark.exe", r"C:\Program Files (x86)\Wireshark\tshark.exe"):
        if os.path.isfile(path):
            return path
    return None


def detect_local_ips() -> set[str]:
    """Collect local IPv4/IPv6 addresses of this host."""
    ips: set[str] = {"127.0.0.1", "::1"}
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None):
            ips.add(info[4][0].split("%")[0])
    except OSError:
        pass
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("8.8.8.8", 80))
            ips.add(sock.getsockname()[0])
    except OSError:
        pass
    return ips


class CaptureManager:
    """Manages active capture subprocess, raw/explained packet history, language, and SSE."""

    def __init__(self) -> None:
        self.tshark_path = find_tshark()
        self.local_ips = detect_local_ips()
        self.base_local_ips = set(self.local_ips)
        self.lang = "en"
        self.promiscuous = True
        self.ctx = SessionContext(local_ips=set(self.local_ips))
        self.lock = threading.Lock()
        self.raw_docs: list[dict[str, Any]] = []
        self.packets: list[dict[str, Any]] = []
        self.subscribers: list[queue.Queue[dict[str, Any]]] = []
        self.proc: subprocess.Popen[str] | None = None
        self.capturing = False
        self.active_interface = ""
        self.max_packets = 2000

    def list_interfaces(self) -> list[dict[str, str]]:
        """Return available network interfaces from tshark -D."""
        if not self.tshark_path:
            return []
        try:
            out = subprocess.check_output(
                [self.tshark_path, "-D"],
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=5,
            )
        except (OSError, subprocess.SubprocessError):
            return []

        excluded_extcap = (
            "etwdump",
            "wifidump",
            "ciscodump",
            "sshdump",
            "udpdump",
            "dpauxmon",
            "randpkt",
            "dbus-",
            "sdjournal",
        )
        interfaces: list[dict[str, str]] = []
        for line in out.splitlines():
            m = re.match(r"^\s*(\d+)\.\s+([^\s]+)\s*(?:\((.+)\))?\s*$", line)
            if not m:
                continue
            idx, dev, desc = m.group(1), m.group(2), (m.group(3) or m.group(2)).strip()
            dev_low = dev.lower()
            if any(token in dev_low for token in excluded_extcap):
                continue
            interfaces.append({"id": dev, "index": idx, "name": desc})

        def sort_key(item: dict[str, str]) -> tuple[int, str]:
            low = item["name"].lower()
            dev_low = item["id"].lower()
            if "wi-fi" in low or "wifi" in low or dev_low.startswith("wlan"):
                return (0, low)
            if ("ethernet" in low or dev_low.startswith(("eth", "enp", "ens"))) and "vethernet" not in low:
                return (1, low)
            if dev_low == "any":
                return (2, low)
            if "loopback" in low or dev_low == "lo":
                return (3, low)
            return (4, low)

        interfaces.sort(key=sort_key)
        return interfaces

    def subscribe(self) -> queue.Queue[dict[str, Any]]:
        q: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=500)
        with self.lock:
            self.subscribers.append(q)
        return q

    def unsubscribe(self, q: queue.Queue[dict[str, Any]]) -> None:
        with self.lock:
            if q in self.subscribers:
                self.subscribers.remove(q)

    def _broadcast(self, event: str, payload: Any) -> None:
        msg = {"event": event, "data": payload}
        with self.lock:
            subs = list(self.subscribers)
        for q in subs:
            try:
                q.put_nowait(msg)
            except queue.Full:
                pass

    def _reexplain_all_locked(self) -> None:
        new_ctx = SessionContext(local_ips=set(self.base_local_ips))
        new_packets = [explain_ek_packet(doc, new_ctx, lang=self.lang) for doc in self.raw_docs]
        self.ctx = new_ctx
        self.packets = new_packets

    def set_lang(self, lang: str) -> dict[str, Any]:
        new_lang = "vi" if lang == "vi" else "en"
        with self.lock:
            prev_lang = self.lang
            self.lang = new_lang
            try:
                self._reexplain_all_locked()
            except Exception:
                self.lang = prev_lang
                raise
            packets = list(self.packets)
            devices = self._devices_locked()
        return {
            "ok": True,
            "lang": new_lang,
            "packets": packets,
            "devices": devices,
            "scenarios": list_scenarios(new_lang),
        }

    def _devices_locked(self) -> list[dict[str, Any]]:
        devs = list(self.ctx.devices.values())
        devs.sort(key=lambda d: (not d["is_self"], not d["is_router"], -d["packet_count"]))
        return devs

    def clear(self) -> None:
        with self.lock:
            self.base_local_ips = set(self.local_ips)
            self.raw_docs.clear()
            self.packets.clear()
            self.ctx = SessionContext(local_ips=set(self.base_local_ips))
        self._broadcast("cleared", {"ok": True})

    def _append_raw(self, raw_doc: dict[str, Any]) -> None:
        with self.lock:
            explained = explain_ek_packet(raw_doc, self.ctx, lang=self.lang)
            if len(self.raw_docs) >= self.max_packets:
                self.raw_docs.pop(0)
                self.packets.pop(0)
            self.raw_docs.append(raw_doc)
            self.packets.append(explained)
            devices = self._devices_locked()
        self._broadcast("packet", {"packet": explained, "devices": devices})

    def start_capture(self, interface: str, bpf_filter: str = "", promiscuous: bool = True) -> tuple[bool, str]:
        if not self.tshark_path:
            return False, (
                "tshark.exe was not found. You can still open .pcap files or explore built-in examples."
                if self.lang == "en"
                else "Không tìm thấy tshark.exe. Bạn vẫn có thể mở file .pcap hoặc xem ví dụ mẫu."
            )
        self.stop_capture()

        # Promiscuous mode (omitting -p) listens to all visible traffic on the Wi-Fi / VLAN,
        # not just packets addressed to this machine. Passing -p restricts capture to this host only.
        cmd = [self.tshark_path, "-i", interface, "-l", "-T", "ek"]
        if not promiscuous:
            cmd.append("-p")
        if bpf_filter.strip():
            cmd.extend(["-f", bpf_filter.strip()])

        try:
            creation_flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
                creationflags=creation_flags,
            )
        except OSError as exc:
            return False, f"Failed to start capture: {exc}"

        with self.lock:
            self.proc = proc
            self.capturing = True
            self.promiscuous = promiscuous
            self.active_interface = interface

        self._broadcast("status", {"capturing": True, "interface": interface, "promiscuous": promiscuous})
        threading.Thread(target=self._read_tshark_stdout, args=(proc,), daemon=True).start()
        return True, "Live Wi-Fi / VLAN capture active" if promiscuous else "Live device capture active"

    def stop_capture(self) -> None:
        with self.lock:
            proc = self.proc
            self.proc = None
            was_capturing = self.capturing
            self.capturing = False
        if proc and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=2)
            except (OSError, subprocess.SubprocessError):
                proc.kill()
        if was_capturing:
            self._broadcast("status", {"capturing": False, "interface": "", "promiscuous": self.promiscuous})

    def _read_tshark_stdout(self, proc: subprocess.Popen[str]) -> None:
        assert proc.stdout is not None
        try:
            for line in proc.stdout:
                line = line.strip()
                if not line or line.startswith('{"index"'):
                    continue
                try:
                    doc = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(doc, dict) or "layers" not in doc:
                    continue
                try:
                    self._append_raw(doc)
                except Exception:  # noqa: BLE001
                    # Never let one malformed packet tear down the live capture loop.
                    continue
        finally:
            changed = False
            with self.lock:
                if self.proc is proc:
                    self.capturing = False
                    self.proc = None
                    changed = True
            if changed:
                self._broadcast("status", {"capturing": False, "interface": "", "promiscuous": self.promiscuous})

    def load_scenario(self, scenario_id: str) -> dict[str, Any]:
        if scenario_id not in SCENARIOS:
            raise KeyError(f"Unknown scenario '{scenario_id}'")
        self.stop_capture()
        sc = SCENARIOS[scenario_id]
        with self.lock:
            self.base_local_ips = {sc["local_ip"]}
            self.raw_docs = list(sc["packets"])
            self._reexplain_all_locked()
            packets = list(self.packets)
            devices = self._devices_locked()
        self._broadcast("bulk_loaded", {"count": len(packets)})
        return {"packets": packets, "devices": devices}

    def load_pcap_bytes(self, raw_bytes: bytes, filename: str) -> dict[str, Any]:
        self.stop_capture()
        docs: list[dict[str, Any]] = []
        if self.tshark_path:
            suffix = Path(filename).suffix or ".pcapng"
            with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp:
                tmp.write(raw_bytes)
                tmp_path = tmp.name
            try:
                out = subprocess.check_output(
                    [self.tshark_path, "-r", tmp_path, "-T", "ek"],
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=20,
                )
                for line in out.splitlines():
                    line = line.strip()
                    if not line or line.startswith('{"index"'):
                        continue
                    try:
                        doc = json.loads(line)
                        if "layers" in doc:
                            docs.append(doc)
                    except json.JSONDecodeError:
                        continue
            finally:
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
        else:
            docs = parse_pcap_bytes(raw_bytes)

        with self.lock:
            self.base_local_ips = set(self.local_ips)
            self.raw_docs = docs[: self.max_packets]
            self._reexplain_all_locked()
            packets = list(self.packets)
            devices = self._devices_locked()
        self._broadcast("bulk_loaded", {"count": len(packets)})
        return {"packets": packets, "devices": devices}

    def snapshot(self) -> dict[str, Any]:
        with self.lock:
            return {
                "lang": self.lang,
                "capturing": self.capturing,
                "promiscuous": self.promiscuous,
                "interface": self.active_interface,
                "tshark_available": bool(self.tshark_path),
                "local_ips": sorted(self.base_local_ips),
                "packets": list(self.packets),
                "devices": self._devices_locked(),
            }


MANAGER = CaptureManager()


class PacketPlainHandler(BaseHTTPRequestHandler):
    """HTTP request handler serving the UI and packet-analysis API."""

    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_json(self, status: int, data: Any) -> None:
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return {}
        return json.loads(self.rfile.read(length).decode("utf-8"))

    def do_GET(self) -> None:  # noqa: N802
        path = urlparse(self.path).path

        if path == "/api/bootstrap":
            snap = MANAGER.snapshot()
            snap["interfaces"] = MANAGER.list_interfaces()
            snap["scenarios"] = list_scenarios(snap["lang"])
            self._send_json(HTTPStatus.OK, snap)
            return

        if path == "/api/export":
            snap = MANAGER.snapshot()
            body = json.dumps(snap["packets"], ensure_ascii=False, indent=2).encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Disposition", 'attachment; filename="packetplain-explained.json"')
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if path == "/api/stream":
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "keep-alive")
            self.end_headers()

            q = MANAGER.subscribe()
            try:
                self.wfile.write(b": connected\n\n")
                self.wfile.flush()
                while True:
                    try:
                        msg = q.get(timeout=15)
                        payload = f"event: {msg['event']}\ndata: {json.dumps(msg['data'], ensure_ascii=False)}\n\n"
                        self.wfile.write(payload.encode("utf-8"))
                        self.wfile.flush()
                    except queue.Empty:
                        self.wfile.write(b": keepalive\n\n")
                        self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
                pass
            finally:
                MANAGER.unsubscribe(q)
            return

        rel = "index.html" if path in ("/", "") else path.lstrip("/")
        target = (STATIC_DIR / rel).resolve()
        if not str(target).startswith(str(STATIC_DIR.resolve())) or not target.is_file():
            self.send_error(HTTPStatus.NOT_FOUND, "Not Found")
            return

        mime, _ = mimetypes.guess_type(str(target))
        content = target.read_bytes()
        self.send_response(HTTPStatus.OK)
        ctype = f"{mime or 'application/octet-stream'}; charset=utf-8" if (mime or "").startswith("text/") or mime == "application/javascript" else (mime or "application/octet-stream")
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(content)

    def do_POST(self) -> None:  # noqa: N802
        path = urlparse(self.path).path

        try:
            if path == "/api/lang":
                body = self._read_json_body()
                res = MANAGER.set_lang(str(body.get("lang", "en")))
                self._send_json(HTTPStatus.OK, res)
                return

            if path == "/api/capture/start":
                body = self._read_json_body()
                iface = str(body.get("interface", "")).strip()
                bpf = str(body.get("filter", "")).strip()
                promiscuous = bool(body.get("promiscuous", True))
                if not iface:
                    err = "Vui lòng chọn card mạng." if MANAGER.lang == "vi" else "Please select a network adapter."
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": err})
                    return
                ok, msg = MANAGER.start_capture(iface, bpf, promiscuous=promiscuous)
                self._send_json(HTTPStatus.OK if ok else HTTPStatus.BAD_REQUEST, {"ok": ok, "message": msg})
                return

            if path == "/api/capture/stop":
                MANAGER.stop_capture()
                self._send_json(HTTPStatus.OK, {"ok": True})
                return

            if path == "/api/packets/clear":
                MANAGER.clear()
                self._send_json(HTTPStatus.OK, {"ok": True})
                return

            if path.startswith("/api/scenarios/"):
                sc_id = path.split("/")[-1]
                try:
                    res = MANAGER.load_scenario(sc_id)
                    self._send_json(HTTPStatus.OK, {"ok": True, **res})
                except KeyError as exc:
                    self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": str(exc)})
                return

            if path == "/api/upload":
                length = int(self.headers.get("Content-Length", "0"))
                if length <= 0 or length > 25 * 1024 * 1024:
                    err = "Kích thước tệp không hợp lệ (tối đa 25 MB)." if MANAGER.lang == "vi" else "Invalid file size (max 25 MB)."
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": err})
                    return
                raw_bytes = self.rfile.read(length)
                filename = Path(unquote(self.headers.get("X-Filename", "capture.pcapng"))).name or "capture.pcapng"
                try:
                    res = MANAGER.load_pcap_bytes(raw_bytes, filename)
                    self._send_json(HTTPStatus.OK, {"ok": True, **res})
                except Exception as exc:  # noqa: BLE001
                    err = f"Không đọc được file PCAP: {exc}" if MANAGER.lang == "vi" else f"Could not read PCAP file: {exc}"
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": err})
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "API endpoint not found"})
        except (BrokenPipeError, ConnectionResetError):
            return
        except Exception as exc:  # noqa: BLE001
            try:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": str(exc)})
            except OSError:
                return


class PacketPlainServer(ThreadingHTTPServer):
    """HTTP server binding cleanly across Windows and Linux/Docker."""

    allow_reuse_address = os.name != "nt"

    def server_bind(self) -> None:
        if os.name == "nt" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()


def _ensure_stdio() -> None:
    """Redirect None stdout/stderr to packetplain.log when launched via pythonw.exe."""
    if sys.stdout is not None and sys.stderr is not None:
        return
    try:
        log_file = open(BASE_DIR / "packetplain.log", "w", encoding="utf-8", buffering=1)  # noqa: SIM115
    except OSError:
        log_file = open(os.devnull, "w", encoding="utf-8")  # noqa: SIM115
    if sys.stdout is None:
        sys.stdout = log_file
    if sys.stderr is None:
        sys.stderr = log_file


def main() -> None:
    _ensure_stdio()
    bind_host = os.environ.get("HOST", "127.0.0.1")
    base_port = int(os.environ.get("PORT", "8765"))
    if os.environ.get("NO_AUTO_CAPTURE") != "1":
        ifaces = MANAGER.list_interfaces()
        if ifaces:
            ok, msg = MANAGER.start_capture(ifaces[0]["id"], promiscuous=True)
            print(f"Auto-capture on '{ifaces[0]['name']}': {ok} ({msg})")
        else:
            print("No live capture adapter detected; ready for PCAP files or Examples.")

    server: PacketPlainServer | None = None
    port = base_port
    for candidate in range(base_port, base_port + 15):
        try:
            server = PacketPlainServer((bind_host, candidate), PacketPlainHandler)
            port = candidate
            break
        except OSError:
            continue

    if server is None:
        raise RuntimeError(f"Could not bind any port in range {base_port}-{base_port + 14}")

    url = f"http://127.0.0.1:{port}"
    print(f"PacketPlain is running at {url}")
    if os.environ.get("NO_BROWSER") != "1":
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping PacketPlain...")
    finally:
        MANAGER.stop_capture()
        server.server_close()


if __name__ == "__main__":
    main()
