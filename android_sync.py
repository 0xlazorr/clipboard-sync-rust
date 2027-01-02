#!/usr/bin/env python3
"""
Secure Clipboard Sync Daemon (Android / Termux)
Features:
- Explicit Finite State Machines (SyncEngineFSM, ClipboardItemFSM)
- Authenticated symmetric payload encryption (HMAC-SHA256 + CTR keystream with subkeys)
- Bounded replay protection cache and DoS-resistant framed TCP server
- UDP LAN auto-discovery with fresh authenticated beacons and peer-port propagation
- Pending-retry backoff so clipboard copies made while offline sync automatically on reconnect
- Exact whitespace preservation to prevent echo loops with Linux peers
- Privacy-first sanitized logging and memory zeroization
"""

from datetime import datetime
import ipaddress
import json
import math
import os
import secrets
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from typing import List, Optional, Tuple

try:
    from protocol import (
        ClipboardItemFSM,
        ClipboardItemState,
        MAX_PAYLOAD_SIZE,
        PACKET_HEADER_SIZE,
        PKT_DISCOVERY,
        PKT_DISCOVERY_ACK,
        PKT_IMAGE,
        PKT_TEXT,
        ReplayCache,
        StateTransitionError,
        SyncEngineFSM,
        SyncEngineState,
        derive_master_key,
        full_hash,
        pack_packet,
        parse_and_validate_header,
        sanitize_hash,
        unpack_packet,
        zeroize_bytearray,
    )
except ImportError:
    print("[-] protocol.py not found in the current directory.")
    print("[-] Please ensure protocol.py is present alongside android_sync.py.")
    sys.exit(1)

CONFIG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.json")
PLACEHOLDER_SECRET = "REPLACE_WITH_YOUR_SHARED_SECRET_KEY"
MIN_RECOMMENDED_SECRET_LEN = 16
MAX_CONCURRENT_CONNECTIONS = 8
MAX_TRANSFER_SECONDS = 30.0
RECV_CHUNK_SIZE = 65536
MAX_CONSECUTIVE_ACCEPT_ERRORS = 20
MAX_DISCOVERY_PAYLOAD_BYTES = 2048
MIN_RETRY_BACKOFF_SECS = 2.0
MAX_RETRY_BACKOFF_SECS = 30.0


def _write_secure_json(path: str, data: dict) -> None:
    """Atomically write JSON configuration with restrictive 0600 permissions."""
    parent = os.path.dirname(os.path.abspath(path)) or "."
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".config.", suffix=".tmp", dir=parent)
    try:
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=4)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _check_config_permissions(path: str) -> None:
    try:
        st = os.stat(path)
        mode = stat.S_IMODE(st.st_mode)
        if mode & 0o077:
            print(
                f"[!] Security warning: {path} has permissive mode {oct(mode)}. "
                f"Restrict it with: chmod 600 {shlex.quote(path)}"
            )
    except OSError:
        pass


def _is_valid_peer_ip(ip_str: str) -> bool:
    if not ip_str or not isinstance(ip_str, str):
        return False
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    if addr.is_unspecified or addr.is_multicast:
        return False
    return True


def _validate_port(value, default: int, name: str) -> int:
    try:
        port = int(value)
    except (TypeError, ValueError):
        print(f"[!] Invalid {name}; falling back to {default}.")
        return default
    if not (1 <= port <= 65535):
        print(f"[!] Out-of-range {name} ({port}); falling back to {default}.")
        return default
    return port


def _validate_poll_interval(value, default: float = 1.5) -> float:
    try:
        interval = float(value)
    except (TypeError, ValueError):
        return default
    if not math.isfinite(interval) or interval < 0.1:
        return max(0.1, default)
    return min(interval, 3600.0)


def load_or_create_config(config_path: str = CONFIG_PATH) -> dict:
    default_config = {
        "secret_key": "",
        "peer_ip": "",
        "port": 9999,
        "discovery_port": 9998,
        "enable_discovery": True,
        "poll_interval": 1.5,
    }

    if not os.path.exists(config_path):
        _write_secure_json(config_path, default_config)
        print(f"[!] Created template {config_path} (mode 0600). Populate 'secret_key' from your Linux host.")
        return default_config

    _check_config_permissions(config_path)

    with open(config_path, "r", encoding="utf-8") as f:
        config = json.load(f)
    if not isinstance(config, dict):
        raise ValueError("Configuration root must be a JSON object")

    changed = False
    for key, default_val in (
        ("discovery_port", 9998),
        ("enable_discovery", True),
        ("port", 9999),
        ("poll_interval", 1.5),
        ("peer_ip", ""),
    ):
        if key not in config:
            config[key] = default_val
            changed = True
    if changed:
        _write_secure_json(config_path, config)
    return config


def check_termux_environment() -> dict:
    status = {
        "has_clipboard_get": shutil.which("termux-clipboard-get") is not None,
        "has_clipboard_set": shutil.which("termux-clipboard-set") is not None,
        "has_notification": shutil.which("termux-notification") is not None,
        "has_open": shutil.which("termux-open") is not None,
    }

    if not status["has_clipboard_set"]:
        print("[!] Warning: 'termux-clipboard-set' not detected.")
        print("[!] Run: 'pkg install termux-api' and verify the Termux:API app is installed.")

    return status


def show_notification(title: str, content: str, action_cmd: Optional[str] = None) -> None:
    if not shutil.which("termux-notification"):
        return
    cmd = ["termux-notification", "-t", title, "-c", content, "--id", "clipboard_sync_notif"]
    if action_cmd:
        cmd += ["--action", action_cmd]
    try:
        subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=3.0,
            check=False,
        )
    except Exception:
        pass


def get_android_clipboard() -> Tuple[Optional[str], Optional[bytes]]:
    if not shutil.which("termux-clipboard-get"):
        return None, None
    try:
        res = subprocess.run(
            ["termux-clipboard-get"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=2.0,
            check=False,
        )
        if res.returncode == 0 and res.stdout:
            if len(res.stdout) > MAX_PAYLOAD_SIZE:
                print(f"[!] Local Android clipboard exceeds {MAX_PAYLOAD_SIZE} bytes; skipping sync.")
                return None, None
            return "text", res.stdout
    except Exception:
        pass
    return None, None


def _write_image_file(path: str, data: bytes, restrict_mode: bool = False) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    mode = 0o600 if restrict_mode else 0o640
    fd = os.open(path, flags, mode)
    fd_owned = True
    try:
        f = os.fdopen(fd, "wb")
        fd_owned = False
        with f:
            f.write(data)
    finally:
        if fd_owned:
            try:
                os.close(fd)
            except OSError:
                pass


def set_android_clipboard(clip_type: str, data: bytes) -> bool:
    if not data or len(data) > MAX_PAYLOAD_SIZE:
        return False

    if clip_type == "text":
        if not shutil.which("termux-clipboard-set"):
            return False
        proc = None
        try:
            proc = subprocess.Popen(
                ["termux-clipboard-set"],
                stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            proc.communicate(input=data, timeout=3.0)
            if proc.returncode == 0:
                show_notification("Clipboard Synced", f"Received text ({len(data)} bytes)")
                return True
            return False
        except subprocess.TimeoutExpired:
            if proc is not None:
                proc.kill()
                try:
                    proc.wait(timeout=2.0)
                except Exception:
                    pass
            print("[-] Timed out setting Android clipboard.")
            return False
        except Exception as e:
            if proc is not None and proc.poll() is None:
                proc.kill()
                try:
                    proc.wait(timeout=1.0)
                except Exception:
                    pass
            print(f"[-] Failed to set Android clipboard: {e}")
            return False

    if clip_type == "image":
        now = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
        suffix = secrets.token_hex(4)
        file_basename = f"sync_{now}_{suffix}.png"
        sync_dir = "/sdcard/Pictures/Clipboard_Sync"
        filename = os.path.join(sync_dir, file_basename)
        try:
            os.makedirs(sync_dir, exist_ok=True)
            _write_image_file(filename, data, restrict_mode=False)
            action = f"termux-open {shlex.quote(filename)}" if shutil.which("termux-open") else None
            show_notification(
                title="Clipboard Synced (Image)",
                content=f"Saved image to Pictures/Clipboard_Sync/{file_basename}",
                action_cmd=action,
            )
            return True
        except Exception:
            fallback = os.path.expanduser(f"~/{file_basename}")
            try:
                _write_image_file(fallback, data, restrict_mode=True)
                show_notification("Clipboard Synced (Image)", f"Saved to ~/{file_basename}")
                return True
            except Exception:
                return False

    return False


class AndroidClipboardDaemon:
    def __init__(self, config: dict):
        if not isinstance(config, dict):
            raise ValueError("Config must be a dictionary")

        secret = str(config.get("secret_key", "")).strip()
        if not secret or secret.upper() == PLACEHOLDER_SECRET:
            print("[!] FATAL: 'secret_key' is empty or still set to the placeholder value in config.json!")
            print("[!] Copy the shared secret key from your Linux host into config.json on this device.")
            sys.exit(1)

        if len(secret) < MIN_RECOMMENDED_SECRET_LEN:
            print(
                f"[!] Security warning: 'secret_key' is shorter than {MIN_RECOMMENDED_SECRET_LEN} characters."
            )

        self.config = {k: v for k, v in config.items() if k != "secret_key"}
        self.key = bytearray(derive_master_key(secret))
        del secret

        self.fsm = SyncEngineFSM()
        self.replay_cache = ReplayCache()
        self.env_status = check_termux_environment()
        self.instance_id = secrets.token_hex(16)

        raw_peer_ip = str(config.get("peer_ip", "")).strip()
        self.peer_ip = str(ipaddress.ip_address(raw_peer_ip)) if _is_valid_peer_ip(raw_peer_ip) else ""
        self.port = _validate_port(config.get("port", 9999), 9999, "port")
        self.peer_port = _validate_port(config.get("peer_port", self.port), self.port, "peer_port")
        self.discovery_port = _validate_port(config.get("discovery_port", 9998), 9998, "discovery_port")
        self.enable_discovery = bool(config.get("enable_discovery", True))
        self.poll_interval = _validate_poll_interval(config.get("poll_interval", 1.5), 1.5)

        self.last_synced_hash: Optional[str] = None
        self._failed_hash: Optional[str] = None
        self._next_retry_at: float = 0.0
        self._retry_backoff: float = MIN_RETRY_BACKOFF_SECS

        self.state_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._conn_semaphore = threading.BoundedSemaphore(MAX_CONCURRENT_CONNECTIONS)
        self._threads: List[threading.Thread] = []

    def is_active(self) -> bool:
        return not self.fsm.is_stopped and not self._stop_event.is_set()

    def request_shutdown(self, reason: str = "Shutdown requested") -> None:
        self._stop_event.set()
        self.fsm.try_transition_to(SyncEngineState.STOPPED, reason)

    def close(self) -> None:
        self.request_shutdown("Daemon closing")
        zeroize_bytearray(self.key)

    def get_peer(self) -> Tuple[str, int]:
        with self.state_lock:
            return self.peer_ip, self.peer_port

    def update_known_peer(self, new_ip: str, new_port: Optional[int] = None, source: str = "discovery") -> bool:
        if not _is_valid_peer_ip(new_ip):
            return False
        normalized_ip = str(ipaddress.ip_address(new_ip.strip()))
        with self.state_lock:
            old_ip = self.peer_ip
            old_port = self.peer_port
            target_port = (
                new_port
                if isinstance(new_port, int) and 1 <= new_port <= 65535
                else self.peer_port
            )
            if old_ip != normalized_ip or old_port != target_port:
                print(
                    f"[+] Peer updated via {source}: {normalized_ip}:{target_port} "
                    f"(was {old_ip or 'unset'}:{old_port})"
                )
                self.peer_ip = normalized_ip
                self.peer_port = target_port
            self._next_retry_at = 0.0
            self._retry_backoff = MIN_RETRY_BACKOFF_SECS

        if self.fsm.current_state in (SyncEngineState.DISCOVERING, SyncEngineState.ERROR):
            self.fsm.try_transition_to(SyncEngineState.READY, f"Discovered peer {normalized_ip}")
        return True

    def _parse_discovery_payload(self, payload: bytes) -> Optional[dict]:
        if len(payload) > MAX_DISCOVERY_PAYLOAD_BYTES:
            return None
        try:
            meta = json.loads(payload.decode("utf-8"))
        except Exception:
            return None
        if not isinstance(meta, dict):
            return None
        if meta.get("instance_id") == self.instance_id or meta.get("node_id") == self.instance_id:
            return None
        return meta

    def run_discovery_listener(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        try:
            sock.bind(("0.0.0.0", self.discovery_port))
            sock.settimeout(1.0)
            print(f"[+] Android UDP Discovery listener active on port {self.discovery_port}")
        except Exception as e:
            print(f"[-] Failed to bind discovery port {self.discovery_port}: {e}")
            sock.close()
            return

        consecutive_errors = 0
        try:
            while self.is_active():
                try:
                    data, addr = sock.recvfrom(4096)
                    consecutive_errors = 0
                except socket.timeout:
                    continue
                except OSError as e:
                    if not self.is_active():
                        break
                    consecutive_errors += 1
                    print(f"[-] Discovery listener error: {e}")
                    if consecutive_errors >= MAX_CONSECUTIVE_ACCEPT_ERRORS:
                        break
                    self._stop_event.wait(0.5)
                    continue

                pkt_type, payload, err = unpack_packet(self.key, data, replay_cache=self.replay_cache)
                if err or payload is None or pkt_type not in (PKT_DISCOVERY, PKT_DISCOVERY_ACK):
                    continue

                meta = self._parse_discovery_payload(payload)
                if meta is None:
                    continue

                advertised_port = meta.get("port")
                peer_port = advertised_port if isinstance(advertised_port, int) and 1 <= advertised_port <= 65535 else None
                peer_addr = addr[0]
                if not self.update_known_peer(peer_addr, new_port=peer_port, source="UDP beacon"):
                    continue

                if pkt_type == PKT_DISCOVERY:
                    try:
                        ack_payload = json.dumps({
                            "role": "android",
                            "status": "ack",
                            "port": self.port,
                            "instance_id": self.instance_id,
                        }).encode("utf-8")
                        ack_pkt = pack_packet(self.key, PKT_DISCOVERY_ACK, ack_payload)
                        sock.sendto(ack_pkt, (peer_addr, self.discovery_port))
                    except Exception:
                        pass
        finally:
            sock.close()

    def run_discovery_beacon(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        beacon_payload = json.dumps({
            "role": "android",
            "port": self.port,
            "instance_id": self.instance_id,
        }).encode("utf-8")

        try:
            while self.is_active():
                try:
                    bcast_packet = pack_packet(self.key, PKT_DISCOVERY, beacon_payload)
                    sock.sendto(bcast_packet, ("255.255.255.255", self.discovery_port))
                    peer_ip, _ = self.get_peer()
                    if peer_ip:
                        try:
                            if ipaddress.ip_address(peer_ip).version == 4:
                                unicast_packet = pack_packet(self.key, PKT_DISCOVERY, beacon_payload)
                                sock.sendto(unicast_packet, (peer_ip, self.discovery_port))
                        except (ValueError, OSError):
                            pass
                except Exception:
                    pass

                wait_secs = 5.0 if self.fsm.current_state in (
                    SyncEngineState.DISCOVERING,
                    SyncEngineState.ERROR,
                ) else 20.0
                self._stop_event.wait(wait_secs)
        finally:
            sock.close()

    def run_tcp_server(self) -> None:
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            server.bind(("0.0.0.0", self.port))
            server.listen(16)
            server.settimeout(1.0)
            print(f"[+] Encrypted Android TCP server listening on port {self.port}...")
        except Exception as e:
            print(f"[-] Server bind failed on port {self.port}: {e}")
            self.fsm.try_transition_to(SyncEngineState.ERROR, f"TCP bind failed: {e}")
            server.close()
            return

        consecutive_errors = 0
        try:
            while self.is_active():
                try:
                    conn, addr = server.accept()
                    consecutive_errors = 0
                except socket.timeout:
                    continue
                except OSError as e:
                    if not self.is_active():
                        break
                    consecutive_errors += 1
                    print(f"[-] TCP accept error: {e}")
                    if consecutive_errors >= MAX_CONSECUTIVE_ACCEPT_ERRORS:
                        self.fsm.try_transition_to(SyncEngineState.ERROR, "Repeated TCP accept failures")
                        break
                    self._stop_event.wait(0.25)
                    continue

                if not self._conn_semaphore.acquire(blocking=False):
                    try:
                        conn.close()
                    except OSError:
                        pass
                    continue

                t = threading.Thread(target=self._handle_client, args=(conn, addr), daemon=True)
                try:
                    t.start()
                except Exception:
                    self._conn_semaphore.release()
                    try:
                        conn.close()
                    except OSError:
                        pass
        finally:
            server.close()

    def _recv_all(self, conn: socket.socket, length: int, deadline: float) -> Optional[bytes]:
        buf = bytearray()
        while len(buf) < length:
            remaining_time = deadline - time.monotonic()
            if remaining_time <= 0 or not self.is_active():
                zeroize_bytearray(buf)
                return None
            conn.settimeout(min(5.0, remaining_time))
            to_read = min(RECV_CHUNK_SIZE, length - len(buf))
            try:
                chunk = conn.recv(to_read)
            except (socket.timeout, OSError):
                zeroize_bytearray(buf)
                return None
            if not chunk:
                zeroize_bytearray(buf)
                return None
            buf.extend(chunk)
        result = bytes(buf)
        zeroize_bytearray(buf)
        return result

    def _handle_client(self, conn: socket.socket, addr) -> None:
        item_fsm = ClipboardItemFSM()
        try:
            deadline = time.monotonic() + MAX_TRANSFER_SECONDS
            item_fsm.transition_to(ClipboardItemState.RECEIVED, "TCP connection accepted")

            header = self._recv_all(conn, PACKET_HEADER_SIZE, deadline)
            if not header or len(header) != PACKET_HEADER_SIZE:
                item_fsm.transition_to(ClipboardItemState.REJECTED, "Incomplete header")
                return

            item_fsm.transition_to(ClipboardItemState.AUTHENTICATING, "Validating packet header")
            pkt_type, _ts, length, _nonce, _tag, hdr_err = parse_and_validate_header(header)
            if hdr_err is not None or pkt_type is None or length is None:
                item_fsm.transition_to(ClipboardItemState.REJECTED, hdr_err or "Invalid header")
                print(f"[-] Rejected invalid header from {addr[0]}: {hdr_err}")
                return

            if pkt_type not in (PKT_TEXT, PKT_IMAGE) or length == 0:
                item_fsm.transition_to(ClipboardItemState.REJECTED, f"Unexpected or empty TCP packet type={pkt_type} len={length}")
                return

            payload_raw = self._recv_all(conn, length, deadline)
            if payload_raw is None or len(payload_raw) != length:
                item_fsm.transition_to(ClipboardItemState.REJECTED, "Incomplete payload or timeout")
                return

            full_packet = header + payload_raw
            unpacked_type, decrypted, err = unpack_packet(
                self.key,
                full_packet,
                replay_cache=self.replay_cache,
            )
            if err or decrypted is None or unpacked_type not in (PKT_TEXT, PKT_IMAGE):
                item_fsm.transition_to(ClipboardItemState.REJECTED, err or "Authentication failed")
                print(f"[-] Authentication/decryption error from {addr[0]}: {err}")
                return

            item_fsm.transition_to(ClipboardItemState.AUTHENTICATED, "HMAC and replay check passed")
            item_fsm.transition_to(ClipboardItemState.DECRYPTED, "Payload decrypted")

            dedup_digest = full_hash(decrypted)
            short_digest = sanitize_hash(decrypted)
            clip_type = "text" if unpacked_type == PKT_TEXT else "image"
            print(f"[+] Received {clip_type} payload from {addr[0]} (length: {len(decrypted)}B, hash: {short_digest})")

            with self.state_lock:
                applied = set_android_clipboard(clip_type, decrypted)
                if applied:
                    self.last_synced_hash = dedup_digest
                    self._failed_hash = None

            if applied:
                item_fsm.transition_to(ClipboardItemState.APPLIED, "Clipboard updated")
            else:
                item_fsm.transition_to(ClipboardItemState.REJECTED, "Failed to apply clipboard data")

            self.update_known_peer(addr[0], source="authenticated TCP sync")
        except Exception as e:
            if item_fsm.current_state not in (ClipboardItemState.APPLIED, ClipboardItemState.REJECTED):
                try:
                    item_fsm.transition_to(ClipboardItemState.REJECTED, str(e))
                except StateTransitionError:
                    pass
            print(f"[-] Error handling incoming sync from {addr[0]}: {e}")
        finally:
            try:
                conn.close()
            except OSError:
                pass
            self._conn_semaphore.release()

    def send_to_peer(self, clip_type: str, data: bytes) -> bool:
        item_fsm = ClipboardItemFSM()
        item_fsm.transition_to(ClipboardItemState.CAPTURED, "Local Android clipboard captured")

        if clip_type not in ("text", "image") or not data or len(data) > MAX_PAYLOAD_SIZE:
            item_fsm.transition_to(ClipboardItemState.REJECTED, "Invalid or oversized payload")
            return False

        peer_ip, peer_port = self.get_peer()
        if not _is_valid_peer_ip(peer_ip):
            item_fsm.transition_to(ClipboardItemState.REJECTED, "No valid peer IP")
            return False

        pkt_type = PKT_TEXT if clip_type == "text" else PKT_IMAGE
        try:
            packet = pack_packet(self.key, pkt_type, data)
            item_fsm.transition_to(ClipboardItemState.ENCRYPTED, "Packet encrypted and authenticated")
        except Exception:
            item_fsm.transition_to(ClipboardItemState.REJECTED, "Encryption failed")
            return False

        addr_obj = ipaddress.ip_address(peer_ip)
        family = socket.AF_INET6 if addr_obj.version == 6 else socket.AF_INET
        try:
            with socket.socket(family, socket.SOCK_STREAM) as s:
                s.settimeout(5.0)
                s.connect((peer_ip, peer_port))
                item_fsm.transition_to(ClipboardItemState.TRANSMITTED, "Sending encrypted frame")
                s.sendall(packet)
            item_fsm.transition_to(ClipboardItemState.DELIVERED, "Transfer complete")
            return True
        except Exception:
            item_fsm.transition_to(ClipboardItemState.REJECTED, "Peer unreachable or transfer failed")
            return False

    def run_monitor(self) -> None:
        _init_type, init_data = get_android_clipboard()
        if init_data:
            with self.state_lock:
                self.last_synced_hash = full_hash(init_data)
            print(f"[+] Android monitor initialized with current clipboard (hash: {sanitize_hash(init_data)})")

        initial_target = SyncEngineState.DISCOVERING if self.enable_discovery else SyncEngineState.READY
        if self.fsm.current_state == SyncEngineState.UNINITIALIZED:
            self.fsm.transition_to(initial_target, "Android daemon started")

        while self.is_active():
            try:
                clip_type, data = get_android_clipboard()
                if clip_type and data:
                    current_full_hash = full_hash(data)
                    short_digest = sanitize_hash(data)
                    now = time.monotonic()

                    should_send = False
                    with self.state_lock:
                        if self.last_synced_hash != current_full_hash:
                            if self._failed_hash != current_full_hash or now >= self._next_retry_at:
                                should_send = True

                    if should_send and self.fsm.try_transition_to(
                        SyncEngineState.TRANSFERRING, "Android outbound sync"
                    ):
                        peer_ip, peer_port = self.get_peer()
                        print(
                            f"[*] Android change detected (hash: {short_digest}). "
                            f"Encrypting and syncing to {peer_ip or 'unset'}:{peer_port}..."
                        )
                        success = self.send_to_peer(clip_type, data)
                        if success:
                            with self.state_lock:
                                self.last_synced_hash = current_full_hash
                                self._failed_hash = None
                                self._retry_backoff = MIN_RETRY_BACKOFF_SECS
                                self._next_retry_at = 0.0
                            print(f"[+] Sync complete to {peer_ip}:{peer_port}.")
                            self.fsm.try_transition_to(SyncEngineState.READY, "Sync finished")
                        else:
                            with self.state_lock:
                                self._failed_hash = current_full_hash
                                self._next_retry_at = time.monotonic() + self._retry_backoff
                                self._retry_backoff = min(self._retry_backoff * 2.0, MAX_RETRY_BACKOFF_SECS)
                            print(
                                f"[-] Peer {peer_ip or 'unset'}:{peer_port} unreachable "
                                "(will retry automatically on reconnect)."
                            )
                            next_state = (
                                SyncEngineState.DISCOVERING
                                if self.enable_discovery
                                else SyncEngineState.READY
                            )
                            self.fsm.try_transition_to(next_state, "Peer unreachable")
            except Exception as e:
                print(f"[-] Error in Android monitor loop: {e}")

            self._stop_event.wait(self.poll_interval)

    def start(self) -> None:
        def shutdown_handler(signum, _frame):
            print("\n[*] Stopping Android Clipboard Daemon gracefully...")
            self.request_shutdown(f"Signal {signum}")

        signal.signal(signal.SIGINT, shutdown_handler)
        signal.signal(signal.SIGTERM, shutdown_handler)

        initial_target = SyncEngineState.DISCOVERING if self.enable_discovery else SyncEngineState.READY
        if self.fsm.current_state == SyncEngineState.UNINITIALIZED:
            self.fsm.transition_to(initial_target, "Android daemon starting")

        if self.enable_discovery:
            for target in (self.run_discovery_listener, self.run_discovery_beacon):
                t = threading.Thread(target=target, daemon=True)
                self._threads.append(t)
                t.start()

        tcp_thread = threading.Thread(target=self.run_tcp_server, daemon=True)
        self._threads.append(tcp_thread)
        tcp_thread.start()

        try:
            self.run_monitor()
        finally:
            self.request_shutdown("Daemon stopping")
            for t in self._threads:
                t.join(timeout=2.0)
            self.close()


if __name__ == "__main__":
    cfg = load_or_create_config()
    daemon = AndroidClipboardDaemon(cfg)
    daemon.start()
