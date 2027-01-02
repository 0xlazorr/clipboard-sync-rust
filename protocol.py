"""
Secure Clipboard Sync Protocol & State Machine Engine (CS02)
Enforces explicit typed FSMs, authenticated encryption, replay protection, and privacy.
Wire-compatible with both the Python and Rust clipboard-sync implementations.
"""

from collections import OrderedDict
import enum
import hashlib
import hmac
import os
import struct
import threading
import time
from typing import Optional, Tuple, Union

PROTOCOL_MAGIC = b"CS02"
PROTOCOL_VERSION = 2
PACKET_HEADER_SIZE = 65  # 4 magic + 1 type + 8 ts + 4 len + 16 nonce + 32 hmac
MAX_PAYLOAD_SIZE = 25 * 1024 * 1024  # 25 MB limit to prevent memory exhaustion DoS
REPLAY_WINDOW_SECONDS = 60  # Maximum clock drift / replay window
MAX_REPLAY_CACHE_ENTRIES = 2048  # Upper bound on replay cache memory
PBKDF2_ITERATIONS = 100_000
PBKDF2_SALT = b"ClipboardSyncSalt_v2_PrivacyGuard"
ENC_KEY_DOMAIN = b"CS02-ENC-KEY-v1"
MAC_KEY_DOMAIN = b"CS02-MAC-KEY-v1"

# Packet Types
PKT_TEXT = 0
PKT_IMAGE = 1
PKT_DISCOVERY = 2
PKT_DISCOVERY_ACK = 3
PKT_PING = 4
PKT_PONG = 5

VALID_PACKET_TYPES = frozenset({
    PKT_TEXT,
    PKT_IMAGE,
    PKT_DISCOVERY,
    PKT_DISCOVERY_ACK,
    PKT_PING,
    PKT_PONG,
})

BytesLike = Union[bytes, bytearray, memoryview]


class SyncEngineState(enum.Enum):
    UNINITIALIZED = "UNINITIALIZED"
    DISCOVERING = "DISCOVERING"
    READY = "READY"
    TRANSFERRING = "TRANSFERRING"
    ERROR = "ERROR"
    STOPPED = "STOPPED"


class ClipboardItemState(enum.Enum):
    IDLE = "IDLE"
    CAPTURED = "CAPTURED"
    ENCRYPTED = "ENCRYPTED"
    TRANSMITTED = "TRANSMITTED"
    DELIVERED = "DELIVERED"
    RECEIVED = "RECEIVED"
    AUTHENTICATING = "AUTHENTICATING"
    AUTHENTICATED = "AUTHENTICATED"
    DECRYPTED = "DECRYPTED"
    APPLIED = "APPLIED"
    REJECTED = "REJECTED"


class StateTransitionError(Exception):
    """Raised when an illegal FSM state transition is attempted."""


class SyncEngineFSM:
    """Thread-safe explicit Finite State Machine governing the sync daemon lifecycle."""

    _VALID_TRANSITIONS = {
        SyncEngineState.UNINITIALIZED: frozenset({
            SyncEngineState.DISCOVERING,
            SyncEngineState.READY,
            SyncEngineState.ERROR,
            SyncEngineState.STOPPED,
        }),
        SyncEngineState.DISCOVERING: frozenset({
            SyncEngineState.READY,
            SyncEngineState.TRANSFERRING,
            SyncEngineState.ERROR,
            SyncEngineState.STOPPED,
        }),
        SyncEngineState.READY: frozenset({
            SyncEngineState.TRANSFERRING,
            SyncEngineState.DISCOVERING,
            SyncEngineState.ERROR,
            SyncEngineState.STOPPED,
        }),
        SyncEngineState.TRANSFERRING: frozenset({
            SyncEngineState.READY,
            SyncEngineState.DISCOVERING,
            SyncEngineState.ERROR,
            SyncEngineState.STOPPED,
        }),
        SyncEngineState.ERROR: frozenset({
            SyncEngineState.DISCOVERING,
            SyncEngineState.READY,
            SyncEngineState.STOPPED,
        }),
        SyncEngineState.STOPPED: frozenset({
            SyncEngineState.UNINITIALIZED,
        }),
    }

    def __init__(self, initial_state: SyncEngineState = SyncEngineState.UNINITIALIZED):
        if not isinstance(initial_state, SyncEngineState):
            raise TypeError(f"Expected SyncEngineState, got {type(initial_state).__name__}")
        self._state = initial_state
        self._lock = threading.RLock()

    @property
    def current_state(self) -> SyncEngineState:
        with self._lock:
            return self._state

    @property
    def is_stopped(self) -> bool:
        with self._lock:
            return self._state == SyncEngineState.STOPPED

    def can_transition_to(self, new_state: SyncEngineState) -> bool:
        if not isinstance(new_state, SyncEngineState):
            return False
        with self._lock:
            if new_state == self._state:
                return True
            return new_state in self._VALID_TRANSITIONS.get(self._state, frozenset())

    def transition_to(self, new_state: SyncEngineState, reason: str = "") -> None:
        if not isinstance(new_state, SyncEngineState):
            raise StateTransitionError(f"Invalid target state type: {type(new_state).__name__}")
        with self._lock:
            if new_state == self._state:
                return
            allowed = self._VALID_TRANSITIONS.get(self._state, frozenset())
            if new_state not in allowed:
                raise StateTransitionError(
                    f"Illegal transition from {self._state.value} to {new_state.value} (reason: {reason})"
                )
            self._state = new_state

    def try_transition_to(self, new_state: SyncEngineState, reason: str = "") -> bool:
        try:
            self.transition_to(new_state, reason)
            return True
        except StateTransitionError:
            return False


class ClipboardItemFSM:
    """Explicit acyclic Finite State Machine tracking a single clipboard item lifecycle."""

    _VALID_TRANSITIONS = {
        ClipboardItemState.IDLE: frozenset({
            ClipboardItemState.CAPTURED,
            ClipboardItemState.RECEIVED,
            ClipboardItemState.REJECTED,
        }),
        ClipboardItemState.CAPTURED: frozenset({
            ClipboardItemState.ENCRYPTED,
            ClipboardItemState.REJECTED,
        }),
        ClipboardItemState.ENCRYPTED: frozenset({
            ClipboardItemState.TRANSMITTED,
            ClipboardItemState.REJECTED,
        }),
        ClipboardItemState.TRANSMITTED: frozenset({
            ClipboardItemState.DELIVERED,
            ClipboardItemState.REJECTED,
        }),
        ClipboardItemState.DELIVERED: frozenset(),
        ClipboardItemState.RECEIVED: frozenset({
            ClipboardItemState.AUTHENTICATING,
            ClipboardItemState.REJECTED,
        }),
        ClipboardItemState.AUTHENTICATING: frozenset({
            ClipboardItemState.AUTHENTICATED,
            ClipboardItemState.REJECTED,
        }),
        ClipboardItemState.AUTHENTICATED: frozenset({
            ClipboardItemState.DECRYPTED,
            ClipboardItemState.REJECTED,
        }),
        ClipboardItemState.DECRYPTED: frozenset({
            ClipboardItemState.APPLIED,
            ClipboardItemState.REJECTED,
        }),
        ClipboardItemState.APPLIED: frozenset(),
        ClipboardItemState.REJECTED: frozenset(),
    }

    def __init__(self, initial_state: ClipboardItemState = ClipboardItemState.IDLE):
        if not isinstance(initial_state, ClipboardItemState):
            raise TypeError(f"Expected ClipboardItemState, got {type(initial_state).__name__}")
        self._state = initial_state

    @property
    def current_state(self) -> ClipboardItemState:
        return self._state

    def transition_to(self, new_state: ClipboardItemState, reason: str = "") -> None:
        if not isinstance(new_state, ClipboardItemState):
            raise StateTransitionError(f"Invalid target state type: {type(new_state).__name__}")
        if new_state == self._state:
            return
        allowed = self._VALID_TRANSITIONS.get(self._state, frozenset())
        if new_state not in allowed:
            raise StateTransitionError(
                f"Illegal clipboard item transition from {self._state.value} to {new_state.value} (reason: {reason})"
            )
        self._state = new_state


class ReplayCache:
    """
    Bounded, thread-safe replay cache tracking authenticated packet tags
    within the replay window to prevent packet replay attacks.
    """

    def __init__(
        self,
        window_seconds: float = REPLAY_WINDOW_SECONDS,
        max_entries: int = MAX_REPLAY_CACHE_ENTRIES,
    ):
        self._window_seconds = max(1.0, float(window_seconds))
        self._max_entries = max(16, int(max_entries))
        self._entries: "OrderedDict[bytes, float]" = OrderedDict()
        self._lock = threading.Lock()

    def _evict_expired_locked(self, now: float) -> None:
        cutoff = now - (self._window_seconds + 5.0)
        while self._entries:
            oldest_tag, ts = next(iter(self._entries.items()))
            if ts < cutoff:
                self._entries.popitem(last=False)
            else:
                break

    def check_and_record(self, tag: bytes, now: Optional[float] = None) -> bool:
        """
        Return True if the tag is fresh and has been recorded.
        Return False if the tag was already seen (replay detected).
        Must only be called AFTER HMAC verification succeeds.
        """
        ts = time.monotonic() if now is None else float(now)
        with self._lock:
            self._evict_expired_locked(ts)
            if tag in self._entries:
                return False
            while len(self._entries) >= self._max_entries:
                self._entries.popitem(last=False)
            self._entries[tag] = ts
            return True

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)


def zeroize_bytearray(buf: Optional[bytearray]) -> None:
    """Overwrite a mutable bytearray in place with zeros."""
    if buf is None:
        return
    for i in range(len(buf)):
        buf[i] = 0


def derive_master_key(secret: str) -> bytes:
    """Derive a 256-bit symmetric master key from a pre-shared secret using PBKDF2-HMAC-SHA256."""
    secret_bytes = bytearray(secret.encode("utf-8"))
    try:
        return hashlib.pbkdf2_hmac("sha256", secret_bytes, PBKDF2_SALT, PBKDF2_ITERATIONS, 32)
    finally:
        zeroize_bytearray(secret_bytes)


def derive_subkeys(master_key: BytesLike) -> Tuple[bytes, bytes]:
    """Derive domain-separated encryption and MAC subkeys from the 256-bit master key."""
    if len(master_key) != 32:
        raise ValueError(f"Master key must be 32 bytes, got {len(master_key)}")
    enc_key = hmac.new(master_key, ENC_KEY_DOMAIN, hashlib.sha256).digest()
    mac_key = hmac.new(master_key, MAC_KEY_DOMAIN, hashlib.sha256).digest()
    return enc_key, mac_key


def xor_keystream(key: BytesLike, nonce: BytesLike, data: BytesLike) -> bytes:
    """
    Symmetric keystream CTR cipher using HMAC-SHA256 block expansion.
    Produces identical ciphertext/plaintext under XOR.
    """
    if len(key) != 32:
        raise ValueError(f"Key must be 32 bytes, got {len(key)}")
    if len(nonce) != 16:
        raise ValueError(f"Nonce must be 16 bytes, got {len(nonce)}")

    data_view = memoryview(data)
    data_len = len(data_view)
    nonce_bytes = bytes(nonce)
    out = bytearray(data_len)
    try:
        block_idx = 0
        for offset in range(0, data_len, 32):
            block_key = hmac.new(
                key,
                nonce_bytes + struct.pack(">Q", block_idx),
                hashlib.sha256,
            ).digest()
            chunk_len = min(32, data_len - offset)
            for i in range(chunk_len):
                out[offset + i] = data_view[offset + i] ^ block_key[i]
            block_idx += 1
        return bytes(out)
    finally:
        zeroize_bytearray(out)


def parse_and_validate_header(
    header: BytesLike,
    now: Optional[float] = None,
) -> Tuple[Optional[int], Optional[int], Optional[int], Optional[bytes], Optional[bytes], Optional[str]]:
    """
    Validate the fixed 65-byte CS02 packet header prior to reading untrusted payload bytes.
    Returns (pkt_type, ts, length, nonce, tag, error_string).
    """
    if len(header) < PACKET_HEADER_SIZE:
        return None, None, None, None, None, f"Packet too short ({len(header)} bytes)"

    raw_bytes = bytes(header[:PACKET_HEADER_SIZE])
    if raw_bytes[:4] != PROTOCOL_MAGIC:
        return None, None, None, None, None, "Invalid protocol magic"

    pkt_type, ts, length = struct.unpack("!BQI", raw_bytes[4:17])
    if pkt_type not in VALID_PACKET_TYPES:
        return None, None, None, None, None, f"Unknown packet type: {pkt_type}"

    if length > MAX_PAYLOAD_SIZE:
        return None, None, None, None, None, f"Payload exceeds maximum size: {length} bytes"

    current_time = time.time() if now is None else float(now)
    delta = abs(current_time - ts)
    if delta > REPLAY_WINDOW_SECONDS:
        return None, None, None, None, None, f"Expired or future timestamp: delta={delta:.1f}s"

    nonce = raw_bytes[17:33]
    tag = raw_bytes[33:65]
    return pkt_type, ts, length, nonce, tag, None


def pack_packet(key: BytesLike, pkt_type: int, payload: BytesLike) -> bytes:
    """
    Create an authenticated, encrypted packet:
    [0..4]   Magic: b"CS02"
    [4..5]   Pkt Type (1 byte)
    [5..13]  Timestamp (8 bytes big-endian)
    [13..17] Payload Length (4 bytes big-endian)
    [17..33] Nonce (16 bytes CSPRNG)
    [33..65] HMAC-SHA256 Tag (32 bytes, using domain-separated MAC subkey)
    [65..]   Encrypted Payload (using domain-separated ENC subkey)
    """
    if pkt_type not in VALID_PACKET_TYPES:
        raise ValueError(f"Invalid packet type: {pkt_type}")

    payload_len = len(payload)
    if payload_len > MAX_PAYLOAD_SIZE:
        raise ValueError(f"Payload exceeds maximum size ({payload_len} > {MAX_PAYLOAD_SIZE})")

    enc_key, mac_key = derive_subkeys(key)
    ts = int(time.time())
    nonce = os.urandom(16)
    encrypted = xor_keystream(enc_key, nonce, payload)
    length = len(encrypted)

    header = PROTOCOL_MAGIC + struct.pack("!BQI", pkt_type, ts, length) + nonce
    mac = hmac.new(mac_key, header, hashlib.sha256)
    mac.update(encrypted)
    tag = mac.digest()
    return header + tag + encrypted


def unpack_packet(
    key: BytesLike,
    raw: BytesLike,
    replay_cache: Optional[ReplayCache] = None,
    now: Optional[float] = None,
) -> Tuple[Optional[int], Optional[bytes], Optional[str]]:
    """
    Validate, authenticate, check replay protection, and decrypt a packet.
    Returns (pkt_type, decrypted_payload, error_string).
    """
    if len(raw) < PACKET_HEADER_SIZE:
        return None, None, f"Packet too short ({len(raw)} bytes)"

    pkt_type, ts, length, nonce, tag, err = parse_and_validate_header(raw, now=now)
    if err is not None or pkt_type is None or length is None or nonce is None or tag is None:
        return None, None, err or "Invalid header"

    expected_total = PACKET_HEADER_SIZE + length
    if len(raw) != expected_total:
        return None, None, f"Payload length mismatch: expected {expected_total}, got {len(raw)}"

    raw_view = memoryview(raw)
    header = raw_view[:33]
    encrypted = raw_view[PACKET_HEADER_SIZE:expected_total]

    try:
        enc_key, mac_key = derive_subkeys(key)
    except ValueError as e:
        return None, None, str(e)

    # Authenticate via constant-time comparison before replay-cache mutation or decryption
    mac = hmac.new(mac_key, header, hashlib.sha256)
    mac.update(encrypted)
    expected_tag = mac.digest()
    if not hmac.compare_digest(tag, expected_tag):
        return None, None, "Invalid HMAC authentication tag (unauthorized peer or tampered payload)"

    if replay_cache is not None and not replay_cache.check_and_record(tag):
        return None, None, "Replayed packet detected and rejected"

    decrypted = xor_keystream(enc_key, nonce, encrypted)
    return pkt_type, decrypted, None


def sanitize_hash(data: BytesLike) -> str:
    """Return a short SHA-256 fingerprint for safe, privacy-preserving logging."""
    return hashlib.sha256(data).hexdigest()[:12]


def full_hash(data: BytesLike) -> str:
    """Return full SHA-256 hex digest for collision-resistant internal deduplication."""
    return hashlib.sha256(data).hexdigest()
