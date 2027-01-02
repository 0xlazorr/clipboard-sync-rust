use std::collections::{HashSet, VecDeque};
use std::env;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::{Command, Stdio};
use std::ptr;
use std::sync::atomic::{compiler_fence, AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const PROTOCOL_MAGIC: &[u8; 4] = b"CS02";
const PACKET_HEADER_SIZE: usize = 65; // 4 magic + 1 type + 8 ts + 4 len + 16 nonce + 32 hmac
const MAX_PAYLOAD_SIZE: usize = 25 * 1024 * 1024; // 25 MB
const REPLAY_WINDOW_SECS: u64 = 60;
const MAX_REPLAY_CACHE_ENTRIES: usize = 2048;
const PBKDF2_ITERATIONS: u32 = 100_000;
const PBKDF2_SALT: &[u8] = b"ClipboardSyncSalt_v2_PrivacyGuard";
const ENC_KEY_DOMAIN: &[u8] = b"CS02-ENC-KEY-v1";
const MAC_KEY_DOMAIN: &[u8] = b"CS02-MAC-KEY-v1";
const PLACEHOLDER_SECRET: &str = "REPLACE_WITH_YOUR_SHARED_SECRET_KEY";
const MIN_RECOMMENDED_SECRET_LEN: usize = 16;
const MAX_CONCURRENT_CONNECTIONS: usize = 8;
const MAX_TRANSFER_DURATION: Duration = Duration::from_secs(30);
const SOCKET_IO_TIMEOUT: Duration = Duration::from_secs(5);
const SUBPROCESS_TIMEOUT: Duration = Duration::from_secs(3);
const RECV_CHUNK_SIZE: usize = 64 * 1024;
const MAX_CONSECUTIVE_NET_ERRORS: usize = 20;
const MAX_DISCOVERY_PAYLOAD_BYTES: usize = 2048;

const PKT_TEXT: u8 = 0;
const PKT_IMAGE: u8 = 1;
const PKT_DISCOVERY: u8 = 2;
const PKT_DISCOVERY_ACK: u8 = 3;
const PKT_PING: u8 = 4;
const PKT_PONG: u8 = 5;

fn is_valid_pkt_type(pkt_type: u8) -> bool {
    matches!(
        pkt_type,
        PKT_TEXT | PKT_IMAGE | PKT_DISCOVERY | PKT_DISCOVERY_ACK | PKT_PING | PKT_PONG
    )
}

// =====================================================================
// Graceful Signal Handling
// =====================================================================

static SHUTDOWN_SIGNALED: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
extern "C" fn handle_termination_signal(_sig: i32) {
    SHUTDOWN_SIGNALED.store(true, Ordering::SeqCst);
}

#[cfg(unix)]
fn install_signal_handlers() {
    extern "C" {
        fn signal(signum: i32, handler: extern "C" fn(i32)) -> usize;
    }
    const SIGINT: i32 = 2;
    const SIGTERM: i32 = 15;
    // SAFETY: `handle_termination_signal` only performs an async-signal-safe atomic store.
    unsafe {
        signal(SIGINT, handle_termination_signal);
        signal(SIGTERM, handle_termination_signal);
    }
}

#[cfg(not(unix))]
fn install_signal_handlers() {}

// =====================================================================
// Memory Zeroization & Secret Key Wrapper
// =====================================================================

fn zeroize_bytes(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        // SAFETY: `byte` is a valid, aligned, exclusively-borrowed mutable reference.
        unsafe {
            ptr::write_volatile(byte, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

fn zeroize_string(s: &mut String) {
    // SAFETY: Overwriting all bytes with 0x00 (ASCII NUL) preserves valid UTF-8.
    unsafe {
        zeroize_bytes(s.as_bytes_mut());
    }
    s.clear();
}

struct SecretKey([u8; 32]);

impl SecretKey {
    fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey([REDACTED])")
    }
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

// =====================================================================
// Finite State Machines (FSM)
// =====================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SyncEngineState {
    Uninitialized,
    Discovering,
    Ready,
    Transferring,
    Error,
    Stopped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClipboardItemState {
    Idle,
    Captured,
    Encrypted,
    Transmitted,
    Delivered,
    Received,
    Authenticating,
    Authenticated,
    Decrypted,
    Applied,
    Rejected,
}

pub struct SyncEngineFSM {
    state: SyncEngineState,
}

impl SyncEngineFSM {
    pub fn new() -> Self {
        Self {
            state: SyncEngineState::Uninitialized,
        }
    }

    pub fn current_state(&self) -> SyncEngineState {
        self.state
    }

    pub fn is_stopped(&self) -> bool {
        self.state == SyncEngineState::Stopped
    }

    pub fn can_transition_to(&self, next: SyncEngineState) -> bool {
        if self.state == next {
            return true;
        }
        matches!(
            (self.state, next),
            (SyncEngineState::Uninitialized, SyncEngineState::Discovering)
                | (SyncEngineState::Uninitialized, SyncEngineState::Ready)
                | (SyncEngineState::Uninitialized, SyncEngineState::Error)
                | (SyncEngineState::Uninitialized, SyncEngineState::Stopped)
                | (SyncEngineState::Discovering, SyncEngineState::Ready)
                | (SyncEngineState::Discovering, SyncEngineState::Transferring)
                | (SyncEngineState::Discovering, SyncEngineState::Error)
                | (SyncEngineState::Discovering, SyncEngineState::Stopped)
                | (SyncEngineState::Ready, SyncEngineState::Transferring)
                | (SyncEngineState::Ready, SyncEngineState::Discovering)
                | (SyncEngineState::Ready, SyncEngineState::Error)
                | (SyncEngineState::Ready, SyncEngineState::Stopped)
                | (SyncEngineState::Transferring, SyncEngineState::Ready)
                | (SyncEngineState::Transferring, SyncEngineState::Discovering)
                | (SyncEngineState::Transferring, SyncEngineState::Error)
                | (SyncEngineState::Transferring, SyncEngineState::Stopped)
                | (SyncEngineState::Error, SyncEngineState::Discovering)
                | (SyncEngineState::Error, SyncEngineState::Ready)
                | (SyncEngineState::Error, SyncEngineState::Stopped)
                | (SyncEngineState::Stopped, SyncEngineState::Uninitialized)
        )
    }

    pub fn transition_to(&mut self, next: SyncEngineState, reason: &str) -> Result<(), String> {
        if self.state == next {
            return Ok(());
        }

        if !self.can_transition_to(next) {
            return Err(format!(
                "Illegal state transition from {:?} to {:?} (reason: {})",
                self.state, next, reason
            ));
        }

        self.state = next;
        Ok(())
    }
}

pub struct ClipboardItemFSM {
    state: ClipboardItemState,
}

impl ClipboardItemFSM {
    pub fn new() -> Self {
        Self {
            state: ClipboardItemState::Idle,
        }
    }

    pub fn current_state(&self) -> ClipboardItemState {
        self.state
    }

    pub fn can_transition_to(&self, next: ClipboardItemState) -> bool {
        if self.state == next {
            return true;
        }
        matches!(
            (self.state, next),
            (ClipboardItemState::Idle, ClipboardItemState::Captured)
                | (ClipboardItemState::Idle, ClipboardItemState::Received)
                | (ClipboardItemState::Idle, ClipboardItemState::Rejected)
                | (ClipboardItemState::Captured, ClipboardItemState::Encrypted)
                | (ClipboardItemState::Captured, ClipboardItemState::Rejected)
                | (ClipboardItemState::Encrypted, ClipboardItemState::Transmitted)
                | (ClipboardItemState::Encrypted, ClipboardItemState::Rejected)
                | (ClipboardItemState::Transmitted, ClipboardItemState::Delivered)
                | (ClipboardItemState::Transmitted, ClipboardItemState::Rejected)
                | (ClipboardItemState::Received, ClipboardItemState::Authenticating)
                | (ClipboardItemState::Received, ClipboardItemState::Rejected)
                | (ClipboardItemState::Authenticating, ClipboardItemState::Authenticated)
                | (ClipboardItemState::Authenticating, ClipboardItemState::Rejected)
                | (ClipboardItemState::Authenticated, ClipboardItemState::Decrypted)
                | (ClipboardItemState::Authenticated, ClipboardItemState::Rejected)
                | (ClipboardItemState::Decrypted, ClipboardItemState::Applied)
                | (ClipboardItemState::Decrypted, ClipboardItemState::Rejected)
        )
    }

    pub fn transition_to(&mut self, next: ClipboardItemState, reason: &str) -> Result<(), String> {
        if self.state == next {
            return Ok(());
        }

        if !self.can_transition_to(next) {
            return Err(format!(
                "Illegal clipboard item transition from {:?} to {:?} (reason: {})",
                self.state, next, reason
            ));
        }

        self.state = next;
        Ok(())
    }
}

// =====================================================================
// Bounded Replay Protection Cache
// =====================================================================

struct ReplayCache {
    window: Duration,
    max_entries: usize,
    order: VecDeque<([u8; 32], Instant)>,
    seen: HashSet<[u8; 32]>,
}

impl ReplayCache {
    fn new(window_secs: u64, max_entries: usize) -> Self {
        Self {
            window: Duration::from_secs(window_secs.saturating_add(5)),
            max_entries: max_entries.max(16),
            order: VecDeque::new(),
            seen: HashSet::new(),
        }
    }

    fn evict_expired(&mut self, now: Instant) {
        loop {
            let is_expired = match self.order.front() {
                Some((_, recorded_at)) => {
                    now.saturating_duration_since(*recorded_at) > self.window
                }
                None => false,
            };
            if is_expired {
                if let Some((old_tag, _)) = self.order.pop_front() {
                    self.seen.remove(&old_tag);
                }
            } else {
                break;
            }
        }
    }

    /// Returns true if the tag is fresh and has been recorded; false if replayed.
    /// Must only be called AFTER HMAC verification succeeds.
    fn check_and_record(&mut self, tag: [u8; 32]) -> bool {
        let now = Instant::now();
        self.evict_expired(now);
        if self.seen.contains(&tag) {
            return false;
        }
        while self.order.len() >= self.max_entries {
            if let Some((old_tag, _)) = self.order.pop_front() {
                self.seen.remove(&old_tag);
            }
        }
        self.seen.insert(tag);
        self.order.push_back((tag, now));
        true
    }
}

// =====================================================================
// Cryptographic Engine (HMAC-SHA256, PBKDF2, Subkeys, CTR Keystream)
// =====================================================================

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

fn hmac_sha256_slices(key: &[u8], slices: &[&[u8]]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        let mut h = Sha256::new();
        h.update(key);
        let digest = h.finalize();
        k[..32].copy_from_slice(&digest);
    } else {
        k[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }

    let mut inner = Sha256::new();
    inner.update(&ipad);
    for &slice in slices {
        inner.update(slice);
    }
    let mut inner_hash: [u8; 32] = inner.finalize().into();

    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&inner_hash);
    let output: [u8; 32] = outer.finalize().into();

    zeroize_bytes(&mut k);
    zeroize_bytes(&mut ipad);
    zeroize_bytes(&mut opad);
    zeroize_bytes(&mut inner_hash);
    output
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    hmac_sha256_slices(key, &[data])
}

fn derive_master_key(secret: &str) -> SecretKey {
    let mut salt_and_int = Vec::with_capacity(PBKDF2_SALT.len() + 4);
    salt_and_int.extend_from_slice(PBKDF2_SALT);
    salt_and_int.extend_from_slice(&1u32.to_be_bytes());

    let mut u = hmac_sha256(secret.as_bytes(), &salt_and_int);
    let mut result = u;

    for _ in 1..PBKDF2_ITERATIONS {
        u = hmac_sha256(secret.as_bytes(), &u);
        for i in 0..32 {
            result[i] ^= u[i];
        }
    }

    let key = SecretKey::new(result);
    zeroize_bytes(&mut u);
    zeroize_bytes(&mut result);
    zeroize_bytes(&mut salt_and_int);
    key
}

fn derive_subkeys(master_key: &SecretKey) -> (SecretKey, SecretKey) {
    let mut enc = hmac_sha256(master_key.as_bytes(), ENC_KEY_DOMAIN);
    let mut mac = hmac_sha256(master_key.as_bytes(), MAC_KEY_DOMAIN);
    let enc_key = SecretKey::new(enc);
    let mac_key = SecretKey::new(mac);
    zeroize_bytes(&mut enc);
    zeroize_bytes(&mut mac);
    (enc_key, mac_key)
}

fn xor_keystream(key: &[u8; 32], nonce: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let mut output = Vec::with_capacity(data.len());
    let mut seed = [0u8; 24];
    seed[..16].copy_from_slice(nonce);
    let mut block_idx: u64 = 0;

    for chunk in data.chunks(32) {
        seed[16..24].copy_from_slice(&block_idx.to_be_bytes());
        let mut block_key = hmac_sha256(key, &seed);

        for (i, &byte) in chunk.iter().enumerate() {
            output.push(byte ^ block_key[i]);
        }
        zeroize_bytes(&mut block_key);
        block_idx = block_idx.wrapping_add(1);
    }

    zeroize_bytes(&mut seed);
    output
}

fn fill_csprng_bytes(dest: &mut [u8]) -> io::Result<()> {
    let mut urandom = File::open("/dev/urandom")?;
    urandom.read_exact(dest)
}

fn generate_random_nonce() -> io::Result<[u8; 16]> {
    let mut nonce = [0u8; 16];
    fill_csprng_bytes(&mut nonce)?;
    Ok(nonce)
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

fn generate_instance_id() -> io::Result<String> {
    let mut raw = [0u8; 16];
    fill_csprng_bytes(&mut raw)?;
    Ok(bytes_to_hex(&raw))
}

fn generate_secret_key() -> io::Result<String> {
    let mut raw = [0u8; 32];
    fill_csprng_bytes(&mut raw)?;
    let hex = bytes_to_hex(&raw);
    zeroize_bytes(&mut raw);
    Ok(hex)
}

fn current_unix_secs() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| "System clock is before UNIX_EPOCH".to_string())
}

struct ParsedHeader {
    pkt_type: u8,
    length: usize,
    nonce: [u8; 16],
    tag: [u8; 32],
}

fn parse_and_validate_header(raw: &[u8], now_secs: u64) -> Result<ParsedHeader, String> {
    if raw.len() < PACKET_HEADER_SIZE {
        return Err(format!("Packet too short: {} bytes", raw.len()));
    }

    if &raw[0..4] != PROTOCOL_MAGIC {
        return Err("Invalid protocol magic bytes".to_string());
    }

    let pkt_type = raw[4];
    if !is_valid_pkt_type(pkt_type) {
        return Err(format!("Unknown packet type: {}", pkt_type));
    }

    let mut ts_bytes = [0u8; 8];
    ts_bytes.copy_from_slice(&raw[5..13]);
    let ts = u64::from_be_bytes(ts_bytes);

    let mut len_bytes = [0u8; 4];
    len_bytes.copy_from_slice(&raw[13..17]);
    let length = u32::from_be_bytes(len_bytes) as usize;

    if length > MAX_PAYLOAD_SIZE {
        return Err(format!("Payload exceeds maximum size: {} bytes", length));
    }

    let diff = now_secs.abs_diff(ts);
    if diff > REPLAY_WINDOW_SECS {
        return Err(format!("Expired or future packet: timestamp skew {}s", diff));
    }

    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&raw[17..33]);

    let mut tag = [0u8; 32];
    tag.copy_from_slice(&raw[33..65]);

    Ok(ParsedHeader {
        pkt_type,
        length,
        nonce,
        tag,
    })
}

fn pack_packet(key: &SecretKey, pkt_type: u8, payload: &[u8]) -> Result<Vec<u8>, String> {
    if !is_valid_pkt_type(pkt_type) {
        return Err(format!("Invalid packet type: {}", pkt_type));
    }
    if payload.len() > MAX_PAYLOAD_SIZE {
        return Err(format!(
            "Payload exceeds maximum size ({} > {})",
            payload.len(),
            MAX_PAYLOAD_SIZE
        ));
    }

    let now = current_unix_secs()?;
    let nonce = generate_random_nonce()
        .map_err(|e| format!("CSPRNG error generating nonce: {}", e))?;
    let (enc_key, mac_key) = derive_subkeys(key);
    let encrypted = xor_keystream(enc_key.as_bytes(), &nonce, payload);
    let length = u32::try_from(encrypted.len())
        .map_err(|_| "Payload length overflows u32".to_string())?;

    let mut header = [0u8; 33];
    header[0..4].copy_from_slice(PROTOCOL_MAGIC);
    header[4] = pkt_type;
    header[5..13].copy_from_slice(&now.to_be_bytes());
    header[13..17].copy_from_slice(&length.to_be_bytes());
    header[17..33].copy_from_slice(&nonce);

    let tag = hmac_sha256_slices(mac_key.as_bytes(), &[&header[..], encrypted.as_slice()]);

    let mut packet = Vec::with_capacity(PACKET_HEADER_SIZE + encrypted.len());
    packet.extend_from_slice(&header);
    packet.extend_from_slice(&tag);
    packet.extend_from_slice(&encrypted);
    Ok(packet)
}

fn unpack_packet(
    key: &SecretKey,
    raw: &[u8],
    replay_cache: Option<&Mutex<ReplayCache>>,
) -> Result<(u8, Vec<u8>), String> {
    let now = current_unix_secs()?;
    unpack_packet_at(key, raw, replay_cache, now)
}

fn unpack_packet_at(
    key: &SecretKey,
    raw: &[u8],
    replay_cache: Option<&Mutex<ReplayCache>>,
    now_secs: u64,
) -> Result<(u8, Vec<u8>), String> {
    let hdr = parse_and_validate_header(raw, now_secs)?;

    let expected_total = PACKET_HEADER_SIZE
        .checked_add(hdr.length)
        .ok_or_else(|| "Packet length arithmetic overflow".to_string())?;

    if raw.len() != expected_total {
        return Err(format!(
            "Length mismatch: expected {} bytes total, got {}",
            expected_total,
            raw.len()
        ));
    }

    let encrypted = &raw[PACKET_HEADER_SIZE..expected_total];
    let (enc_key, mac_key) = derive_subkeys(key);
    let expected_tag = hmac_sha256_slices(mac_key.as_bytes(), &[&raw[0..33], encrypted]);

    if !constant_time_eq(&hdr.tag, &expected_tag) {
        return Err("HMAC verification failed (unauthorized or tampered payload)".to_string());
    }

    if let Some(cache_mutex) = replay_cache {
        let mut cache = cache_mutex.lock().unwrap_or_else(|e| e.into_inner());
        if !cache.check_and_record(hdr.tag) {
            return Err("Replayed packet detected and rejected".to_string());
        }
    }

    let decrypted = xor_keystream(enc_key.as_bytes(), &hdr.nonce, encrypted);
    Ok((hdr.pkt_type, decrypted))
}

// =====================================================================
// Configuration and Shared State
// =====================================================================

fn default_peer_ip() -> String {
    "192.168.1.100".to_string()
}

fn default_port() -> u16 {
    9999
}

fn default_discovery_port() -> u16 {
    9998
}

fn default_enable_discovery() -> bool {
    true
}

fn default_poll_interval() -> f32 {
    1.0
}

#[derive(Deserialize, Serialize, Clone)]
struct Config {
    secret_key: String,
    #[serde(default = "default_peer_ip")]
    peer_ip: String,
    #[serde(default = "default_port")]
    port: u16,
    #[serde(default = "default_discovery_port")]
    discovery_port: u16,
    #[serde(default = "default_enable_discovery")]
    enable_discovery: bool,
    #[serde(default = "default_poll_interval")]
    poll_interval: f32,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("secret_key", &"[REDACTED]")
            .field("peer_ip", &self.peer_ip)
            .field("port", &self.port)
            .field("discovery_port", &self.discovery_port)
            .field("enable_discovery", &self.enable_discovery)
            .field("poll_interval", &self.poll_interval)
            .finish()
    }
}

#[derive(Serialize, Deserialize, Debug)]
struct DiscoveryPayload {
    role: String,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    instance_id: Option<String>,
}

enum ClipboardData {
    Text(String),
    Image(Vec<u8>),
}

impl Drop for ClipboardData {
    fn drop(&mut self) {
        match self {
            ClipboardData::Text(text) => zeroize_string(text),
            ClipboardData::Image(bytes) => zeroize_bytes(bytes),
        }
    }
}

struct ClipboardState {
    last_synced_hash: Option<String>,
    failed_hash: Option<String>,
    next_retry_at: Option<Instant>,
    retry_backoff_secs: u64,
}

impl ClipboardState {
    fn new() -> Self {
        Self {
            last_synced_hash: None,
            failed_hash: None,
            next_retry_at: None,
            retry_backoff_secs: 2,
        }
    }

    /// Returns (full_sha256_hex_for_dedup, truncated_12_char_fingerprint_for_logs).
    fn calculate_hashes(data: &ClipboardData) -> (String, String) {
        let mut hasher = Sha256::new();
        match data {
            ClipboardData::Text(text) => hasher.update(text.as_bytes()),
            ClipboardData::Image(bytes) => hasher.update(bytes),
        }
        let digest = hasher.finalize();
        let full = bytes_to_hex(&digest);
        let short = full.chars().take(12).collect();
        (full, short)
    }

    fn update_received(&mut self, full_hash: String) {
        self.last_synced_hash = Some(full_hash);
        self.failed_hash = None;
        self.next_retry_at = None;
        self.retry_backoff_secs = 2;
    }

    fn should_attempt_send(&self, full_hash: &str) -> bool {
        if self.last_synced_hash.as_deref() == Some(full_hash) {
            return false;
        }
        if self.failed_hash.as_deref() == Some(full_hash) {
            if let Some(retry_at) = self.next_retry_at {
                if Instant::now() < retry_at {
                    return false;
                }
            }
        }
        true
    }

    fn mark_send_succeeded(&mut self, full_hash: String) {
        self.last_synced_hash = Some(full_hash);
        self.failed_hash = None;
        self.next_retry_at = None;
        self.retry_backoff_secs = 2;
    }

    fn mark_send_failed(&mut self, full_hash: String) {
        self.failed_hash = Some(full_hash);
        self.next_retry_at = Some(Instant::now() + Duration::from_secs(self.retry_backoff_secs));
        self.retry_backoff_secs = self.retry_backoff_secs.saturating_mul(2).min(30);
    }

    fn reset_retry_backoff(&mut self) {
        self.next_retry_at = None;
        self.retry_backoff_secs = 2;
    }
}

fn parse_valid_peer_ip(ip_str: &str) -> Option<IpAddr> {
    let ip: IpAddr = ip_str.trim().parse().ok()?;
    if ip.is_unspecified() || ip.is_multicast() {
        return None;
    }
    Some(ip)
}

fn sanitize_poll_interval(raw: f32) -> f32 {
    if !raw.is_finite() || raw < 0.1 {
        1.0
    } else {
        raw.min(3600.0)
    }
}

fn create_secure_config_file(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        opts.mode(0o600);
    }
    opts.open(path)
}

fn warn_if_permissive_config(path: &Path) {
    #[cfg(unix)]
    {
        if let Ok(meta) = path.metadata() {
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                eprintln!(
                    "[!] Security warning: {} has permissive permissions {:o}. Run: chmod 600 {}",
                    path.display(),
                    mode,
                    path.display()
                );
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

fn load_config() -> Result<Config, String> {
    let config_path = Path::new("config.json");
    if !config_path.exists() {
        let generated_secret = generate_secret_key()
            .map_err(|e| format!("Failed to generate CSPRNG secret key: {}", e))?;
        let default_config = Config {
            secret_key: generated_secret,
            peer_ip: default_peer_ip(),
            port: default_port(),
            discovery_port: default_discovery_port(),
            enable_discovery: default_enable_discovery(),
            poll_interval: default_poll_interval(),
        };
        let file = create_secure_config_file(config_path)
            .map_err(|e| format!("Unable to create config.json: {}", e))?;
        serde_json::to_writer_pretty(file, &default_config)
            .map_err(|e| format!("Unable to write config.json: {}", e))?;
        println!(
            "[!] Created config.json (mode 0600) with a newly generated CSPRNG secret_key."
        );
        println!(
            "[!] Copy 'secret_key' from config.json to your Android companion before syncing."
        );
        return Ok(default_config);
    }

    warn_if_permissive_config(config_path);

    let mut file =
        File::open(config_path).map_err(|e| format!("Unable to open config.json: {}", e))?;
    let mut contents = String::new();
    file.read_to_string(&mut contents)
        .map_err(|e| format!("Unable to read config.json: {}", e))?;
    let parse_res = serde_json::from_str::<Config>(&contents);
    zeroize_string(&mut contents);

    let mut config = parse_res.map_err(|e| format!("Invalid config.json syntax: {}", e))?;

    let (secret_invalid, secret_too_short) = {
        let trimmed = config.secret_key.trim();
        (
            trimmed.is_empty() || trimmed.eq_ignore_ascii_case(PLACEHOLDER_SECRET),
            trimmed.len() < MIN_RECOMMENDED_SECRET_LEN,
        )
    };
    if secret_invalid {
        zeroize_string(&mut config.secret_key);
        return Err(
            "FATAL: 'secret_key' in config.json is empty or still set to the placeholder value. \
             Generate a strong shared secret (e.g. `openssl rand -hex 32`) and update config.json."
                .to_string(),
        );
    }
    if secret_too_short {
        eprintln!(
            "[!] Security warning: 'secret_key' is shorter than {} characters.",
            MIN_RECOMMENDED_SECRET_LEN
        );
    }

    if config.port == 0 {
        eprintln!("[!] Invalid port 0 in config.json; using default {}.", default_port());
        config.port = default_port();
    }
    if config.discovery_port == 0 {
        eprintln!(
            "[!] Invalid discovery_port 0 in config.json; using default {}.",
            default_discovery_port()
        );
        config.discovery_port = default_discovery_port();
    }
    config.poll_interval = sanitize_poll_interval(config.poll_interval);

    Ok(config)
}

#[derive(Clone)]
struct SharedContext {
    key: Arc<SecretKey>,
    fsm: Arc<Mutex<SyncEngineFSM>>,
    clipboard_state: Arc<Mutex<ClipboardState>>,
    peer_ip: Arc<Mutex<Option<IpAddr>>>,
    peer_port: Arc<Mutex<u16>>,
    replay_cache: Arc<Mutex<ReplayCache>>,
    active_conns: Arc<AtomicUsize>,
    port: u16,
    discovery_port: u16,
    enable_discovery: bool,
    instance_id: String,
}

impl SharedContext {
    fn is_stopped(&self) -> bool {
        if SHUTDOWN_SIGNALED.load(Ordering::SeqCst) {
            let mut guard = self.fsm.lock().unwrap_or_else(|e| e.into_inner());
            let _ = guard.transition_to(SyncEngineState::Stopped, "Shutdown signal received");
            return true;
        }
        let guard = self.fsm.lock().unwrap_or_else(|e| e.into_inner());
        guard.is_stopped()
    }

    fn request_shutdown(&self, reason: &str) {
        SHUTDOWN_SIGNALED.store(true, Ordering::SeqCst);
        let mut guard = self.fsm.lock().unwrap_or_else(|e| e.into_inner());
        let _ = guard.transition_to(SyncEngineState::Stopped, reason);
    }

    fn current_state(&self) -> SyncEngineState {
        let guard = self.fsm.lock().unwrap_or_else(|e| e.into_inner());
        guard.current_state()
    }

    fn transition_engine(&self, next: SyncEngineState, reason: &str) -> bool {
        let mut guard = self.fsm.lock().unwrap_or_else(|e| e.into_inner());
        match guard.transition_to(next, reason) {
            Ok(()) => true,
            Err(e) => {
                if !guard.is_stopped() {
                    eprintln!("[-] FSM transition rejected: {}", e);
                }
                false
            }
        }
    }

    fn get_peer_ip(&self) -> Option<IpAddr> {
        let guard = self.peer_ip.lock().unwrap_or_else(|e| e.into_inner());
        *guard
    }

    fn get_peer_endpoint(&self) -> Option<(IpAddr, u16)> {
        let ip = self.get_peer_ip()?;
        let port = *self.peer_port.lock().unwrap_or_else(|e| e.into_inner());
        Some((ip, port))
    }

    fn update_known_peer(&self, new_ip: IpAddr, new_port: Option<u16>, source: &str) -> bool {
        if new_ip.is_unspecified() || new_ip.is_multicast() {
            return false;
        }
        let target_port = {
            let mut port_guard = self.peer_port.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(p) = new_port {
                if p > 0 {
                    *port_guard = p;
                }
            }
            *port_guard
        };
        {
            let mut guard = self.peer_ip.lock().unwrap_or_else(|e| e.into_inner());
            if *guard != Some(new_ip) {
                let prev = match *guard {
                    Some(ip) => ip.to_string(),
                    None => "unset".to_string(),
                };
                println!(
                    "[+] Dynamic peer discovered via {}: {}:{} (was {})",
                    source, new_ip, target_port, prev
                );
                *guard = Some(new_ip);
            }
        }
        {
            let mut clip_guard = self.clipboard_state.lock().unwrap_or_else(|e| e.into_inner());
            clip_guard.reset_retry_backoff();
        }
        let state = self.current_state();
        if state == SyncEngineState::Discovering || state == SyncEngineState::Error {
            self.transition_engine(SyncEngineState::Ready, "Peer discovered");
        }
        true
    }
}

fn sleep_interruptible(ctx: &SharedContext, total: Duration) {
    let start = Instant::now();
    while !ctx.is_stopped() {
        let elapsed = start.elapsed();
        if elapsed >= total {
            break;
        }
        let remaining = total.saturating_sub(elapsed);
        thread::sleep(remaining.min(Duration::from_millis(150)));
    }
}

// =====================================================================
// Display Server Detection & Bounded Clipboard Subprocesses
// =====================================================================

fn is_wayland() -> bool {
    if let Ok(display) = env::var("WAYLAND_DISPLAY") {
        let trimmed = display.trim();
        if !trimmed.is_empty() {
            if Path::new(trimmed).is_absolute() {
                if Path::new(trimmed).exists() {
                    return true;
                }
            } else if let Ok(runtime_dir) = env::var("XDG_RUNTIME_DIR") {
                if Path::new(&runtime_dir).join(trimmed).exists() {
                    return true;
                }
            } else {
                return true;
            }
        }
    }
    env::var("XDG_SESSION_TYPE")
        .unwrap_or_default()
        .trim()
        .eq_ignore_ascii_case("wayland")
}

fn read_command_with_timeout_and_limit(
    cmd: &str,
    args: &[&str],
    timeout: Duration,
    max_bytes: usize,
) -> Option<Vec<u8>> {
    let mut child = Command::new(cmd)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;

    let mut stdout = match child.stdout.take() {
        Some(out) => out,
        None => {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
    };

    let (tx, rx) = mpsc::channel::<io::Result<(Vec<u8>, bool)>>();
    let reader_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        let mut exceeded = false;
        loop {
            match stdout.read(&mut chunk) {
                Ok(0) => {
                    if let Err(mpsc::SendError(Ok((mut unsent, _)))) = tx.send(Ok((buf, exceeded)))
                    {
                        zeroize_bytes(&mut unsent);
                    }
                    break;
                }
                Ok(n) => {
                    if buf.len().saturating_add(n) > max_bytes {
                        exceeded = true;
                        zeroize_bytes(&mut buf);
                        buf.clear();
                        let _ = tx.send(Ok((buf, exceeded)));
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    zeroize_bytes(&mut buf);
                    let _ = tx.send(Err(e));
                    break;
                }
            }
        }
        zeroize_bytes(&mut chunk);
    });

    let start = Instant::now();
    let (mut data, exceeded) = match rx.recv_timeout(timeout) {
        Ok(Ok(res)) => res,
        _ => {
            drop(rx);
            let _ = child.kill();
            let _ = child.wait();
            let _ = reader_handle.join();
            return None;
        }
    };

    if exceeded {
        let _ = child.kill();
        let _ = child.wait();
        let _ = reader_handle.join();
        eprintln!(
            "[!] Local clipboard payload exceeds {} bytes; skipping sync.",
            max_bytes
        );
        return None;
    }

    let status_ok = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.success(),
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    break false;
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break false;
            }
        }
    };

    let _ = reader_handle.join();

    if status_ok && !data.is_empty() {
        Some(data)
    } else {
        zeroize_bytes(&mut data);
        None
    }
}

fn write_command_with_timeout(cmd: &str, args: &[&str], input: &[u8], timeout: Duration) -> bool {
    let mut child = match Command::new(cmd)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(_) => return false,
    };

    let mut stdin = match child.stdin.take() {
        Some(s) => s,
        None => {
            let _ = child.kill();
            let _ = child.wait();
            return false;
        }
    };

    let mut success = false;
    thread::scope(|s| {
        let writer = s.spawn(move || {
            let _ = stdin.write_all(input);
            drop(stdin);
        });

        let start = Instant::now();
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    success = status.success();
                    break;
                }
                Ok(None) => {
                    if start.elapsed() >= timeout {
                        let _ = child.kill();
                        let _ = child.wait();
                        success = false;
                        break;
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    success = false;
                    break;
                }
            }
        }
        let _ = writer.join();
    });

    success
}

fn command_exists(cmd: &str) -> bool {
    if let Some(paths) = env::var_os("PATH") {
        for dir in env::split_paths(&paths) {
            let full = dir.join(cmd);
            if full.is_file() {
                return true;
            }
        }
    }
    false
}

fn check_clipboard_tools(wayland: bool) {
    if wayland {
        if !command_exists("wl-paste") || !command_exists("wl-copy") {
            eprintln!(
                "[!] Warning: wl-clipboard (wl-paste/wl-copy) not found in PATH. \
                 Install wl-clipboard for Wayland clipboard sync."
            );
        }
    } else if !command_exists("xclip") && !command_exists("xsel") {
        eprintln!(
            "[!] Warning: neither xclip nor xsel found in PATH. \
             Install xclip (text + PNG) or xsel (text) for X11 clipboard sync."
        );
    }
}

fn get_linux_clipboard(wayland: bool) -> Option<ClipboardData> {
    if wayland {
        if let Some(types_raw) = read_command_with_timeout_and_limit(
            "wl-paste",
            &["--list-types"],
            SUBPROCESS_TIMEOUT,
            64 * 1024,
        ) {
            let types_str = String::from_utf8_lossy(&types_raw);
            let has_png = types_str.lines().any(|l| l.trim() == "image/png");
            let has_utf8 = types_str
                .lines()
                .any(|l| l.trim() == "text/plain;charset=utf-8");
            let has_plain = types_str.lines().any(|l| l.trim() == "text/plain");

            if has_png {
                if let Some(bytes) = read_command_with_timeout_and_limit(
                    "wl-paste",
                    &["-t", "image/png"],
                    SUBPROCESS_TIMEOUT,
                    MAX_PAYLOAD_SIZE,
                ) {
                    return Some(ClipboardData::Image(bytes));
                }
            }
            if has_utf8 || has_plain {
                let mime = if has_utf8 {
                    "text/plain;charset=utf-8"
                } else {
                    "text/plain"
                };
                if let Some(mut bytes) = read_command_with_timeout_and_limit(
                    "wl-paste",
                    &["--no-newline", "-t", mime],
                    SUBPROCESS_TIMEOUT,
                    MAX_PAYLOAD_SIZE,
                ) {
                    let text = String::from_utf8_lossy(&bytes).into_owned();
                    zeroize_bytes(&mut bytes);
                    if !text.is_empty() {
                        return Some(ClipboardData::Text(text));
                    }
                }
            }
        }
    } else if let Some(targets_raw) = read_command_with_timeout_and_limit(
        "xclip",
        &["-selection", "clipboard", "-o", "-t", "TARGETS"],
        SUBPROCESS_TIMEOUT,
        64 * 1024,
    ) {
        let targets_str = String::from_utf8_lossy(&targets_raw);
        let has_png = targets_str.lines().any(|l| l.trim() == "image/png");
        let has_utf8 = targets_str.lines().any(|l| l.trim() == "UTF8_STRING");
        let has_string = targets_str.lines().any(|l| l.trim() == "STRING");

        if has_png {
            if let Some(bytes) = read_command_with_timeout_and_limit(
                "xclip",
                &["-selection", "clipboard", "-t", "image/png", "-o"],
                SUBPROCESS_TIMEOUT,
                MAX_PAYLOAD_SIZE,
            ) {
                return Some(ClipboardData::Image(bytes));
            }
        }
        if has_utf8 || has_string {
            let target = if has_utf8 { "UTF8_STRING" } else { "STRING" };
            if let Some(mut bytes) = read_command_with_timeout_and_limit(
                "xclip",
                &["-selection", "clipboard", "-t", target, "-o"],
                SUBPROCESS_TIMEOUT,
                MAX_PAYLOAD_SIZE,
            ) {
                let text = String::from_utf8_lossy(&bytes).into_owned();
                zeroize_bytes(&mut bytes);
                if !text.is_empty() {
                    return Some(ClipboardData::Text(text));
                }
            }
        }
    } else if let Some(mut bytes) = read_command_with_timeout_and_limit(
        "xsel",
        &["--clipboard", "--output"],
        SUBPROCESS_TIMEOUT,
        MAX_PAYLOAD_SIZE,
    ) {
        let text = String::from_utf8_lossy(&bytes).into_owned();
        zeroize_bytes(&mut bytes);
        if !text.is_empty() {
            return Some(ClipboardData::Text(text));
        }
    }
    None
}

fn set_linux_clipboard(wayland: bool, data: &ClipboardData) -> bool {
    let bytes: &[u8] = match data {
        ClipboardData::Text(text) => text.as_bytes(),
        ClipboardData::Image(b) => b.as_slice(),
    };
    if bytes.is_empty() || bytes.len() > MAX_PAYLOAD_SIZE {
        return false;
    }

    if wayland {
        let args: &[&str] = match data {
            ClipboardData::Text(_) => &["-t", "text/plain;charset=utf-8"],
            ClipboardData::Image(_) => &["-t", "image/png"],
        };
        return write_command_with_timeout("wl-copy", args, bytes, SUBPROCESS_TIMEOUT);
    }

    let xclip_args: &[&str] = match data {
        ClipboardData::Text(_) => &["-selection", "clipboard", "-t", "UTF8_STRING", "-i"],
        ClipboardData::Image(_) => &["-selection", "clipboard", "-t", "image/png", "-i"],
    };
    if write_command_with_timeout("xclip", xclip_args, bytes, SUBPROCESS_TIMEOUT) {
        return true;
    }

    if matches!(data, ClipboardData::Text(_)) {
        return write_command_with_timeout(
            "xsel",
            &["--clipboard", "--input"],
            bytes,
            SUBPROCESS_TIMEOUT,
        );
    }

    false
}

// =====================================================================
// Networking Engine (Bounded Concurrency TCP + Authenticated UDP Discovery)
// =====================================================================

struct ConnectionGuard {
    counter: Arc<AtomicUsize>,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::SeqCst);
    }
}

fn try_acquire_connection_slot(counter: &Arc<AtomicUsize>) -> Option<ConnectionGuard> {
    loop {
        let current = counter.load(Ordering::SeqCst);
        if current >= MAX_CONCURRENT_CONNECTIONS {
            return None;
        }
        if counter
            .compare_exchange(current, current + 1, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            return Some(ConnectionGuard {
                counter: Arc::clone(counter),
            });
        }
    }
}

fn read_exact_with_deadline(
    stream: &mut TcpStream,
    expected_len: usize,
    deadline: Instant,
    ctx: &SharedContext,
) -> Result<Vec<u8>, String> {
    let mut buffer = Vec::with_capacity(expected_len.min(RECV_CHUNK_SIZE));
    let mut chunk = [0u8; 16384];

    while buffer.len() < expected_len {
        if ctx.is_stopped() {
            zeroize_bytes(&mut buffer);
            return Err("Daemon shutting down".to_string());
        }
        let now = Instant::now();
        if now >= deadline {
            zeroize_bytes(&mut buffer);
            return Err("Transfer deadline exceeded".to_string());
        }
        let remaining_time = deadline.saturating_duration_since(now);
        let read_timeout = remaining_time.min(SOCKET_IO_TIMEOUT);
        if stream.set_read_timeout(Some(read_timeout)).is_err() {
            zeroize_bytes(&mut buffer);
            return Err("Failed to set socket read timeout".to_string());
        }

        let remaining_bytes = expected_len - buffer.len();
        let to_read = remaining_bytes.min(chunk.len());
        match stream.read(&mut chunk[..to_read]) {
            Ok(0) => {
                zeroize_bytes(&mut buffer);
                return Err("Connection closed prematurely".to_string());
            }
            Ok(n) => {
                buffer.extend_from_slice(&chunk[..n]);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                zeroize_bytes(&mut buffer);
                return Err(format!("Socket read error: {}", e));
            }
        }
    }

    zeroize_bytes(&mut chunk);
    Ok(buffer)
}

fn handle_tcp_client(
    mut stream: TcpStream,
    peer_addr: SocketAddr,
    wayland: bool,
    ctx: SharedContext,
    _guard: ConnectionGuard,
) {
    let mut item_fsm = ClipboardItemFSM::new();
    let _ = item_fsm.transition_to(ClipboardItemState::Received, "Incoming TCP connection");

    if let Err(e) = stream.set_nonblocking(false) {
        let _ = item_fsm.transition_to(ClipboardItemState::Rejected, "Socket mode setup failed");
        eprintln!("[-] Failed to configure client socket from {}: {}", peer_addr.ip(), e);
        return;
    }

    let deadline = Instant::now() + MAX_TRANSFER_DURATION;

    let mut header_bytes = match read_exact_with_deadline(&mut stream, PACKET_HEADER_SIZE, deadline, &ctx) {
        Ok(b) => b,
        Err(e) => {
            let _ = item_fsm.transition_to(ClipboardItemState::Rejected, "Incomplete header");
            eprintln!("[-] Rejected incomplete packet from {}: {}", peer_addr.ip(), e);
            return;
        }
    };

    let _ = item_fsm.transition_to(ClipboardItemState::Authenticating, "Validating header");
    let now = match current_unix_secs() {
        Ok(t) => t,
        Err(e) => {
            zeroize_bytes(&mut header_bytes);
            let _ = item_fsm.transition_to(ClipboardItemState::Rejected, "Clock error");
            eprintln!("[-] Clock error: {}", e);
            return;
        }
    };

    let parsed_hdr = match parse_and_validate_header(&header_bytes, now) {
        Ok(h) => h,
        Err(e) => {
            zeroize_bytes(&mut header_bytes);
            let _ = item_fsm.transition_to(ClipboardItemState::Rejected, "Header validation failed");
            eprintln!("[-] Rejected invalid header from {}: {}", peer_addr.ip(), e);
            return;
        }
    };

    if (parsed_hdr.pkt_type != PKT_TEXT && parsed_hdr.pkt_type != PKT_IMAGE) || parsed_hdr.length == 0 {
        zeroize_bytes(&mut header_bytes);
        let _ = item_fsm.transition_to(ClipboardItemState::Rejected, "Empty or non-clipboard TCP packet");
        eprintln!(
            "[-] Rejected unexpected or empty TCP packet (type={}, len={}) from {}",
            parsed_hdr.pkt_type,
            parsed_hdr.length,
            peer_addr.ip()
        );
        return;
    }

    let mut payload_bytes = match read_exact_with_deadline(&mut stream, parsed_hdr.length, deadline, &ctx) {
        Ok(b) => b,
        Err(e) => {
            zeroize_bytes(&mut header_bytes);
            let _ = item_fsm.transition_to(ClipboardItemState::Rejected, "Incomplete payload");
            eprintln!("[-] Rejected incomplete payload from {}: {}", peer_addr.ip(), e);
            return;
        }
    };

    let mut full_packet = Vec::with_capacity(PACKET_HEADER_SIZE + payload_bytes.len());
    full_packet.extend_from_slice(&header_bytes);
    full_packet.extend_from_slice(&payload_bytes);
    zeroize_bytes(&mut header_bytes);
    zeroize_bytes(&mut payload_bytes);

    let unpack_result = unpack_packet(&ctx.key, &full_packet, Some(ctx.replay_cache.as_ref()));
    zeroize_bytes(&mut full_packet);

    match unpack_result {
        Ok((pkt_type, mut decrypted)) => {
            let _ = item_fsm.transition_to(ClipboardItemState::Authenticated, "HMAC & replay verified");
            let _ = item_fsm.transition_to(ClipboardItemState::Decrypted, "Payload decrypted");

            let data = match pkt_type {
                PKT_TEXT => {
                    let text = String::from_utf8_lossy(&decrypted).into_owned();
                    zeroize_bytes(&mut decrypted);
                    ClipboardData::Text(text)
                }
                PKT_IMAGE => ClipboardData::Image(decrypted),
                _ => {
                    zeroize_bytes(&mut decrypted);
                    let _ = item_fsm.transition_to(ClipboardItemState::Rejected, "Unexpected packet type");
                    return;
                }
            };

            let (full_hash, short_hash) = ClipboardState::calculate_hashes(&data);
            println!(
                "[+] Received authenticated sync from {} (hash: {}). Updating clipboard.",
                peer_addr.ip(),
                short_hash
            );

            let applied = {
                let mut guard = ctx.clipboard_state.lock().unwrap_or_else(|e| e.into_inner());
                let ok = set_linux_clipboard(wayland, &data);
                if ok {
                    guard.update_received(full_hash);
                }
                ok
            };

            if applied {
                let _ = item_fsm.transition_to(ClipboardItemState::Applied, "Local clipboard updated");
            } else {
                let _ = item_fsm.transition_to(ClipboardItemState::Rejected, "Failed to update clipboard");
                eprintln!("[-] Failed to apply incoming clipboard payload (hash: {}).", short_hash);
            }

            ctx.update_known_peer(peer_addr.ip(), None, "authenticated TCP sync");
        }
        Err(e) => {
            if item_fsm.current_state() != ClipboardItemState::Rejected {
                let _ = item_fsm.transition_to(ClipboardItemState::Rejected, "Authentication failed");
            }
            eprintln!("[-] Rejected unauthenticated packet from {}: {}", peer_addr.ip(), e);
        }
    }
}

fn send_to_peer(
    peer_ip: IpAddr,
    port: u16,
    key: &SecretKey,
    data: &ClipboardData,
) -> Result<(), String> {
    let mut item_fsm = ClipboardItemFSM::new();
    item_fsm.transition_to(ClipboardItemState::Captured, "Local clipboard captured")?;

    let (pkt_type, payload) = match data {
        ClipboardData::Text(text) => (PKT_TEXT, text.as_bytes()),
        ClipboardData::Image(bytes) => (PKT_IMAGE, bytes.as_slice()),
    };

    if payload.is_empty() || payload.len() > MAX_PAYLOAD_SIZE {
        let _ = item_fsm.transition_to(ClipboardItemState::Rejected, "Empty or oversized payload");
        return Err("Payload is empty or exceeds maximum size".to_string());
    }

    let packet = match pack_packet(key, pkt_type, payload) {
        Ok(p) => {
            item_fsm.transition_to(ClipboardItemState::Encrypted, "Encrypted and authenticated")?;
            p
        }
        Err(e) => {
            let _ = item_fsm.transition_to(ClipboardItemState::Rejected, "Encryption failed");
            return Err(e);
        }
    };

    let addr = SocketAddr::new(peer_ip, port);
    let mut stream = match TcpStream::connect_timeout(&addr, Duration::from_secs(3)) {
        Ok(s) => s,
        Err(e) => {
            let _ = item_fsm.transition_to(ClipboardItemState::Rejected, "Peer connect failed");
            return Err(format!("Connect failed: {}", e));
        }
    };

    let _ = stream.set_write_timeout(Some(SOCKET_IO_TIMEOUT));
    let _ = stream.set_read_timeout(Some(SOCKET_IO_TIMEOUT));

    item_fsm.transition_to(ClipboardItemState::Transmitted, "Writing encrypted packet")?;
    if let Err(e) = stream.write_all(&packet) {
        let _ = item_fsm.transition_to(ClipboardItemState::Rejected, "Write failed");
        return Err(format!("Write failed: {}", e));
    }
    let _ = stream.flush();

    item_fsm.transition_to(ClipboardItemState::Delivered, "Packet delivered")?;
    Ok(())
}

fn run_server(wayland: bool, ctx: SharedContext) {
    let listener = match TcpListener::bind(("0.0.0.0", ctx.port)) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("[-] Could not bind TCP server on port {}: {}", ctx.port, e);
            ctx.transition_engine(SyncEngineState::Error, "TCP bind failed");
            return;
        }
    };

    if let Err(e) = listener.set_nonblocking(true) {
        eprintln!("[-] Failed to set non-blocking mode on TCP listener: {}", e);
        ctx.transition_engine(SyncEngineState::Error, "TCP nonblocking setup failed");
        return;
    }

    println!("[+] Secure Rust TCP Server listening on port {}...", ctx.port);

    let mut consecutive_errors: usize = 0;
    while !ctx.is_stopped() {
        match listener.accept() {
            Ok((stream, peer_addr)) => {
                consecutive_errors = 0;
                let guard = match try_acquire_connection_slot(&ctx.active_conns) {
                    Some(g) => g,
                    None => {
                        eprintln!(
                            "[-] Dropping connection from {}: max concurrency ({}) reached",
                            peer_addr.ip(),
                            MAX_CONCURRENT_CONNECTIONS
                        );
                        drop(stream);
                        continue;
                    }
                };

                let client_ctx = ctx.clone();
                if let Err(e) = thread::Builder::new()
                    .name("tcp-client".to_string())
                    .spawn(move || {
                        handle_tcp_client(stream, peer_addr, wayland, client_ctx, guard);
                    })
                {
                    eprintln!("[-] Failed to spawn client thread: {}", e);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(50));
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                consecutive_errors += 1;
                eprintln!("[-] Error accepting TCP stream: {}", e);
                if consecutive_errors >= MAX_CONSECUTIVE_NET_ERRORS {
                    ctx.transition_engine(SyncEngineState::Error, "Repeated TCP accept failures");
                    break;
                }
                sleep_interruptible(&ctx, Duration::from_millis(250));
            }
        }
    }
}

fn run_discovery_listener(ctx: SharedContext) {
    let sock = match UdpSocket::bind(("0.0.0.0", ctx.discovery_port)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!(
                "[-] Could not bind UDP discovery listener on port {}: {}",
                ctx.discovery_port, e
            );
            return;
        }
    };
    let _ = sock.set_broadcast(true);
    let _ = sock.set_read_timeout(Some(Duration::from_secs(1)));

    println!(
        "[+] Linux UDP Discovery listener active on port {}...",
        ctx.discovery_port
    );

    let mut buf = [0u8; 4096];
    let mut consecutive_errors: usize = 0;

    while !ctx.is_stopped() {
        match sock.recv_from(&mut buf) {
            Ok((n, src_addr)) => {
                consecutive_errors = 0;
                if let Ok((pkt_type, mut payload)) =
                    unpack_packet(&ctx.key, &buf[..n], Some(ctx.replay_cache.as_ref()))
                {
                    if (pkt_type == PKT_DISCOVERY || pkt_type == PKT_DISCOVERY_ACK)
                        && payload.len() <= MAX_DISCOVERY_PAYLOAD_BYTES
                    {
                        if let Ok(meta) = serde_json::from_slice::<DiscoveryPayload>(&payload) {
                            let is_self = meta.instance_id.as_deref()
                                == Some(ctx.instance_id.as_str());
                            let port_valid = meta.port.map_or(true, |p| p > 0);
                            let ack_valid = pkt_type != PKT_DISCOVERY_ACK
                                || meta.status.as_deref().map_or(true, |s| s == "ack");
                            if !is_self
                                && port_valid
                                && ack_valid
                                && ctx.update_known_peer(src_addr.ip(), meta.port, "UDP beacon")
                            {
                                if pkt_type == PKT_DISCOVERY {
                                    let ack = DiscoveryPayload {
                                        role: "linux".to_string(),
                                        port: Some(ctx.port),
                                        status: Some("ack".to_string()),
                                        instance_id: Some(ctx.instance_id.clone()),
                                    };
                                    if let Ok(ack_bytes) = serde_json::to_vec(&ack) {
                                        if let Ok(ack_pkt) =
                                            pack_packet(&ctx.key, PKT_DISCOVERY_ACK, &ack_bytes)
                                        {
                                            let dest = SocketAddr::new(
                                                src_addr.ip(),
                                                ctx.discovery_port,
                                            );
                                            let _ = sock.send_to(&ack_pkt, dest);
                                        }
                                    }
                                }
                            }
                        }
                    }
                    zeroize_bytes(&mut payload);
                }
            }
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock
                    || e.kind() == io::ErrorKind::TimedOut
                    || e.kind() == io::ErrorKind::Interrupted =>
            {
                continue;
            }
            Err(e) => {
                consecutive_errors += 1;
                eprintln!("[-] Discovery listener error: {}", e);
                if consecutive_errors >= MAX_CONSECUTIVE_NET_ERRORS {
                    break;
                }
                sleep_interruptible(&ctx, Duration::from_millis(500));
            }
        }
    }
    zeroize_bytes(&mut buf);
}

fn run_discovery_beacon(ctx: SharedContext) {
    let sock = match UdpSocket::bind("0.0.0.0:0") {
        Ok(s) => s,
        Err(e) => {
            eprintln!("[-] Could not bind UDP discovery beacon socket: {}", e);
            return;
        }
    };
    let _ = sock.set_broadcast(true);

    let beacon_meta = DiscoveryPayload {
        role: "linux".to_string(),
        port: Some(ctx.port),
        status: None,
        instance_id: Some(ctx.instance_id.clone()),
    };
    let beacon_bytes = match serde_json::to_vec(&beacon_meta) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("[-] Failed to serialize discovery beacon payload: {}", e);
            return;
        }
    };

    while !ctx.is_stopped() {
        if let Ok(bcast_pkt) = pack_packet(&ctx.key, PKT_DISCOVERY, &beacon_bytes) {
            let _ = sock.send_to(&bcast_pkt, ("255.255.255.255", ctx.discovery_port));
        }

        if let Some(IpAddr::V4(peer_v4)) = ctx.get_peer_ip() {
            if let Ok(unicast_pkt) = pack_packet(&ctx.key, PKT_DISCOVERY, &beacon_bytes) {
                let dest = SocketAddr::new(IpAddr::V4(peer_v4), ctx.discovery_port);
                let _ = sock.send_to(&unicast_pkt, dest);
            }
        }

        let wait_secs = match ctx.current_state() {
            SyncEngineState::Discovering | SyncEngineState::Error => 5,
            _ => 20,
        };
        sleep_interruptible(&ctx, Duration::from_secs(wait_secs));
    }
}

// =====================================================================
// Main Daemon Entrypoint
// =====================================================================

fn main() {
    install_signal_handlers();

    let mut config = match load_config() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("[-] {}", e);
            std::process::exit(1);
        }
    };

    let wayland = is_wayland();
    println!(
        "[+] Session Display Server Type: {}",
        if wayland { "WAYLAND" } else { "X11" }
    );
    check_clipboard_tools(wayland);

    let master_key = Arc::new(derive_master_key(config.secret_key.trim()));
    // Zeroize plaintext secret immediately after key derivation
    zeroize_string(&mut config.secret_key);

    let instance_id = match generate_instance_id() {
        Ok(id) => id,
        Err(e) => {
            eprintln!("[-] CSPRNG unavailable for instance ID: {}", e);
            std::process::exit(1);
        }
    };

    let initial_peer_ip = parse_valid_peer_ip(&config.peer_ip);
    if initial_peer_ip.is_none() && !config.enable_discovery {
        eprintln!(
            "[-] Invalid peer_ip '{}' in config.json and discovery is disabled.",
            config.peer_ip
        );
        std::process::exit(1);
    }

    let ctx = SharedContext {
        key: master_key,
        fsm: Arc::new(Mutex::new(SyncEngineFSM::new())),
        clipboard_state: Arc::new(Mutex::new(ClipboardState::new())),
        peer_ip: Arc::new(Mutex::new(initial_peer_ip)),
        peer_port: Arc::new(Mutex::new(config.port)),
        replay_cache: Arc::new(Mutex::new(ReplayCache::new(
            REPLAY_WINDOW_SECS,
            MAX_REPLAY_CACHE_ENTRIES,
        ))),
        active_conns: Arc::new(AtomicUsize::new(0)),
        port: config.port,
        discovery_port: config.discovery_port,
        enable_discovery: config.enable_discovery,
        instance_id,
    };

    let initial_state = if ctx.enable_discovery {
        SyncEngineState::Discovering
    } else {
        SyncEngineState::Ready
    };
    if !ctx.transition_engine(initial_state, "Startup") {
        std::process::exit(1);
    }

    // Populate initial hash if clipboard already has content
    if let Some(init_data) = get_linux_clipboard(wayland) {
        let (full_hash, short_hash) = ClipboardState::calculate_hashes(&init_data);
        let mut guard = ctx.clipboard_state.lock().unwrap_or_else(|e| e.into_inner());
        guard.update_received(full_hash);
        println!(
            "[+] Linux monitor initialized with current clipboard (hash: {}).",
            short_hash
        );
    }

    let mut handles = Vec::new();

    // Start background TCP receiver server
    {
        let server_ctx = ctx.clone();
        if let Ok(h) = thread::Builder::new()
            .name("tcp-server".to_string())
            .spawn(move || {
                run_server(wayland, server_ctx);
            })
        {
            handles.push(h);
        }
    }

    // Start background UDP discovery listener and beacon when enabled
    if ctx.enable_discovery {
        let listener_ctx = ctx.clone();
        if let Ok(h) = thread::Builder::new()
            .name("udp-discovery-listener".to_string())
            .spawn(move || {
                run_discovery_listener(listener_ctx);
            })
        {
            handles.push(h);
        }

        let beacon_ctx = ctx.clone();
        if let Ok(h) = thread::Builder::new()
            .name("udp-discovery-beacon".to_string())
            .spawn(move || {
                run_discovery_beacon(beacon_ctx);
            })
        {
            handles.push(h);
        }
    }

    let interval = Duration::from_secs_f32(config.poll_interval);
    println!(
        "[+] Secure Clipboard Monitor started. Polling every {}s...",
        config.poll_interval
    );

    while !ctx.is_stopped() {
        if let Some(data) = get_linux_clipboard(wayland) {
            let (full_hash, short_hash) = ClipboardState::calculate_hashes(&data);
            let should_send = {
                let guard = ctx.clipboard_state.lock().unwrap_or_else(|e| e.into_inner());
                guard.should_attempt_send(&full_hash)
            };

            if should_send {
                if let Some((peer_ip, peer_port)) = ctx.get_peer_endpoint() {
                    if ctx.transition_engine(SyncEngineState::Transferring, "Outbound sync") {
                        println!(
                            "[*] Local change detected (hash: {}). Encrypting and syncing to {}:{}...",
                            short_hash, peer_ip, peer_port
                        );
                        match send_to_peer(peer_ip, peer_port, &ctx.key, &data) {
                            Ok(()) => {
                                {
                                    let mut guard = ctx
                                        .clipboard_state
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner());
                                    guard.mark_send_succeeded(full_hash);
                                }
                                println!("[+] Sync complete.");
                                ctx.transition_engine(SyncEngineState::Ready, "Sync finished");
                            }
                            Err(e) => {
                                {
                                    let mut guard = ctx
                                        .clipboard_state
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner());
                                    guard.mark_send_failed(full_hash);
                                }
                                eprintln!(
                                    "[-] Peer {}:{} unreachable ({}). Will retry on reconnect.",
                                    peer_ip, peer_port, e
                                );
                                let next = if ctx.enable_discovery {
                                    SyncEngineState::Discovering
                                } else {
                                    SyncEngineState::Ready
                                };
                                ctx.transition_engine(next, "Peer unreachable");
                            }
                        }
                    }
                } else {
                    let newly_queued = {
                        let mut guard = ctx
                            .clipboard_state
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        let is_new = guard.failed_hash.as_deref() != Some(full_hash.as_str());
                        guard.mark_send_failed(full_hash);
                        is_new
                    };
                    if newly_queued {
                        eprintln!(
                            "[-] Local change detected (hash: {}), waiting for peer discovery.",
                            short_hash
                        );
                    }
                }
            }
        }
        sleep_interruptible(&ctx, interval);
    }

    println!("[*] Stopping Secure Clipboard Sync Daemon gracefully...");
    ctx.request_shutdown("Main loop exited");
    for handle in handles {
        let _ = handle.join();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sync_engine_fsm_transitions() {
        let mut fsm = SyncEngineFSM::new();
        assert_eq!(fsm.current_state(), SyncEngineState::Uninitialized);
        assert!(fsm
            .transition_to(SyncEngineState::Discovering, "start")
            .is_ok());
        assert!(fsm
            .transition_to(SyncEngineState::Transferring, "opportunistic send")
            .is_ok());
        assert!(fsm
            .transition_to(SyncEngineState::Ready, "send ok")
            .is_ok());
        assert!(fsm
            .transition_to(SyncEngineState::Stopped, "shutdown")
            .is_ok());
        assert!(fsm.is_stopped());
        assert!(fsm
            .transition_to(SyncEngineState::Ready, "illegal resume")
            .is_err());
        assert!(fsm
            .transition_to(SyncEngineState::Uninitialized, "explicit reset")
            .is_ok());
    }

    #[test]
    fn test_clipboard_item_fsm_lifecycles() {
        let mut outbound = ClipboardItemFSM::new();
        assert!(outbound.transition_to(ClipboardItemState::Captured, "cap").is_ok());
        assert!(outbound.transition_to(ClipboardItemState::Encrypted, "enc").is_ok());
        assert!(outbound.transition_to(ClipboardItemState::Transmitted, "tx").is_ok());
        assert!(outbound.transition_to(ClipboardItemState::Delivered, "ok").is_ok());
        // Terminal state must reject further transitions
        assert!(outbound.transition_to(ClipboardItemState::Rejected, "late").is_err());

        let mut inbound = ClipboardItemFSM::new();
        assert!(inbound.transition_to(ClipboardItemState::Received, "rx").is_ok());
        assert!(inbound
            .transition_to(ClipboardItemState::Authenticating, "auth")
            .is_ok());
        assert!(inbound
            .transition_to(ClipboardItemState::Authenticated, "verified")
            .is_ok());
        assert!(inbound.transition_to(ClipboardItemState::Decrypted, "dec").is_ok());
        assert!(inbound.transition_to(ClipboardItemState::Applied, "set").is_ok());
        assert!(inbound.transition_to(ClipboardItemState::Idle, "reset").is_err());
    }

    #[test]
    fn test_pack_unpack_and_security_checks() {
        let key = derive_master_key("super-strong-shared-secret-key-2026");
        let wrong_key = derive_master_key("different-shared-secret-key-2026");
        let payload = b"Sensitive clipboard payload \n with trailing newline\n";

        let pkt = pack_packet(&key, PKT_TEXT, payload).expect("pack should succeed");
        let cache = Mutex::new(ReplayCache::new(REPLAY_WINDOW_SECS, 64));

        let (pkt_type, decrypted) =
            unpack_packet(&key, &pkt, Some(&cache)).expect("valid packet should unpack");
        assert_eq!(pkt_type, PKT_TEXT);
        assert_eq!(decrypted.as_slice(), &payload[..]);

        // Replay must be rejected
        assert!(unpack_packet(&key, &pkt, Some(&cache)).is_err());

        // Wrong key must be rejected
        assert!(unpack_packet(&wrong_key, &pkt, None).is_err());

        // Tampered ciphertext must be rejected
        let mut tampered = pkt.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(unpack_packet(&key, &tampered, None).is_err());

        // Trailing bytes must be rejected
        let mut with_trailing = pkt.clone();
        with_trailing.push(0xAA);
        assert!(unpack_packet(&key, &with_trailing, None).is_err());

        // Expired timestamp must be rejected
        let future_now = current_unix_secs().unwrap() + REPLAY_WINDOW_SECS + 10;
        assert!(unpack_packet_at(&key, &pkt, None, future_now).is_err());
    }

    #[test]
    fn test_constant_time_eq_and_zeroize() {
        assert!(constant_time_eq(b"abcdef", b"abcdef"));
        assert!(!constant_time_eq(b"abcdef", b"abcdeg"));
        assert!(!constant_time_eq(b"abc", b"abcd"));

        let mut buf = [0x5Au8; 32];
        zeroize_bytes(&mut buf);
        assert_eq!(buf, [0u8; 32]);
    }

    #[test]
    fn test_replay_cache_bounded_eviction() {
        let mut cache = ReplayCache::new(60, 16);
        for i in 0u8..32 {
            let tag = [i; 32];
            assert!(cache.check_and_record(tag));
        }
        assert!(cache.order.len() <= 16);
        assert!(cache.seen.len() <= 16);
        // Most recent entry is still present
        assert!(!cache.check_and_record([31u8; 32]));
    }

    #[test]
    fn test_peer_ip_validation() {
        assert!(parse_valid_peer_ip("192.168.1.50").is_some());
        assert!(parse_valid_peer_ip("fe80::1").is_some());
        assert!(parse_valid_peer_ip("0.0.0.0").is_none());
        assert!(parse_valid_peer_ip("::").is_none());
        assert!(parse_valid_peer_ip("224.0.0.1").is_none());
        assert!(parse_valid_peer_ip("not-an-ip").is_none());
    }

    #[test]
    fn test_clipboard_state_retry_and_recovery() {
        let mut st = ClipboardState::new();
        let h = "abc123".to_string();
        assert!(st.should_attempt_send(&h));
        st.mark_send_failed(h.clone());
        // Suppressed during backoff window
        assert!(!st.should_attempt_send(&h));
        // Peer discovered -> backoff cleared -> retries immediately
        st.reset_retry_backoff();
        assert!(st.should_attempt_send(&h));
        // Once delivered, no further duplicate sends
        st.mark_send_succeeded(h.clone());
        assert!(!st.should_attempt_send(&h));
    }

    #[test]
    fn test_cross_platform_kat_vectors() {
        let mk = derive_master_key("kat-shared-secret-2026-verify");
        let (ek, ak) = derive_subkeys(&mk);
        let nonce: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
        let pt = b"Cross-platform KAT payload for CS02!";
        let ct = xor_keystream(ek.as_bytes(), &nonce, pt);

        assert_eq!(
            bytes_to_hex(mk.as_bytes()),
            "c3f02ff28a9f443f6f341f524b57a3f060f7cbad9cb146bb100635d8f2850fce"
        );
        assert_eq!(
            bytes_to_hex(ek.as_bytes()),
            "6dd5c16beded10fee9e65ef16bbe7df8512d541f9df19285384dffdb1249dced"
        );
        assert_eq!(
            bytes_to_hex(ak.as_bytes()),
            "6b194ee7b975794aa19c27dcf6dbd4af3d7d0c14a899d2b667dfd1c264b79fab"
        );
        assert_eq!(
            bytes_to_hex(&ct),
            "715604cf902376a41e1fc4793f5eb1dabfdc22a8dd56b8d47b1ad9741df68e3da10ce7ce"
        );
        assert_eq!(xor_keystream(ek.as_bytes(), &nonce, &ct).as_slice(), &pt[..]);
    }
}
