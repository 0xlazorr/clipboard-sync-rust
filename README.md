# Secure Bi-Directional Clipboard Sync (Rust Edition)

A lightweight Linux clipboard synchronization daemon in Rust paired with an Android Termux companion client (or another Linux peer), using the `CS02` authenticated protocol. Wire-compatible with [`clipboard-sync`](https://github.com/0xlazorr/clipboard-sync).

## Security and Reliability Architecture

- **Explicit Finite State Machines:** `SyncEngineFSM` and `ClipboardItemFSM` govern daemon lifecycle and per-item sync transitions.
- **Authenticated Encryption (`CS02`):** Derives a 256-bit master key via PBKDF2-HMAC-SHA256 (100,000 iterations) and domain-separated subkeys (`CS02-ENC-KEY-v1`, `CS02-MAC-KEY-v1`). Encrypts payloads with HMAC-SHA256 CTR keystream and authenticates headers and ciphertexts in constant time before decryption or replay-cache insertion.
- **Memory Zeroization and Sanitized Logging:** Volatile zeroization clears secret keys, config buffers, and clipboard payloads on drop; logs emit only 12-character SHA-256 fingerprints.
- **Dynamic LAN Auto-Discovery and Offline Retry:** Discovers peers via authenticated UDP beacons with peer-port propagation and retries unsynced clipboard changes automatically when a peer reconnects.
- **Wayland and X11 Support:** Verifies active Wayland sockets before choosing `wl-clipboard` (`wl-paste --no-newline` / `wl-copy`), and supports `xclip` and `xsel` on X11.

## Quick Start (Linux)

### 1. Prerequisites
- Rust toolchain (`cargo` / `rustc`)
- On Wayland: `wl-clipboard` (`wl-copy`, `wl-paste`)
- On X11: `xclip` (supports text and PNG) or `xsel` (text)

### 2. Build and Run
On first run, `clipboard-sync` generates a random 256-bit `secret_key` in `config.json` with `0600` permissions (`config.json` is gitignored). You can also copy `config.example.json` to `config.json` first:

```bash
git clone https://github.com/0xlazorr/clipboard-sync-rust.git
cd clipboard-sync-rust
cargo build --release
./target/release/clipboard-sync
```

### 3. Systemd User Service
```bash
mkdir -p ~/.config/systemd/user
cp clipboard-sync.service ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now clipboard-sync.service
```

## Android Setup (Termux)

1. Install **Termux** and **Termux:API** from F-Droid, then run `pkg update && pkg install python termux-api`.
2. Copy `protocol.py` and `android_sync.py` to Termux, create `config.json` (`chmod 600 config.json`) with the same `secret_key` generated on Linux, and run:
   ```bash
   python android_sync.py
   ```

## Testing

```bash
cargo test --verbose
python3 -m unittest discover -s tests -v
```
