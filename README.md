# Mirage (`mirage-img`)

**Plausibly deniable, multi-key encrypted disk images & uniform shard directories built for BitTorrent distribution and driverless mounting on Windows, Linux, and macOS.**

Mirage takes the classic TrueCrypt hidden-volume idea and reimagines it for modern distributed sharing:

- **One `.img` / `.iso` (or one directory of uniform `.img` shards)** can hold **up to 128 independent encrypted volumes** alongside an optional **unencrypted public ISO region** (for READMEs, descriptions, and public files).
- **Different decryption keys reveal different filesystems** — without a key, every unused slot, unused block, and other hidden volume is cryptographically indistinguishable from uniform CSPRNG noise (`~7.9998 bits/byte` entropy, zero cleartext magic bytes).
- **Zero external dependencies** — runs anywhere with Node.js ≥ 20, and ships with a **single-file offline browser unlocker** (`web/unlock.html`).

---

## Why Mirage?

| Capability | How Mirage Does It |
|---|---|
| **TrueCrypt-Style Plausible Deniability** | 128 fixed-size AES-256-GCM encrypted header slots + Fisher-Yates shuffled 64 KiB encrypted blocks across the entire image/shard space. |
| **Unencrypted Public Region (Polyglot `.iso`)** | Optional standard ISO 9660 + Joliet + Rock Ridge filesystem at offset `0`. Double-click `release.iso` on Windows/macOS or `mount -o loop` on Linux with **zero tools and zero keys** to view only public files; hidden encrypted blocks start at the next 64 KiB boundary. |
| **Torrent-Native Sharding** | Pack directly into uniform shards (`0000.img`, `0001.img`, ...), losslessly `split`/`join` anytime without re-encryption, and generate `.torrent` + `magnet:` URIs built-in. |
| **Self-Healing Parity Shards** | Pure-JS GF(256) Cauchy Reed-Solomon parity shards (`--parity m`) — also uniform random bytes — survive up to `m` lost/corrupt shards and auto-locate silent single-shard corruption when `m ≥ 2`. |
| **Driverless Mounting (Windows / Linux / macOS)** | Every hidden volume is a real **ISO 9660 + Joliet + Rock Ridge** image. Mount via live in-memory **WebDAV**, **Auto-ISO** (native `Mount-DiskImage` / `udisksctl`+`/dev/shm` / `hdiutil`, avoiding Windows' 50 MB WebDAV limit), **Linux NBD** kernel block device, native `.iso` export, or offline **`web/unlock.html`**. |
| **Multi-Key Loading & Shared Volumes** | Load one key or an entire keyring at once to mount all matching volumes together (`/<LABEL_1>/`, `/<LABEL_2>/`, ... or `--merge` overlay). Multiple distinct keys can also unlock the same volume (LUKS-style keyslots, zero block duplication). |
| **Immutable Base + Patch / Update Shards** | Keep your large base torrent swarm untouched and publish tiny update containers: **file-level overlays** (add/modify/whiteout-delete) and **shift-aware 2 KiB ISO sector binary diffs** (`MBP1`) for huge Linux ISOs / SquashFS images. |
| **Key Tokens, Encrypted Keyrings, Signing & Rotation** | Shareable `mirage1:...` key tokens (with pinned Ed25519 publisher pubkeys), encrypted `MKR1` local keyrings locked by one master passphrase, hidden Ed25519 signatures inside encrypted payloads, and 64 KiB header-override key rotation. |

---

## How It Looks: No Keys vs. Wrong Keys vs. Multiple Keys

Suppose you pack a shard directory with:
- An **unencrypted public region** (`INFO`: `README.txt`, `docs/description.md`)
- A hidden volume for **`keyA`** (`VOL_A`: `a/alpha.txt`)
- A hidden volume for **`keyB`** (`VOL_B`: `b/beta.txt`)

```text
No keys (or raw OS mount of release.iso)       Wrong key (-k wrongKey)
/                                              /
├── README.txt                                 ├── README.txt
└── docs/description.md                        └── docs/description.md
                                               (indistinguishable from no hidden volumes)

Only keyA (-k keyA)                            Both keys (-k keyA -k keyB or --keyring)
/                                              /
├── INFO/                                      ├── INFO/
│   ├── README.txt                             │   ├── README.txt
│   └── docs/description.md                    │   └── docs/description.md
└── VOL_A/                                     ├── VOL_A/
    └── a/alpha.txt                            │   └── a/alpha.txt
                                               └── VOL_B/
                                                   └── b/beta.txt
```
*(Pass `--merge` to overlay all unlocked volumes flat at `/`, or `--no-public` to omit the unencrypted public region.)*

---

## Quick Start

Requires **Node.js ≥ 20** (`npm install` is not required — zero third-party packages).

### 1. Generate a Publisher Signing Key & Shareable Volume Key Tokens

```bash
# Optional: create an Ed25519 publisher keypair for verifying volumes & future patches
node src/cli.mjs keygen -o ./publisher

# Generate copy-pasteable mirage1:... tokens (256-bit random secret + pinned Ed25519 pubkey)
TOK_A=$(node src/cli.mjs token generate --label VOL_A --sign ./publisher.key)
TOK_B=$(node src/cli.mjs token generate --label VOL_B --sign ./publisher.key)
```

### 2. Pack Shards + Unencrypted README + Parity + BitTorrent Metadata

```bash
node src/cli.mjs pack \
  -o ./release_shards \
  --shard-size 16M \
  --parity 2 \
  --sign ./publisher.key \
  --public ./public_readmes --public-label INFO \
  --torrent -t "udp://tracker.opentrackr.org:1337/announce" \
  -v "$TOK_A:./folder_a:VOL_A" \
  -v "$TOK_B:./folder_b:VOL_B"
```

*(Tip: use `--manifest volumes.json` for production builds so passphrases never appear in shell history.)*

### 3. Store Keys in an Encrypted Local Keyring & Mount

```bash
# Recipient stores received tokens in a scrypt + AES-256-GCM encrypted keyring
node src/cli.mjs keyring init ./my.keyring
node src/cli.mjs keyring add  ./my.keyring "$TOK_A"
node src/cli.mjs keyring add  ./my.keyring "$TOK_B"

# Live-mount ALL matching volumes at once (prompts once for keyring master passphrase)
# Auto-verifies the pinned Ed25519 publisher signature!
node src/cli.mjs mount ./release_shards --keyring ./my.keyring --mode webdav

# Or attach natively via OS ISO driver (no 50 MB Windows WebDAV limit; RAM /dev/shm on Linux)
node src/cli.mjs mount ./release_shards --keyring ./my.keyring --mode auto-iso
```

### 4. Browser-Only Offline Unlocking (Zero Installs)

Open [web/unlock.html](web/unlock.html) locally — or use the hosted client-side page at **https://hex4def6.github.io/mirage-img/** (100% in-browser WebCrypto — your shards and keys never leave your machine):
1. Drop a `.img`/`.iso` file or choose a shard folder (any unencrypted public README appears immediately).
2. Optionally add patch `.img` files or a 64 KiB key-rotation header override.
3. Paste passphrases/`mirage1:...` tokens or load an encrypted `.keyring` / `keys.txt`.
4. Preview files inline (text, code, images, audio, video, PDF), download individual files, click **Download All (.zip)**, or export a mountable **`.iso`**.

---

## Patch / Update Shards

Keep your large base BitTorrent swarm immutable and publish small separate update packs:

```bash
# File-level overlay patch (adds/replaces files + tracks deletions via hidden whiteouts)
node src/cli.mjs diff-files -o ./update_01.img --sign ./publisher.key --torrent \
  --public-diff ./pub_v1:./pub_v2 --public-label INFO \
  -d "$TOK_A:./folder_a_v1:./folder_a_v2:VOL_A"

# Shift-aware 2 KiB binary ISO diff (ideal for huge Linux ISOs / SquashFS updates)
node src/cli.mjs diff-iso -o ./linux_update_v2.img --sign ./publisher.key --torrent \
  -d "$TOK_LINUX:./linux_v1.iso:./linux_v2.iso:LINUX"

# Mount or export with stacked patches applied in order
node src/cli.mjs mount  ./release_shards --patch ./update_01.img --keyring ./my.keyring
node src/cli.mjs unlock ./linux_shards   --patch ./linux_update_v2.img -k "$TOK_LINUX" --no-public -o linux_v2.iso
```

---

## Self-Healing Parity & Key Rotation

```bash
# Verify & repair missing or silently corrupted shards (even shard 0000.img!)
node src/cli.mjs verify-parity ./release_shards --data-shards 4
node src/cli.mjs repair        ./release_shards --data-shards 4

# Rotate/revoke keys by distributing a tiny 64 KiB replacement header (zero base re-upload!)
node src/cli.mjs rotate-header ./release_shards -o ./header_v2.img -r "$TOK_A:$NEW_TOK_A"
node src/cli.mjs mount ./release_shards --header ./header_v2.img -k "$NEW_TOK_A"

# Forensic randomness audit of the hidden region
node src/cli.mjs audit ./release_shards
```

---

## Container Format & Cryptography

```text
Offset 0                       mirageBaseOffset (64 KiB aligned)
┌─────────────────────────────┬──────────────────────────┬─────────────────────────────────────┐
│ Optional Public ISO 9660    │ 64 KiB Encrypted Header  │ Shuffled 64 KiB Encrypted Blocks    │
│ (Unencrypted, OS-mountable) │ • 32 B container_salt    │ • AES-256-GCM (65,520 B ct + 16 B)  │
│ + CSPRNG alignment pad      │ • 128 × 128 B slots      │ • Index chains + ISO data blocks    │
│ (0 bytes if stealth mode)   │ • CSPRNG padding         │ • Unused blocks = CSPRNG noise      │
└─────────────────────────────┴──────────────────────────┴─────────────────────────────────────┘
```

- **KDF**: `scrypt(secret, container_salt, N=32768, r=8, p=1, dkLen=32)` (32 MiB memory-hard). With a keyfile, `secret = SHA-256(uint32be(passLen) || pass || keyfile)`.
- **Slot AEAD**: `(slot_key, slot_nonce) = HKDF-SHA256(master_key, container_salt, "mirage-slot-v1:" || slot_idx)`. AAD binds `container_salt` and `slot_idx`.
- **Block AEAD**: Each volume uses a fresh CSPRNG 32-byte `volume_key`. Every index (`0x01`) and data (`0x02`) block derives a unique `(blk_key, blk_nonce)` via `HKDF-SHA256(volume_key, container_salt, "mirage-blk-v1:" || type || logical_idx || physical_id)` with AAD binding all parameters, preventing block swapping, reordering, truncation, or cross-container replay.
- **Signatures**: Optional 104-byte `MSIG` Ed25519 envelope embedded inside the encrypted ISO System Area (`[0..104)`) or signed `MBP1` trailer — never exposed in cleartext.
- **Encrypted Keyring (`MKR1`)**: `scrypt(32768, 8, 1)` + `AES-256-GCM` with header AAD.

---

## Testing

```bash
npm test
```

Runs 12 automated test suites covering multi-key isolation, polyglot ISO validation (`file`, `bsdtar`, `xorriso`), lossless split/join across unaligned shard sizes, live WebDAV + HTTP `Range` seeking, Linux NBD protocol reads & `EROFS`, BitTorrent `.torrent`/magnet generation, 1-bit tamper detection, path traversal protection, file-level overlay patches + whiteouts, shift-aware `MBP1` bit-exact Linux ISO reconstruction, GF(256) Reed-Solomon 2-shard loss recovery + silent corruption auto-localization, Ed25519 signing/forgery rejection, 64 KiB header rotation, `mirage1:` key tokens + encrypted `MKR1` keyrings, and bit-for-bit parity between `web/unlock.html`'s pure-JS `scrypt` and Node's OpenSSL `scryptSync`.

---

## License

[MIT](LICENSE)
