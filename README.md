# zen — Encrypted .env Manager

[English](README.md) | [中文](README.zh.md)

A local-first, single-binary, zero-dependency, cross-platform CLI for encrypting and managing `.env` files.

Encrypt `.env` files with a master password; the encrypted artifact can be safely committed to git. At runtime, `zen run` decrypts and injects variables into a child process's environment.

## Features

- **Encrypted storage**: ChaCha20-Poly1305 AEAD + PBKDF2-SHA256 (200k iterations)
- **Multi-environment**: switch between dev / staging / production with one command
- **Zero dependencies**: only the Zig standard library
- **Single binary**: ~200KB in ReleaseSmall
- **Cross-platform**: macOS + Linux
- **No SaaS**: fully local, keys never leave the host

## Installation

### Build from source

Requires [Zig 0.16.0](https://ziglang.org/) or later.

```bash
git clone <repo-url> zen
cd zen
zig build -Doptimize=ReleaseSmall
install zig-out/bin/zen /usr/local/bin/  # or anywhere on your PATH
```

### Verify

```bash
zen --help  # seeing the usage output means the install succeeded
```

## Quick Start

```bash
# 1. Initialize project config
zen init

# 2. Create a plaintext .env (do not commit to git)
cat > .env << 'EOF'
DATABASE_URL=postgres://localhost/dev
API_KEY=secret123
EOF

# 3. Encrypt (prompts for master password, with confirmation)
zen encrypt .env
# → produces .env.dev.enc (safe to commit)

# 4. Switch environments (multi-env workflow)
zen use dev

# 5. Inject env vars and run a command
zen run -- ./server
zen run -- env | grep API_KEY
```

## Command Reference

### `zen init`

Creates `.zen/config.toml` in the current directory. Errors out if already initialized.

```bash
zen init
```

### `zen encrypt <file>`

Encrypts a plaintext `.env` into `.env.<env>.enc`.

- Environment name is inferred from the filename: `.env` → `dev`, `.env.staging` → `staging`
- Prompts for the master password and asks for confirmation
- Overwrites an existing `.enc` file by default

```bash
zen encrypt .env              # → .env.dev.enc
zen encrypt .env.staging      # → .env.staging.enc
```

### `zen decrypt <file>`

Decrypts `.env.<env>.enc` to stdout.

```bash
zen decrypt .env.dev.enc
zen decrypt .env.dev.enc > .env.restored
```

A wrong password fails cleanly (`wrong password or corrupted file`), without crashing.

### `zen use <env>`

Switches the `current` environment in `config.toml`. The environment must be declared in the config.

```bash
zen use staging
zen use production
```

### `zen run -- <cmd...>`

Decrypts the current environment's `.env.<current>.enc`, injects the variables into the child process's environment, then executes the command.

- Everything after `--` becomes the child process argv
- The child inherits the parent's environment; decrypted variables override same-named entries
- The child's exit code is propagated

```bash
zen run -- ./bin/server --port 8080
zen run -- python manage.py migrate
zen run -- env                    # verify injection
```

## Configuration

The config file lives at `.zen/config.toml` and is created by `zen init`:

```toml
environments = ["dev", "staging", "production"]
current = "dev"
cipher = "chacha20-poly1305"
kdf = "pbkdf2-sha256"

[kdf_params]
iterations = 200000
```

| Field | Description |
|---|---|
| `environments` | Declared environment list; `zen use` can only switch to entries in this list |
| `current` | Current environment; modified by `zen use`; determines which `.enc` file `zen run` reads |
| `cipher` | Encryption algorithm (currently only `chacha20-poly1305`) |
| `kdf` | Key derivation function (currently only `pbkdf2-sha256`) |
| `kdf_params.iterations` | PBKDF2 iteration count, default 200000 (OWASP 2026 recommendation) |

## File Layout

```
project/
├── .env                    # plaintext (gitignored)
├── .env.staging            # plaintext (gitignored)
├── .env.dev.enc            # encrypted dev environment (committed)
├── .env.staging.enc        # encrypted staging environment (committed)
└── .zen/
    └── config.toml         # zen config (committed)
```

Suggested `.gitignore`:

```
.env
.env.*
!.env.*.enc
```

## Cryptography

**Algorithm**: ChaCha20-Poly1305 AEAD (standard library `std.crypto.aead`)

**Key derivation**: PBKDF2-SHA256, iteration count controlled by `config.toml`, default 200000

**Ciphertext format**:

```
+--------+-------+----------+-----------+------------------+
| magic  | ver   | salt(16) | nonce(12) | ciphertext + tag |
| "ZEN1" | 0x01  |          |           | (16-byte tag)    |
+--------+-------+----------+-----------+------------------+
  4 bytes 1 byte  16 bytes   12 bytes    variable length
```

- `magic` + `version` are used as AEAD associated data, preventing header tampering
- Each `encrypt` generates a fresh random `salt` and `nonce`, so identical plaintexts produce different ciphertexts
- If `tag` verification fails, `AuthenticationFailed` is returned; a wrong password exits cleanly

## Development

### Build

```bash
zig build                          # Debug build
zig build -Doptimize=ReleaseSmall  # minimal-size release
```

### Test

```bash
zig build test --summary all
```

Currently 63 unit tests pass, covering encryption round-trip, key derivation, .env parsing, TOML config parsing, path inference, and more.

### Module Layout

```
src/
├── main.zig        # CLI entry, calls cli.run
├── cli.zig         # argument parsing + the 5 command implementations
├── crypto.zig      # ChaCha20-Poly1305 encrypt/decrypt
├── kdf.zig         # PBKDF2-SHA256 key derivation
├── env.zig         # .env file parsing/serialization
├── config.zig      # TOML config read/write
├── password.zig    # TTY no-echo password input
└── root.zig        # module exports
```

### End-to-end Test

```bash
cd /tmp/zen-e2e
zen init
cat > .env << 'EOF'
API_KEY=secret123
DATABASE_URL=postgres://localhost/dev
EOF
zen encrypt .env            # enter master password
zen decrypt .env.dev.enc    # enter the same password; should see plaintext
zen use dev
zen run -- env | grep API_KEY
```

## Security Notes

- **Master password is never stored**: `encrypt` / `decrypt` / `run` all prompt each time
- **Memory zeroing**: derived keys and password buffers are wiped with `std.crypto.secureZero`
- **No network**: zen makes no network requests
- **Encrypted artifacts are git-safe**: `.env.*.enc` is designed to be shared
- **No keys in logs**: error messages never leak keys or plaintext

## Limitations

- No Windows support yet (planned)
- No password caching (prompts every time; system keychain integration may come later)
- `.env` parsing does not support variable interpolation (`$VAR` is treated literally)
- No shell completion (planned)

## License

MIT
