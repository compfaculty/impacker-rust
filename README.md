# Impacker

**Rust reimplementation of impacket-style tooling (TDS/MSSQL, NTLM).**

[![CI](https://github.com/USER/REPO/actions/workflows/ci.yml/badge.svg)](https://github.com/USER/REPO/actions/workflows/ci.yml)

- **TDS 7.x** client: PreLogin, Login, SQL batch (wire format), TLS.
- **NTLM** auth: Type1/Type2/Type3, NTLMv2 with optional MIC and channel binding.
- **mssqlclient**: Interactive SQL shell compatible with impacket’s `mssqlclient.py` target format.

## Crates

| Crate             | Description                                              |
|-------------------|----------------------------------------------------------|
| `impacker-core`   | Binary structure pack/unpack and helpers (UUID, etc.).   |
| `impacker-crypto` | DES/3DES, MD4/MD5, HMAC-MD5, NTLM key derivation.        |
| `impacker-ntlm`   | NTLM SSP: Type1/Type2/Type3, NTLMv2 response, MIC.       |
| `impacker-tds`    | TDS 7.x client: packets, tokens, PreLogin, Login, TLS.    |
| `mssqlclient`     | Binary: interactive MSSQL client (impacket mssqlclient equivalent). |

## Build and run

**Prerequisites:** Rust (stable), OpenSSL or platform TLS (e.g. Windows SChannel).

```powershell
# Build release
cargo build --release

# Run the MSSQL client
cargo run -p mssqlclient --release -- --help

# Install binary (optional)
cargo install --path mssqlclient
mssqlclient --help
```

## Usage example

Target format: `[[domain/]username[:password]@]hostname`

```powershell
# NTLM (default): prompt for password
mssqlclient administrator@192.168.1.10

# With password in target
mssqlclient administrator:SecretPass@192.168.1.10

# Windows auth, specific database
mssqlclient -d mydb DOMAIN\user@sqlserver.example.com

# NTLM hashes (LM:NTHASH)
mssqlclient --hashes 00000000000000000000000000000000:NT_HASH_HEX user@192.168.1.10
```

## Current limitations

- **SQL batch execution** in the interactive shell is not yet implemented (TODOs in code; wire format and login are in place).
- **Kerberos** (`-k`) is not implemented in Phase 1; use NTLM only.

## License

MIT. See [LICENSE](LICENSE).

## Acknowledgments

Inspired by and compatible with [Fortra impacket](https://github.com/fortra/impacket). This project is not affiliated with Fortra.
