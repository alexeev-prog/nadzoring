# Nadzoring benchmark results

- Generated: `2026-12-23T16:27:39.145731+00:00`
- Nadzoring: `1.0.0`
- Python: `3.13.12`
- Platform: `Linux-7.3.10-300.vanilla.fc44.x86_64-x86_64-with-glibc2.43`
- CPU count: `16`

## CLI startup

`python -m nadzoring --help`: median **1733.306 ms**, p95 **3085.235 ms** (8 runs).

## DNS (`example.com`, A record)

| Server | Avg ms | Min ms | Max ms | Success |
|---|---:|---:|---:|---:|
| 9.9.9.9 | 94.361 | 87.49 | 116.63 | 100.0% |
| 8.8.8.8 | 109.048 | 104.09 | 115.66 | 100.0% |
| 1.1.1.1 | 248.573 | 87.3 | 3191.3 | 100.0% |

## HTTP probing

| URL | Status | DNS ms | TTFB ms | Total ms | Median total ms |
|---|---:|---:|---:|---:|---:|
| https://example.com | 200 | 0.83 | 352.47 | 352.66 | 322.75 |
| https://www.cloudflare.com | 200 | 0.76 | 315.31 | 1104.95 | 1104.95 |
| https://github.com | 200 | 0.59 | 1606.6 | 3241.26 | 637.04 |

## TLS audits

| Host | OK | TLS | Cipher | Median ms |
|---|---:|---|---|---:|
| example.com | True | 1.3 | TLS_AES_256_GCM_SHA384 | 213.453 |
| www.cloudflare.com | False | None | None | 10141.36 |
| www.wikipedia.org | True | 1.3 | TLS_AES_128_GCM_SHA256 | 270.942 |

## Cryptography

| Operation | Median ms | Throughput |
|---|---:|---:|
| hash sha256 (1 MB) | 0.99 | 1010.1 MB/s |
| hash sha512 (1 MB) | 2.139 | 467.51 MB/s |
| aes-256-gcm encrypt (64 KiB) | 61.52 | 1.02 MB/s |
| aes-256-gcm decrypt (64 KiB) | 58.364 | 1.07 MB/s |
| chacha20-poly1305 encrypt (64 KiB) | 60.68 | 1.03 MB/s |
| chacha20-poly1305 decrypt (64 KiB) | 55.78 | 1.12 MB/s |
| scrypt hash password | 56.177 | — |
| scrypt verify password | 54.811 | — |
| keygen rsa-2048 | 43.324 | — |
| keygen rsa-3072 | 392.716 | — |
| keygen rsa-4096 | 918.313 | — |
| keygen ec-p256 | 0.052 | — |
| keygen ed25519 | 0.065 | — |
| keygen ed448 | 0.353 | — |
| sign rsa-2048-sha256 | 61.996 | verified=True |
| verify rsa-2048-sha256 | 0.052 | — |
| sign ed25519 | 0.092 | verified=True |
| verify ed25519 | 0.142 | — |
| self-signed EC cert | 0.239 | — |
| TOTP generate | 0.007 | — |
| TOTP verify | 0.014 | — |

## Pipeline

`crypto-handshake` (4 steps, ok=True): median **6644.983 ms**, p95 **7098.078 ms**.
GitHub Actions conversion: median **0.319 ms**; GitLab CI/CD conversion: median **0.156 ms**.

## Dashboard API

| Endpoint | Status | Median ms | p95 ms |
|---|---:|---:|---:|
| `/api/health` | 200 | 0.185 | 0.382 |
| `/api/commands` | 200 | 0.691 | 0.988 |
| `/api/overview` | 200 | 0.294 | 0.332 |
| `/api/settings` | 200 | 0.223 | 0.291 |
| `/api/crypto/status` | 200 | 0.194 | 0.225 |

## Optimization: native vs Python fallback

| Workload | Python median ms | Native median ms | Speedup |
|---|---:|---:|---:|
| password strength (10k chars) | 0.945 | 0.138 | 6.85x |
| template render (120 placeholders) | 0.081 | 0.045 | 1.8x |
| validator batch (1000 domains) | 0.381 | 0.074 | 5.15x |
| export sanitize (500 names) | 0.524 | 0.207 | 2.53x |
| YAML dump (100 rows) | 5.778 | 1.302 (`CSafeDumper`) | 4.44x |
| catalog build (148 commands) | 6.992 | 0.000365 (cached) | 19156.16x |

## Export conversion

| Format | Median ms | Content bytes |
|---|---:|---:|
| json | 0.008 | 1151 |
| csv | 0.01 | 287 |
| markdown | 0.01 | 433 |
| yaml | 0.06 | 329 |
| prometheus | 0.054 | 3306 |
| grafana | 0.04 | 4638 |
