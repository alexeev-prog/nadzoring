# Nadzoring benchmark results

- Generated: `2026-12-26T16:33:58.333076+00:00`
- Nadzoring: `1.0.0`
- Python: `3.13.12`
- Platform: `Linux-7.3.10-300.vanilla.fc44.x86_64-x86_64-with-glibc2.43`
- CPU count: `16`

## CLI startup

`python -m nadzoring --help`: median **1994.854 ms**, p95 **2464.206 ms** (8 runs).

## DNS (`example.com`, A record)

| Server | Avg ms | Min ms | Max ms | Success |
|---|---:|---:|---:|---:|
| 9.9.9.9 | 92.895 | 85.59 | 106.7 | 100.0% |
| 8.8.8.8 | 116.013 | 103.43 | 127.9 | 100.0% |
| 1.1.1.1 | 410.485 | 86.54 | 3223.17 | 100.0% |

## HTTP probing

| URL | Status | DNS ms | TTFB ms | Total ms | Median total ms |
|---|---:|---:|---:|---:|---:|
| https://example.com | 200 | 0.74 | 347.29 | 347.46 | 347.46 |
| https://www.cloudflare.com | None | 0.89 | None | None | 1069.77 |
| https://github.com | 200 | 0.4 | 424.71 | 608.92 | 608.92 |

## TLS audits

| Host | OK | TLS | Cipher | Median ms |
|---|---:|---|---|---:|
| example.com | True | 1.3 | TLS_AES_256_GCM_SHA384 | 201.144 |
| www.cloudflare.com | True | 1.3 | TLS_AES_256_GCM_SHA384 | 209.21 |
| www.wikipedia.org | True | 1.3 | TLS_AES_128_GCM_SHA256 | 321.925 |

## Cryptography

| Operation | Median ms | Throughput |
|---|---:|---:|
| hash sha256 (1 MB) | 0.593 | 1686.34 MB/s |
| hash sha512 (1 MB) | 1.192 | 838.93 MB/s |
| aes-256-gcm encrypt (64 KiB) | 38.613 | 1.62 MB/s |
| aes-256-gcm decrypt (64 KiB) | 36.538 | 1.71 MB/s |
| chacha20-poly1305 encrypt (64 KiB) | 32.368 | 1.93 MB/s |
| chacha20-poly1305 decrypt (64 KiB) | 32.487 | 1.92 MB/s |
| scrypt hash password | 31.293 | — |
| scrypt verify password | 31.621 | — |
| keygen rsa-2048 | 40.799 | — |
| keygen rsa-3072 | 358.448 | — |
| keygen rsa-4096 | 313.319 | — |
| keygen ec-p256 | 0.03 | — |
| keygen ed25519 | 0.037 | — |
| keygen ed448 | 0.201 | — |
| sign rsa-2048-sha256 | 44.05 | verified=True |
| verify rsa-2048-sha256 | 0.043 | — |
| sign ed25519 | 0.076 | verified=True |
| verify ed25519 | 0.122 | — |
| self-signed EC cert | 0.219 | — |
| TOTP generate | 0.006 | — |
| TOTP verify | 0.013 | — |

## Pipeline

`crypto-handshake` (4 steps, ok=True): median **7803.175 ms**, p95 **8621.979 ms**.
GitHub Actions conversion: median **0.341 ms**; GitLab CI/CD conversion: median **0.193 ms**.

## Dashboard API

| Endpoint | Status | Median ms | p95 ms |
|---|---:|---:|---:|
| `/api/health` | 200 | 0.209 | 0.326 |
| `/api/commands` | 200 | 0.729 | 1.047 |
| `/api/overview` | 200 | 0.317 | 0.374 |
| `/api/settings` | 200 | 0.241 | 0.332 |
| `/api/crypto/status` | 200 | 0.204 | 0.236 |

## Optimization: native vs Python fallback

| Workload | Python median ms | Native median ms | Speedup |
|---|---:|---:|---:|
| password strength (10k chars) | 1.024 | 0.141 | 7.26x |
| template render (120 placeholders) | 0.084 | 0.047 | 1.79x |
| validator batch (1000 domains) | 0.5 | 0.102 | 4.9x |
| export sanitize (500 names) | 0.586 | 0.257 | 2.28x |
| CI helpers (slug/env_key/quote) | 0.002 | 0.001 | 2.0x |
| MAC parse/classify (100 addresses) | 0.184 | 0.095 | 1.94x |
| ANSI strip (50 lines) | 0.03 | 0.028 | 1.07x |
| YAML dump (100 rows) | 5.875 | 1.346 (`CSafeDumper`) | 4.36x |
| catalog build (148 commands) | 6.354 | 0.000375 (cached) | 16944.0x |

## Export conversion

| Format | Median ms | Content bytes |
|---|---:|---:|
| json | 0.009 | 1151 |
| csv | 0.012 | 287 |
| markdown | 0.012 | 433 |
| yaml | 0.075 | 329 |
| prometheus | 0.069 | 3306 |
| grafana | 0.052 | 4638 |
