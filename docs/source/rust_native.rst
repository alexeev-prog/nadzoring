Rust Acceleration (native backend)
==================================

Nadzoring ships an **optional** Rust extension, ``nadzoring-native``, built
with PyO3 and maturin. It accelerates CPU-bound pure-Python helpers while the
core package remains a pure-Python wheel that works without a compiler.

Installation and usage
----------------------

Install the native package separately (same version as ``nadzoring``)::

   pip install nadzoring-native==1.0.0

Or build the local crate from a source checkout::

   pip install maturin
   maturin develop --release --manifest-path native/Cargo.toml

The native wheel is not declared as an extra on the core package: keeping it
a separate distribution lets ``uv sync`` and pure-Python installs resolve
before the native wheel is published. The release workflow builds native
wheels for Linux, macOS and Windows and publishes them next to the core
package.

Verify which backend is active::

   python -c "from nadzoring import _native; print(_native.native_available(), _native.native_functions())"
   nadzoring --version

Set ``NADZORING_DISABLE_NATIVE=1`` to force the pure-Python fallback for
troubleshooting or benchmark comparisons. ``NADZORING_RUNTIME=python`` has the
same effect for accelerated helpers; ``NADZORING_RUNTIME=native`` makes the
dispatch layer strict (see below). ``native`` and ``nadzoring`` versions are
kept in lockstep by ``scripts/bump_version.py`` and
``tests/test_native_version_sync.py``.

Which runtime does ``uv run nadzoring <command>`` use?
------------------------------------------------------

The CLI entry point itself is Python: Click parses arguments, commands
orchestrate work and cryptographic/network operations stay in the audited
libraries. Each accelerated helper goes through
``nadzoring._native.dispatch``, which calls the Rust function when the
``_nadzoring_native`` extension is importable and the runtime is not forced to
Python; otherwise it calls the existing pure-Python implementation. ``uv run``
only chooses the project environment, so Rust is used when ``nadzoring-native``
is installed in that environment.

Runtime modes
-------------

``auto`` (default)
   Use Rust for accelerated helpers when the extension and function exist;
   fall back to Python transparently otherwise.

``native``
   Require Rust. If the extension is missing or a helper is unavailable,
   ``dispatch`` raises ``NativeRuntimeError``; the dashboard returns a clear
   command failure and pipeline steps fail with an explanatory error instead
   of silently falling back.

``python``
   Always call the pure-Python implementations, even when Rust is installed.

Select a mode with the root CLI option, an environment variable or the
dashboard/pipeline selectors::

   nadzoring --runtime auto dns resolve example.com
   nadzoring --runtime native dns resolve example.com
   nadzoring --runtime python dns resolve example.com

   NADZORING_RUNTIME=python nadzoring dns resolve example.com
   NADZORING_DISABLE_NATIVE=1 nadzoring dns resolve example.com

In Python code use ``set_runtime(...)`` for a process default and
``runtime_context(...)`` for a task-local override::

   from nadzoring._native import runtime_context, set_runtime

   set_runtime("python")
   with runtime_context("native"):
       ...

Pipelines accept a pipeline-level ``runtime`` default, an optional per-step
``runtime`` override (``inherit`` when omitted) and a run-wide override in the
web dashboard API. The resolution order is: run override → step → pipeline →
``auto``. Converting a pipeline to GitHub Actions or GitLab CI/CD adds
``env NADZORING_RUNTIME=<mode>`` in front of commands whose resolved runtime
is not ``auto``.

What is accelerated
-------------------

The Rust module (``_nadzoring_native``) exposes small, side-effect-free
functions used through ``nadzoring._native.dispatch``:

- password-strength scanning (hash recognition, character pools, repeated
  runs and sequence penalties) with the same report schema and rounding;
- template path lookup, string rendering and recursive value resolution;
- domain/IP/IPv4/IPv6 validation (single and batch) with scoped IPv6 handled
  by the Python-compatible path;
- DNS answer formatting for MX, TXT, SOA and generic records;
- Prometheus identifier sanitisation and label escaping;
- pipeline CI/CD conversion helpers: slug generation, environment key
  normalisation and POSIX shell quoting;
- ANSI escape stripping for web runner failure summaries;
- MAC address parsing, normalisation and multicast/local classification;
- Python-side export/YAML acceleration uses PyYAML's ``CSafeDumper`` fast path
  when libyaml is available (``utils/yaml_compat.py``).

Cryptographic primitives (AES-GCM, ChaCha20-Poly1305, RSA, ECDSA, Ed25519,
scrypt, certificates) and network DNS keep their audited implementations in
`cryptography`/OpenSSL and dnspython. Nadzoring optimises only the Python
overhead around them (single encoding, avoided duplicate certificate parses,
reduced copying) rather than duplicating cryptographic code in Rust.

What else was optimised in Python
---------------------------------

- process-wide cached CLI catalog, index and group summaries
  (``web/catalog.py``), including defensive copies;
- cached JSON body for ``GET /api/commands`` in the dashboard;
- cached condition tokenization (``pipeline/conditions.py``);
- faster JSON extraction in the web runner using a compiled multiline regex;
- set-based table headers, cached metric-name sanitisation and libyaml
  ``CSafeDumper``/``CSafeLoader`` for YAML export, conversion and parsing;
- reduced duplicate work in validators, DNS record extraction, certificate
  inspection, password strength and hash helpers.

Testing and mutation checks
---------------------------

Both backends and all runtime modes are tested:
``tests/test_native_acceleration.py`` and ``tests/test_rust_runtime.py`` run
the public helpers with native active, with ``_set_native_module(None)`` and
under ``auto``/``native``/``python`` selection, asserting parity and explicit
failures when strict native is unavailable, while Rust unit tests cover pure
Rust logic with ``cargo test``.
Rust mutation testing uses ``cargo mutants`` with Python-boundary functions
covered through the Python suite (configured in ``native/.cargo/mutants.toml``)::

   cargo test --manifest-path native/Cargo.toml
   (cd native && cargo mutants --no-times --timeout 120)

Python mutation testing is configured in ``pyproject.toml`` under
``[tool.mutmut]`` and includes the new wrapper and affected modules.

Compatibility and release notes
-------------------------------

- Python requirement: 3.12+ (the native extension builds against ``abi3-py312``).
- Supported wheel targets in CI: Linux, macOS and Windows.
- Core installs never require Rust; the separate ``nadzoring-native`` package
  is optional.
- In ``auto`` mode, if native import fails for any reason,
  ``_native.dispatch`` silently uses the pure-Python implementation,
  preserving output and error messages. In ``native`` mode it fails loudly
  instead; ``python`` mode never calls the extension.
- Benchmark methodology and recorded native/fallback numbers live in
  :doc:`benchmarks`.
