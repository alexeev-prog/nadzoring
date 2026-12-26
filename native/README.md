# nadzoring-native

Optional Rust acceleration helpers for
[Nadzoring](https://github.com/alexeev-prog/nadzoring), built with PyO3 and
maturin. Install it alongside the core package to enable the compiled backend
(it is published as a separate wheel with the same version as `nadzoring`):

```bash
pip install nadzoring-native==1.0.0
# or from a repository checkout:
pip install maturin
maturin develop --release --manifest-path native/Cargo.toml
```

The extension module is named `_nadzoring_native`. Core code always keeps a
pure-Python fallback and dispatches through `nadzoring._native`; both paths
must produce identical results.
