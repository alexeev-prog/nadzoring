# nadzoring-native

Optional Rust acceleration helpers for
[Nadzoring](https://github.com/alexeev-prog/nadzoring), built with PyO3 and
maturin. Install it alongside the core package to enable the compiled backend,
or declare the extra from the repository checkout:

```bash
pip install 'nadzoring[native]'
```

The extension module is named `_nadzoring_native`. Core code always keeps a
pure-Python fallback and dispatches through `nadzoring._native`; both paths
must produce identical results.
