# Security Policy & Model Artifact Integrity

## Reporting a Vulnerability

If you discover a security issue, leaked credential, or dependency vulnerability in `ProtocolAware_IoT_IDS`, please open a [GitHub Private Vulnerability Report](https://github.com/Harish097-afk/ProtocolAware_IoT_IDS/security/advisories/new) or contact the repository owner (`@Harish097-afk`) rather than posting sensitive details in a public issue.

## Credential Hygiene

- **Never commit API keys or tokens** (`kaggle.json`, `.env`, GitHub PATs, or cloud service-account JSONs). `.gitignore` blocks common credential filenames, and the repository's GitHub Actions CI (`security-ci.yml`) scans every push and pull request for hardcoded credentials and notebook syntax errors.
- In [01_data_audit_and_baseline.ipynb](notebooks/01_data_audit_and_baseline.ipynb), supply Kaggle credentials via environment variables (`KAGGLE_USERNAME` / `KAGGLE_KEY`), Google Colab Secrets (`google.colab.userdata`), or the masked `getpass()` prompt.

## Safe Loading of `.joblib` Model Artifacts

Python `joblib` / `pickle` files execute deserialization opcodes on load and **must never be loaded from untrusted sources without integrity verification**.

All serialized models under `artifacts/models/` were audited with `pickletools` (confirming only `numpy`, `joblib.numpy_pickle`, and `scikit-learn` tree/encoder globals are referenced) and have pinned SHA-256 digests in [`artifacts/models/SHA256SUMS.txt`](artifacts/models/SHA256SUMS.txt).

Always verify the SHA-256 digest before calling `joblib.load` — or use [`scripts/verify_and_load_models.py`](scripts/verify_and_load_models.py):

```bash
python3 scripts/verify_and_load_models.py --verify-only
```
