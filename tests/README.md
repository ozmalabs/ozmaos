# Deterministic model-only vector harness

Run from the repository root with:

```sh
python3 -m unittest discover -s tests -v
```

`model_vectors.py` is a deterministic executable fake for the seven 1C volume
vectors and thirteen 1D unlock vectors in `docs/test-vectors/`. It has no
filesystem/device/network/backend integration and implements no real fencing,
cryptography, hardware attestation, kernel QUIC, or SDK contract. The bounded
transition test enumerates all event sequences of length zero through six over
seven modeled events (`7^0 + ... + 7^6` sequences). Its invariant checks apply
only to this fake; a passing test means `model-tested`, not qualification,
security proof, or evidence about real implementations.
