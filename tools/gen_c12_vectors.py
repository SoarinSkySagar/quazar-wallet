#!/usr/bin/env python3
"""Generate C12 known-answer vectors from the lfglabs SPHINCS- reference signer.

The reference is not vendored (its repo has no licence file); point at a checkout:

    git clone https://github.com/lfglabs-dev/SPHINCS- /path/to/sphincs-minus
    pip install pycryptodome
    SPHINCS_MINUS_DIR=/path/to/sphincs-minus \
        python3 tools/gen_c12_vectors.py > crates/c12/tests/vectors/c12-reference.json

Each vector: master secret, message, counter -> pkSeed, pkRoot (bytes32 words) and the
6,512-byte signature, all hex.
"""
import json, os, sys, hashlib

ref = os.environ.get("SPHINCS_MINUS_DIR")
if not ref:
    sys.exit("set SPHINCS_MINUS_DIR to a checkout of lfglabs-dev/SPHINCS-")
sys.path.insert(0, os.path.join(ref, "script"))
import jardin_spx_signer as spx  # noqa: E402
from jardin_primitives import to_b32  # noqa: E402


def h(label: str) -> bytes:
    return hashlib.sha256(label.encode()).digest()


CASES = [
    # (master, message, counter)
    (bytes(32), bytes(32), 0),
    (b"\xff" * 32, b"\xff" * 32, 0),
    (bytes.fromhex("11" * 32), bytes.fromhex("deadbeef" + "00" * 28), 0),
    (h("quazar/master/1"), h("quazar/msg/1"), 0),
    (h("quazar/master/1"), h("quazar/msg/1"), 1),
    (h("quazar/master/1"), h("quazar/msg/2"), 0),
    (h("quazar/master/2"), h("quazar/msg/3"), 0xFFFFFFFF),
    (h("quazar/master/3"), h("quazar/msg/4"), 12345),
]

vectors = []
for master, msg, counter in CASES:
    sk_seed, sk_prf, pk_seed = spx.derive_spx_keys(master)
    pk_root = spx.build_pk_root(pk_seed, sk_seed)
    m = int.from_bytes(msg, "big")
    sig = spx.spx_sign(pk_seed, sk_seed, sk_prf, pk_root, m, counter)
    assert spx.spx_verify(pk_seed, pk_root, m, sig)
    vectors.append({
        "master": master.hex(),
        "msg": msg.hex(),
        "counter": counter,
        "pkSeed": to_b32(pk_seed).hex(),
        "pkRoot": to_b32(pk_root).hex(),
        "sig": sig.hex(),
    })
    print(f"vector {len(vectors)}: counter={counter} ok", file=sys.stderr)

json.dump({"scheme": "SPHINCS- C12 (lfglabs jardin_spx_signer.py)", "vectors": vectors}, sys.stdout, indent=1)
print()
