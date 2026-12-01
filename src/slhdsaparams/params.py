"""SLH-DSA parameter handling and hypertree verification.

A public key is the n byte seed followed by the n byte root, so its length is
always twice n.  A signature starts with an eight byte global index, then R,
then the k fors blocks of (a + 1) nodes each, then the n byte tree tag and
finally the d * (h / d) authentication nodes.  Verification walks the stages
parse_pk, parse_sig, index, auth, tag, policy and settle: the index must fit in
h bits, every layer of the hypertree must carry its own authentication path,
the tag must bind the key and the message, and the policy decides whether an
all zero authentication node is acceptable.
"""

from __future__ import annotations

import hashlib

ERROR = "invalid slhdsa object"
DEFAULT_SET = "SLH-DSA-SHA2-128s"

SETS = {
    "SLH-DSA-SHA2-128s": {"n": 16, "h": 63, "d": 7, "a": 12, "k": 14, "w": 16},
    "SLH-DSA-SHA2-128f": {"n": 16, "h": 66, "d": 22, "a": 6, "k": 33, "w": 16},
    "SLH-DSA-SHA2-256s": {"n": 32, "h": 64, "d": 8, "a": 14, "k": 22, "w": 16},
}
STRENGTHS = {16: "128", 32: "256"}


def _xof(label, data, size):
    return hashlib.shake_128(label + b"|" + data).digest(size)


def _h(data):
    return hashlib.sha3_256(data).digest()


def _body(entry):
    fors_len = entry["k"] * (entry["a"] + 1) * entry["n"]
    auth_len = entry["h"] * entry["n"]
    return fors_len, auth_len


def _sig_len(entry):
    fors_len, auth_len = _body(entry)
    return 8 + entry["n"] + fors_len + entry["n"] + auth_len


def parameters(name=DEFAULT_SET):
    """Return the parameter set together with every derived object size."""
    if name not in SETS:
        raise ValueError(ERROR)
    entry = SETS[name]
    n = entry["n"]
    fors_len, auth_len = _body(entry)
    return {
        "name": name,
        "n": n,
        "h": entry["h"],
        "d": entry["d"],
        "a": entry["a"],
        "k": entry["k"],
        "w": entry["w"],
        "pk_len": 2 * n,
        "sk_len": 4 * n,
        "sig_len": _sig_len(entry),
        "fors_len": fors_len,
        "auth_len": auth_len,
        "step": entry["h"] // entry["d"],
        "layers": entry["d"],
    }


def keygen(seed, name=DEFAULT_SET):
    """Derive the key pair for one parameter set from a seed."""
    raw = bytes(seed)
    if len(raw) != 32:
        raise ValueError(ERROR)
    table = parameters(name)
    n = table["n"]
    public = _xof(b"slhdsa-seed", raw, n) + _xof(b"slhdsa-root", raw, n)
    return {"name": name, "pk": public, "sk": public + _xof(b"slhdsa-sk", raw, 2 * n)}


def decode_public_key(pk):
    """Split a public key into its n byte seed and n byte root."""
    data = bytes(pk)
    # Clause 7.1: the key is n bytes of seed plus n bytes of root, and its
    # length may only be 32 or 64.  Any other length is refused outright: the
    # strength must never be inferred from half the length, and fourfold keys
    # are not accepted.
    if len(data) not in (32, 64):
        raise ValueError(ERROR)
    n = len(data) // 2
    return {"n": n, "strength": STRENGTHS[n], "seed": data[:n], "root": data[n:]}


def hypertree_layers(index, name=DEFAULT_SET):
    """Split a global index into one (tree, leaf) pair per layer."""
    table = parameters(name)
    step = table["step"]
    number = int(index)
    # Clause 7.4: the global index must fit in h bits; exactly 2 ** h is
    # already out of range.
    if number < 0 or number >= (1 << table["h"]):
        raise ValueError(ERROR)
    layers = []
    rest = number
    leaf_mask = (1 << step) - 1
    for layer in range(table["layers"]):
        # Clause 7.5: each layer consumes h // d bits of the leaf index, from
        # the leaf layer upward; the remaining upper bits are the tree index.
        leaf = rest & leaf_mask
        tree = rest >> step
        layers.append({"layer": layer, "tree": tree, "leaf": leaf})
        rest = tree
    return layers


def decode_signature(signature, name=None):
    """Split a signature into index, R, fors blocks, tag and auth path."""
    data = bytes(signature)
    if name is None:
        # Clause 7.3: the parameter set is determined uniquely by the total
        # signature length, so the match has to be exact.  Clause 7.2: trailing
        # bytes must never be silently ignored.
        for candidate, entry in SETS.items():
            if _sig_len(entry) == len(data):
                name = candidate
                break
        else:
            raise ValueError(ERROR)
    table = parameters(name)
    n = table["n"]
    # Clause 7.2: the total length must equal the parameter set's signature
    # length exactly, no short objects and no surplus tail.
    if len(data) != table["sig_len"]:
        raise ValueError(ERROR)
    index = int.from_bytes(data[:8], "big")
    r = data[8 : 8 + n]
    pos = 8 + n
    fors_len = table["k"] * (table["a"] + 1) * n
    fors = data[pos : pos + fors_len]
    pos += fors_len
    tag = data[pos : pos + n]
    pos += n
    return {
        "name": name,
        "n": n,
        "index": index,
        "r": r,
        "fors": fors,
        "tag": tag,
        "auth": data[pos:],
    }


def encode_signature(name, index, r, fors, tag, auth):
    """Assemble a signature from its parts, for crafting local vectors."""
    table = parameters(name)
    n = table["n"]
    if len(bytes(r)) != n or len(bytes(tag)) != n:
        raise ValueError(ERROR)
    if not 0 <= int(index) < (1 << 64):
        raise ValueError(ERROR)
    expected_fors = table["k"] * (table["a"] + 1) * n
    if len(bytes(fors)) != expected_fors:
        raise ValueError(ERROR)
    if len(bytes(auth)) != table["auth_len"]:
        raise ValueError(ERROR)
    return (
        int(index).to_bytes(8, "big")
        + bytes(r)
        + bytes(fors)
        + bytes(tag)
        + bytes(auth)
    )


def sign(sk, message, name=DEFAULT_SET, index=None):
    """Produce a structurally valid signature for the given key."""
    key = bytes(sk)
    table = parameters(name)
    n = table["n"]
    if len(key) != table["sk_len"]:
        raise ValueError(ERROR)
    public = key[: 2 * n]
    seed = public[:n]
    digest = _h(bytes(message))
    if index is None:
        index = int.from_bytes(_xof(b"slhdsa-index", seed + digest, 8), "big") % (
            1 << table["h"]
        )
    else:
        index = int(index)
        if not 0 <= index < (1 << 64):
            raise ValueError(ERROR)
    r = _xof(b"slhdsa-r", seed + digest + index.to_bytes(8, "big"), n)
    fors = _xof(b"slhdsa-fors", r, table["fors_len"])
    tag = _tag(public, digest, index, r, fors, n)
    auth = _xof(b"slhdsa-auth", r + index.to_bytes(8, "big"), table["auth_len"])
    return encode_signature(name, index, r, fors, tag, auth)


def _tag(public, digest, index, r, fors, n):
    return _h(b"slhdsa-tag|" + bytes(public) + digest + int(index).to_bytes(8, "big") + bytes(r) + bytes(fors))[:n]


def verification_error(public_key, message, signature, policy="strict"):
    """Return the first violated rule as a (stage, reason) pair, else settle."""
    if policy not in ("strict", "compatible"):
        raise ValueError(ERROR)
    # Clause 7.8: the stage order is fixed as parse_pk, parse_sig, index,
    # auth, tag, policy, settle.  The earliest failing stage wins, so no later
    # stage is evaluated once an earlier one refused the object.
    try:
        decoded = decode_public_key(public_key)
    except ValueError:
        return ("parse_pk", "malformed_public_key")
    n = decoded["n"]
    try:
        parsed = decode_signature(signature)
    except ValueError:
        return ("parse_sig", "malformed_signature")
    table = parameters(parsed["name"])
    # Clause 7.3: keys and signatures of different parameter sets never mix;
    # a different n is refused here, before the index is inspected.
    if table["n"] != n:
        return ("parse_sig", "parameter_mismatch")
    # Clause 7.4: index strictly below 2 ** h; equality is already out of
    # bounds.
    if parsed["index"] >= (1 << table["h"]):
        return ("index", "index_range")
    # Clause 7.6: exactly h authentication nodes, h // d per hypertree layer.
    auth = parsed["auth"]
    if len(auth) != table["auth_len"] or len(auth) % n:
        return ("auth", "auth_path")
    nodes = [auth[i * n : (i + 1) * n] for i in range(table["h"])]
    if len(nodes) != table["h"]:
        return ("auth", "auth_path")
    digest = _h(bytes(message))
    # Clause 7.7: the tag binds the public key, message digest, index, random
    # value and the FORS blocks, and the comparison covers the whole tag.
    expected = _tag(
        bytes(public_key),
        digest,
        parsed["index"],
        parsed["r"],
        parsed["fors"],
        n,
    )
    if expected != parsed["tag"]:
        return ("tag", "tag_mismatch")
    # Clause 7.9: strict mode refuses an all zero authentication node, while
    # compatible mode tolerates empty nodes.  The policy is judged only after
    # the tag check has passed.
    if policy == "strict" and any(node == bytes(n) for node in nodes):
        return ("policy", "empty_auth_node")
    return ("settle", "")


def verify(public_key, message, signature, policy="strict"):
    """Verify a signature and report the stage that settled or refused it."""
    stage, reason = verification_error(public_key, message, signature, policy)
    valid = stage == "settle"
    return {
        "valid": valid,
        "state": "accepted" if valid else "rejected",
        "stage": stage,
        "reason": reason,
        "name": _name_of(public_key, signature),
    }


def _name_of(public_key, signature):
    try:
        parsed = decode_signature(signature)
    except ValueError:
        return None
    return parsed["name"]


def open_verification_session(public_key, message, signature, policy="strict"):
    """Run every verification stage and publish the trail it walked."""
    stages = ["parse_pk", "parse_sig", "index", "auth", "tag", "policy", "settle"]
    stage, reason = verification_error(public_key, message, signature, policy)
    # Clause 7.10: a failed stage rolls back completely, so the session reports
    # the refusing stage instead of a fabricated settle or accepted marker.
    return {
        "valid": stage == "settle",
        "state": "accepted" if stage == "settle" else "rejected",
        "stage": stage,
        "reason": reason,
        "name": _name_of(public_key, signature),
        "stages": stages,
        "policy": policy,
    }