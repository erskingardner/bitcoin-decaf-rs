"""Generate v1 known answers using Python integers and the affine RFC 9496 reference.
Only test data. Deliberately compute aggregate keys and nonces as discrete logs,
then check each completed signature with the independent point verifier.
"""
from pathlib import Path
import runpy
import sys

ref = runpy.run_path(str(Path(__file__).with_name("decaf448_schnorr.py")))
L, G = ref["L"], ref["GENERATOR"]
le, h, hs = ref["bytes_le"], ref["tagged_hash"], ref["scalar_from_hash"]
msg = b"Decaf448\x00cooperative signing"
records = {}


def record(name, data):
    records[name] = data.hex()
    return data


def point(k):
    return ref["encode"](ref["mul"](k, G))


def stream(start, size):
    return bytes(i % 256 for i in range(start, start + size))


def nonce(suite, index, secret, context, seed):
    data = stream(seed, 64) + le(secret) + context
    a, b = [hs(suite + "nonce", data + bytes([j])) for j in (0, 1)]
    wire = record(suite.split("-")[0] + ".nonce." + str(index), point(a) + point(b))
    return a, b, wire


def challenge(r, pk):
    return hs("BIP0340-Decaf448/challenge", r + pk + msg)


def finish(name, r, s, pk):
    sig = record(name + ".signature", r + le(s % L))
    assert ref["verify"](pk, msg, sig)


def musig():
    suite = "MuSig2-Decaf448/v1/"
    # Includes duplicates and a second distinct key that isn't in slot one.
    keys = [3, 3, 9, 17]
    public = list(map(point, keys))
    digest = h(suite + "list", b"".join(public), 64)
    coeff = [1 if k == 9 else hs(suite + "coefficient", digest + p)
             for k, p in zip(keys, public)]
    aggregate = sum(k * a for k, a in zip(keys, coeff)) % L
    record("MuSig2.untweaked", point(aggregate))
    tweak = 11 + 29
    pk = record("MuSig2.key", point(aggregate + tweak))
    pairs = []
    for i, secret in enumerate(keys):
        ctx = h(suite + "context", digest + pk + i.to_bytes(8, "little") + msg, 64)
        pairs.append(nonce(suite, i, secret, ctx, 10 + i))
    d, e = (sum(pair[j] for pair in pairs) for j in (0, 1))
    b = hs(suite + "noncecoef", point(d) + point(e) + pk + msg)
    r = point(d + b * e)
    c = challenge(r, pk)
    s = c * tweak
    for i, (k1, k2, _) in enumerate(pairs):
        z = (k1 + k2 * b + c * keys[i] * coeff[i]) % L
        record(f"MuSig2.partial.{i}", le(z))
        s += z
    finish("MuSig2", r, s, pk)


def frost():
    suite = "FROST-Decaf448/v1/"
    n = 5
    coeff = [23] + [int.from_bytes(stream(i, 112), "little") % L for i in (31, 143)]
    pk = record("FROST.key", point(coeff[0]))
    package = n.to_bytes(2, "little") + b"".join(map(point, coeff))
    digest = record("FROST.package", h(suite + "package", package, 64))
    shares = {}
    for i in range(1, n + 1):
        shares[i] = sum(a * i**j for j, a in enumerate(coeff)) % L
        record(f"FROST.share.{i}", le(shares[i]))
    subset = [1, 3, 5]
    pairs = {}
    for i in subset:
        ctx = h(suite + "context", digest + i.to_bytes(2, "little") + msg, 64)
        pairs[i] = nonce(suite, i, shares[i], ctx, 70 + i)
    transcript = b"".join(le(i) + pairs[i][2] for i in subset)
    prefix = pk + h(suite + "message", msg, 64) + h(suite + "commitments", transcript, 64)
    bound = {i: pairs[i][0] + pairs[i][1] * hs(suite + "binding", prefix + le(i))
             for i in subset}
    r = point(sum(bound.values()))
    c = challenge(r, pk)
    s = 0
    for i in subset:
        weight = 1
        for j in subset:
            if i != j:
                weight = weight * j * pow(j - i, -1, L) % L
        z = (bound[i] + weight * c * shares[i]) % L
        record(f"FROST.partial.{i}", le(z))
        s += z
    finish("FROST", r, s, pk)


def arithmetic():
    # Edge cases plus deterministic wide reduction, arbitrary-base multiplication and ECDH.
    for i, k in enumerate([1, L - 1, 2**445, 2**224 - 1, 2**224, L - 2**128]):
        record(f"key.{i}", le(k) + point(k))
    for i in range(8):
        data = stream(i * 19, 112)
        k = int.from_bytes(data, "little") % L
        record(f"random.{i}", le(k) + point(k))
    a, b = L - 23, 2**445 + 12345
    public = sorted([point(a), point(b)])
    record("ecdh", h("ECDH-Decaf448/v1", point(a * b) + b"".join(public), 64))
    record("ecdh.a", le(a))
    record("ecdh.b", le(b))


musig()
frost()
arithmetic()
path = Path(__file__).resolve().parents[1] / "vectors" / "protocols_v1.txt"
text = "".join(f"{key}={value}\n" for key, value in records.items())
if "--write" in sys.argv:
    path.write_text(text)
elif path.read_text() != text:
    sys.exit("protocol vector mismatch")
print(f"ok: {len(records)} arithmetic and protocol values")
