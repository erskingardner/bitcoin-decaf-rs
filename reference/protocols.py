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
        pairs.append(nonce(suite, i, secret, ctx, 10 + i)[:2])

    def respond(name, nonces):
        d, e = (sum(pair[j] for pair in nonces) for j in (0, 1))
        b = hs(suite + "noncecoef", point(d) + point(e) + pk + msg)
        # Nobody can be blamed for an identity nonce yet. Continue with R = G, as BIP 327 does.
        r = point((d + b * e) % L or 1)
        c = challenge(r, pk)
        s = c * tweak
        for i, (k1, k2) in enumerate(nonces):
            z = (k1 + k2 * b + c * keys[i] * coeff[i]) % L
            record(f"{name}.partial.{i}", le(z))
            s += z
        return r, s

    finish("MuSig2", *respond("MuSig2", pairs), pk)
    # The last slot negates the sums of the others. Even its valid response yields no signature.
    last = tuple(-sum(pair[j] for pair in pairs[:-1]) for j in (0, 1))
    record("MuSig2.cancelled.nonce.3", point(last[0]) + point(last[1]))
    r, s = respond("MuSig2.cancelled", pairs[:-1] + [last])
    assert not ref["verify"](pk, msg, r + le(s % L))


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


def batch():
    # Nine entries span three four-entry passes. The responses of entries 1 and 4 are
    # off by +1 and -1, which would cancel if those entries shared a coefficient.
    suite = "BIP0340-Decaf448/"
    errors = {1: 1, 4: -1}
    transcript, valid, wrong = stream(41, 32), [], []
    for i in range(9):
        sk, m = bytes([i + 1]) * 56, stream(0, 37 * i)
        pk, sig = ref["pubkey_gen"](sk), ref["sign"](sk, m, bytes(32))
        valid.append(int.from_bytes(sig[56:], "little"))
        wrong.append((valid[i] + errors.get(i, 0)) % L)
        sig = sig[:56] + le(wrong[i])
        assert ref["verify"](pk, m, sig) == (i not in errors)
        transcript += pk + sig + len(m).to_bytes(8, "little") + m
    key = h(suite + "batch", transcript, 64)
    u = [1] + [hs(suite + "batchcoef", key + i.to_bytes(8, "little")) for i in range(1, 9)]
    assert all(u)
    response = sum(a * s for a, s in zip(u, wrong)) % L
    # A valid signature has s*G = R + c*P, which gives the other side as a discrete log.
    total = sum(a * s for a, s in zip(u, valid)) % L
    assert response != total
    record("batch.response", le(response))
    record("batch.sum", point(total))


musig()
frost()
arithmetic()
batch()
path = Path(__file__).resolve().parents[1] / "vectors" / "protocols_v1.txt"
text = "".join(f"{key}={value}\n" for key, value in records.items())
if "--write" in sys.argv:
    path.write_text(text)
elif path.read_text() != text:
    sys.exit("protocol vector mismatch")
print(f"ok: {len(records)} arithmetic and protocol values")
