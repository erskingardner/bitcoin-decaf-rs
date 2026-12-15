"""Generate v1 known answers using Python integers and the affine RFC 9496 reference.
Only test data. Deliberately compute aggregate keys and nonces as discrete logs,
then check each completed signature with the independent point verifier.
"""
from functools import cache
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


@cache
def point(k):
    return ref["encode"](ref["mul"](k, G))


def stream(start, size):
    return bytes(i % 256 for i in range(start, start + size))


def nonce(suite, secret, context, seed, extra=b""):
    data = stream(seed, 64) + le(secret) + context + len(extra).to_bytes(8, "little") + extra
    return [hs(suite + "nonce", data + bytes([j])) for j in (0, 1)]


def wire(pair):
    return point(pair[0]) + point(pair[1])


def challenge(r, pk):
    return hs("BIP0340-Decaf448/challenge", r + pk + msg)


def finish(name, r, s, pk):
    sig = record(name + ".signature", r + le(s % L))
    assert ref["verify"](pk, msg, sig)


def keyagg(keys):
    """The list digest, every slot's coefficient and the aggregate secret key."""
    suite = "MuSig2-Decaf448/v1/"
    public = list(map(point, keys))
    digest = h(suite + "list", b"".join(public), 64)
    # The first key distinct from the one in slot zero, if any, gets coefficient one wherever
    # it occurs.
    distinct = [p for p in public if p != public[0]]
    coeff = [1 if p in distinct[:1] else hs(suite + "coefficient", digest + p) for p in public]
    return digest, coeff, sum(k * a for k, a in zip(keys, coeff)) % L


def musig(name, keys, tweak, shown, hashed_tweaks=(), extra=b""):
    """One session. Records the round messages of the slots in shown. Returns what
    another round two over the same key list needs."""
    suite = "MuSig2-Decaf448/v1/"
    digest, coeff, aggregate = keyagg(keys)
    total_tweak = tweak
    if tweak or hashed_tweaks:
        record(name + ".untweaked", point(aggregate))
    for data in hashed_tweaks:
        current = point(aggregate + total_tweak)
        total_tweak = (total_tweak + hs(suite + "tweak", current + data)) % L
    pk = record(name + ".key", point(aggregate + total_tweak))
    pairs = []
    for i, secret in enumerate(keys):
        ctx = h(suite + "context", digest + pk + i.to_bytes(8, "little") + msg, 64)
        pairs.append(nonce(suite, secret, ctx, 10 + i, extra))
        if i in shown:
            record(f"{name}.nonce.{i}", wire(pairs[i]))

    def respond(name, nonces, shown=shown):
        d, e = (sum(pair[j] for pair in nonces) for j in (0, 1))
        b = hs(suite + "noncecoef", point(d) + point(e) + pk + msg)
        # Nobody can be blamed for an identity nonce yet. Continue with R = G, as BIP 327 does.
        r = point((d + b * e) % L or 1)
        c = challenge(r, pk)
        s = c * total_tweak
        for i, (k1, k2) in enumerate(nonces):
            z = (k1 + k2 * b + c * keys[i] * coeff[i]) % L
            if i in shown:
                record(f"{name}.partial.{i}", le(z))
            s += z
        return r, s

    finish(name, *respond(name, pairs), pk)
    return pk, pairs, respond


def cancelled(pk, pairs, respond):
    # The last slot negates the sums of the others. Even its valid response yields no signature.
    last = tuple(-sum(pair[j] for pair in pairs[:-1]) for j in (0, 1))
    record("MuSig2.cancelled.nonce.3", wire(last))
    r, s = respond("MuSig2.cancelled", pairs[:-1] + [last])
    assert not ref["verify"](pk, msg, r + le(s % L))


def partially_cancelled(pk, pairs, respond):
    sums = [sum(pair[j] for pair in pairs[:-1]) for j in (0, 1)]
    for j in (0, 1):
        name = f"MuSig2.cancelled_component.{j}"
        last = list(pairs[-1])
        last[j] = -sums[j]
        assert (sums[1 - j] + last[1 - j]) % L != 0
        record(f"{name}.nonce.3", wire(last))
        r, s = respond(name, pairs[:-1] + [last], [3])
        assert r != point(1)
        finish(name, r, s, pk)


def musig_precommitted(name, keys, extra):
    """Mixed session: slot 0 unbound PreNonce, slot 1 group-bound PreNonce, slot 2 commit."""
    suite = "MuSig2-Decaf448/v1/"
    digest, coeff, aggregate = keyagg(keys)
    pk = record(name + ".key", point(aggregate))
    # Slot 0: PreNonce::generate (group flag = 0, extra = b"")
    d0 = stream(40, 64) + le(keys[0]) + point(keys[0]) + b"\x00" + (0).to_bytes(8, "little")
    p0 = [hs(suite + "prenonce", d0 + bytes([j])) for j in (0, 1)]
    # Slot 1: PreNonce::generate_with_extra (group flag = 1, digest || pk, extra)
    d1 = (
        stream(41, 64) + le(keys[1]) + point(keys[1]) + b"\x01" + digest + pk
        + len(extra).to_bytes(8, "little") + extra
    )
    p1 = [hs(suite + "prenonce", d1 + bytes([j])) for j in (0, 1)]
    # Slot 2: regular commit
    ctx2 = h(suite + "context", digest + pk + (2).to_bytes(8, "little") + msg, 64)
    p2 = nonce(suite, keys[2], ctx2, 42)
    pairs = [p0, p1, p2]
    for i, pair in enumerate(pairs):
        record(f"{name}.nonce.{i}", wire(pair))
    d = sum(pair[0] for pair in pairs)
    e = sum(pair[1] for pair in pairs)
    agg = record(f"{name}.aggnonce", point(d) + point(e))
    b = hs(suite + "noncecoef", agg + pk + msg)
    r = point((d + b * e) % L or 1)
    c = challenge(r, pk)
    s = 0
    for i, (k1, k2) in enumerate(pairs):
        z = (k1 + k2 * b + c * keys[i] * coeff[i]) % L
        record(f"{name}.partial.{i}", le(z))
        s += z
    finish(name, r, s, pk)


def musig_deterministic(name, keys, hashed_tweak, aux):
    """3-of-3 session where slot 2 uses stateless deterministic last-signer."""
    suite = "MuSig2-Decaf448/v1/"
    digest, coeff, aggregate = keyagg(keys)
    tweak = hs(suite + "tweak", point(aggregate) + hashed_tweak)
    pk = record(name + ".key", point(aggregate + tweak))
    pairs = []
    for i in (0, 1):
        ctx = h(suite + "context", digest + pk + i.to_bytes(8, "little") + msg, 64)
        pairs.append(nonce(suite, keys[i], ctx, 50 + i))
    d_other = sum(pair[0] for pair in pairs)
    e_other = sum(pair[1] for pair in pairs)
    agg_other = record(f"{name}.agg_other", point(d_other) + point(e_other))
    mask = h(suite + "detaux", aux, 56)
    masked = bytes(a ^ b for a, b in zip(le(keys[2]), mask))
    det_input = (
        masked + digest + pk + (2).to_bytes(8, "little") + agg_other
        + len(msg).to_bytes(8, "little") + msg
    )
    p2 = [hs(suite + "detnonce", det_input + bytes([j])) for j in (0, 1)]
    record(f"{name}.nonce.2", wire(p2))
    pairs.append(p2)
    d = d_other + p2[0]
    e = e_other + p2[1]
    b = hs(suite + "noncecoef", point(d) + point(e) + pk + msg)
    r = point((d + b * e) % L or 1)
    c = challenge(r, pk)
    s = c * tweak
    for i, (k1, k2) in enumerate(pairs):
        z = (k1 + k2 * b + c * keys[i] * coeff[i]) % L
        if i == 2:
            record(f"{name}.partial.2", le(z))
        s += z
    finish(name, r, s, pk)


def frost(name, n, coeff, dealt, subset, extra=b""):
    """One session. Records the shares of the identifiers in dealt, which include the signers."""
    suite = "FROST-Decaf448/v1/"
    pk = record(name + ".key", point(coeff[0]))
    package = n.to_bytes(2, "little") + b"".join(map(point, coeff))
    digest = record(name + ".package", h(suite + "package", package, 64))
    shares = {}
    for i in dealt:
        shares[i] = sum(a * i**j for j, a in enumerate(coeff)) % L
        record(f"{name}.share.{i}", le(shares[i]))
    pairs = {}
    for i in subset:
        ctx = h(suite + "context", digest + i.to_bytes(2, "little") + msg, 64)
        pairs[i] = nonce(suite, shares[i], ctx, 70 + i, extra)
        record(f"{name}.nonce.{i}", wire(pairs[i]))
    transcript = b"".join(le(i) + wire(pairs[i]) for i in subset)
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
        record(f"{name}.partial.{i}", le(z))
        s += z
    finish(name, r, s, pk)


def arithmetic():
    # Edge cases plus deterministic wide reduction, arbitrary-base multiplication and ECDH.
    for i, k in enumerate([1, L - 1, 2**445, 2**224 - 1, 2**224, L - 2**128]):
        record(f"key.{i}", le(k) + point(k))
    for i in range(8):
        data = stream(i * 19, 112)
        k = hs("Decaf448-Scalar/v1/random", data)
        record(f"random.{i}", le(k) + point(k))
    a, b = L - 23, 2**445 + 12345
    public = sorted([point(a), point(b)])
    record("ecdh", h("ECDH-Decaf448/v1", point(a * b) + b"".join(public), 64))
    record("ecdh.self", h("ECDH-Decaf448/v1", point(a * a) + point(a) * 2, 64))
    record("ecdh.a", le(a))
    record("ecdh.b", le(b))


def batch():
    # Nine entries span two eight-entry passes when `alloc` is disabled. The responses of entries 1 and 4 are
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


# Includes duplicates and a second distinct key that isn't in slot one.
musig_fixture = musig("MuSig2", [3, 3, 9, 17], 11 + 29, range(4))
cancelled(*musig_fixture)
partially_cancelled(*musig_fixture)
# No tweak and 258 slots, so the last two need a second index byte. Three copies of the first
# key precede the second distinct one, which then recurs.
musig("MuSig2.wide", [5, 5, 5, 7, 11, 7] * 43, 0, [257])
musig("MuSig2.hashed", [3, 9], 0, range(2), hashed_tweaks=(b"tapscript", b"epoch-1"), extra=b"session-42")
# No key differs from the first, so no coefficient is one. That holds for a lone signer too.
for count in (1, 3):
    record(f"MuSig2.equal.{count}.key", point(keyagg([5] * count)[2]))
for repeated in (5, 7):
    record(f"MuSig2.repeated.{repeated}.key", point(keyagg([5, 7, repeated])[2]))
musig_precommitted("MuSig2.pre", [3, 9, 17], b"pool-1")
musig_deterministic("MuSig2.det", [3, 9, 17], b"taproot", bytes(32))
musig_deterministic("MuSig2.det_hedged", [3, 9, 17], b"taproot", stream(90, 32))
frost("FROST", 5, [23] + [hs("Decaf448-Scalar/v1/random", stream(i, 112)) for i in (31, 143)],
      range(1, 6), [1, 3, 5])
frost("FROST.extra", 5, [23] + [hs("Decaf448-Scalar/v1/random", stream(i, 112)) for i in (31, 143)],
      [1, 3, 5], [1, 3, 5], extra=b"attempt-7")
# Threshold two with three signers. The count and two identifiers need a second byte.
frost("FROST.wide", 65535, [29, 31], [1, 256, 65535], [1, 256, 65535])
arithmetic()
batch()
path = Path(__file__).resolve().parents[1] / "vectors" / "protocols_v1.txt"
text = "".join(f"{key}={value}\n" for key, value in records.items())
if "--write" in sys.argv:
    path.write_text(text)
elif path.read_text() != text:
    sys.exit("protocol vector mismatch")
print(f"ok: {len(records)} arithmetic and protocol values")
