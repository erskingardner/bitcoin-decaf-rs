#!/usr/bin/env python3
"""Reference implementation of BIP-340-style Schnorr signatures over decaf448.

Taken from big-bitcoin-curves, where this paragraph began "Written from RFC 9496 (decaf448)
and docs/DECAF448_SCHNORR.md, independently of the Rust code in compare/src/decaf448/."
The field and point code in src/ is adapted from that Rust code, and docs/PROTOCOLS.md now
defines the scheme. Only this docstring and two comments differ from the original: see
docs/PROVENANCE.md. It favours obviousness over speed: affine Edwards coordinates,
double-and-add scalar multiplication, Python integers for everything.

    python3 -I reference/decaf448_schnorr.py           # self-test against RFC 9496
    python3 -I reference/decaf448_schnorr.py --write   # also regenerate the vectors

The vectors go to vectors/decaf448_schnorr_v1.csv in the column layout of BIP-340's
test-vectors.csv.

NOT constant time. For generating and checking test vectors only.
"""

import csv
import hashlib
import io
import pathlib
import sys

# --- decaf448 (RFC 9496, section 5) ---------------------------------------------------------

P = 2**448 - 2**224 - 1
L = 2**446 - 13818066809895115352007386748515426880336692474882178609894547503885
D = P - 39081  # edwards448 d
ONE_MINUS_D = 39082
SQRT_MINUS_D = int(
    "98944233647732219769177004876929019128417576295529901074099889598043702116001257856802131563"
    "896515373927712232092845883226922417596214"
)
INVSQRT_MINUS_D = int(
    "31501991393138960733717703833095104352245607289726692855732849961901716072235106136025277626"
    "5186336876723201881398623946864393857820716"
)
LEN = 56


def is_negative(x):
    return (x % P) & 1


def ct_abs(x):
    x %= P
    return P - x if is_negative(x) and x else x


def sqrt_ratio_m1(u, v):
    """RFC 9496 section 5.2."""
    u %= P
    v %= P
    r = u * pow(u * v, (P - 3) // 4, P) % P
    was_square = (v * r * r - u) % P == 0
    return was_square, ct_abs(r)


IDENTITY = (0, 1)


def add(p1, p2):
    """Affine edwards448 addition (a = 1, d = -39081). Complete: d is a non-square."""
    x1, y1 = p1
    x2, y2 = p2
    t = D * x1 * x2 * y1 * y2 % P
    x3 = (x1 * y2 + y1 * x2) * pow(1 + t, -1, P) % P
    y3 = (y1 * y2 - x1 * x2) * pow(1 - t, -1, P) % P
    return (x3, y3)


def neg(p):
    return ((-p[0]) % P, p[1])


def mul(k, p):
    acc = IDENTITY
    for bit in bin(k % L)[2:]:
        acc = add(acc, acc)
        if bit == "1":
            acc = add(acc, p)
    return acc


def decode(b):
    """RFC 9496 section 5.3.1. Returns None on failure."""
    if len(b) != LEN:
        return None
    s = int.from_bytes(b, "little")
    if s >= P or is_negative(s):
        return None
    ss = s * s % P
    u1 = (1 + ss) % P
    u2 = (u1 * u1 - 4 * D * ss) % P
    was_square, invsqrt = sqrt_ratio_m1(1, u2 * u1 * u1)
    u3 = ct_abs(2 * s * invsqrt * u1 * SQRT_MINUS_D)
    x = u3 * invsqrt * u2 * INVSQRT_MINUS_D % P
    y = (1 - ss) * invsqrt * u1 % P
    if not was_square:
        return None
    return (x, y)


def encode(p):
    """RFC 9496 section 5.3.2, with z0 = 1 and t0 = x0 * y0."""
    x0, y0 = p
    z0, t0 = 1, x0 * y0 % P
    u1 = (x0 + t0) * (x0 - t0) % P
    _, invsqrt = sqrt_ratio_m1(1, u1 * ONE_MINUS_D * x0 * x0)
    ratio = ct_abs(invsqrt * u1 * SQRT_MINUS_D)
    u2 = (INVSQRT_MINUS_D * ratio * z0 - t0) % P
    s = ct_abs(ONE_MINUS_D * invsqrt * x0 * u2)
    return s.to_bytes(LEN, "little")


def equals(p1, p2):
    """RFC 9496 section 5.3.3."""
    return (p1[0] * p2[1] - p1[1] * p2[0]) % P == 0


GENERATOR = decode(bytes.fromhex("66" * 28 + "33" * 28))

# --- The signature scheme (docs/PROTOCOLS.md) ----------------------------------------

TAG_PREFIX_LEN = 68  # two copies fill one 136-byte SHAKE256 rate block
WIDE = 112  # bytes read for a value reduced mod l (2 * 56)


def tagged_hash(tag, data, out_len):
    t = hashlib.shake_256(tag.encode()).digest(TAG_PREFIX_LEN)
    return hashlib.shake_256(t + t + data).digest(out_len)


def scalar_from_hash(tag, data):
    return int.from_bytes(tagged_hash(tag, data, WIDE), "little") % L


def int_le(b):
    return int.from_bytes(b, "little")


def bytes_le(x):
    return x.to_bytes(LEN, "little")


def pubkey_gen(sk):
    d = int_le(sk)
    if not 1 <= d < L:
        raise ValueError("secret key must be in [1, l - 1]")
    return encode(mul(d, GENERATOR))


def sign(sk, msg, aux):
    if len(aux) != 32:
        raise ValueError("aux must be 32 bytes")
    d = int_le(sk)
    if not 1 <= d < L:
        raise ValueError("secret key must be in [1, l - 1]")
    pk = encode(mul(d, GENERATOR))
    t = bytes(a ^ b for a, b in zip(bytes_le(d), tagged_hash("BIP0340-Decaf448/aux", aux, LEN)))
    k = scalar_from_hash("BIP0340-Decaf448/nonce", t + pk + msg)
    if k == 0:
        raise RuntimeError("nonce is zero")
    r = encode(mul(k, GENERATOR))
    e = scalar_from_hash("BIP0340-Decaf448/challenge", r + pk + msg)
    sig = r + bytes_le((k + e * d) % L)
    if not verify(pk, msg, sig):
        raise RuntimeError("produced an invalid signature")
    return sig


def verify(pk, msg, sig):
    if len(pk) != LEN or len(sig) != 2 * LEN:
        return False
    pub = decode(pk)
    if pub is None or equals(pub, IDENTITY):
        return False
    r = sig[:LEN]
    big_r = decode(r)
    if big_r is None or equals(big_r, IDENTITY):
        return False
    s = int_le(sig[LEN:])
    if s >= L:
        return False
    e = scalar_from_hash("BIP0340-Decaf448/challenge", r + pk + msg)
    return equals(add(mul(s, GENERATOR), neg(mul(e, pub))), big_r)


# --- Self-test against RFC 9496 Appendix B ---------------------------------------------------

RFC_MULTIPLES = """
0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
6666666666666666666666666666666666666666666666666666666633333333333333333333333333333333333333333333333333333333
c898eb4f87f97c564c6fd61fc7e49689314a1f818ec85eeb3bd5514ac816d38778f69ef347a89fca817e66defdedce178c7cc709b2116e75
a0c09bf2ba7208fda0f4bfe3d0f5b29a543012306d43831b5adc6fe7f8596fa308763db15468323b11cf6e4aeb8c18fe44678f44545a69bc
b46f1836aa287c0a5a5653f0ec5ef9e903f436e21c1570c29ad9e5f596da97eeaf17150ae30bcb3174d04bc2d712c8c7789d7cb4fda138f4
1c5bbecf4741dfaae79db72dface00eaaac502c2060934b6eaaeca6a20bd3da9e0be8777f7d02033d1b15884232281a41fc7f80eed04af5e
86ff0182d40f7f9edb7862515821bd67bfd6165a3c44de95d7df79b8779ccf6460e3c68b70c16aaa280f2d7b3f22d745b97a89906cfc476c
502bcb6842eb06f0e49032bae87c554c031d6d4d2d7694efbf9c468d48220c50f8ca28843364d70cee92d6fe246e61448f9db9808b3b2408
0c9810f1e2ebd389caa789374d78007974ef4d17227316f40e578b336827da3f6b482a4794eb6a3975b971b5e1388f52e91ea2f1bcb0f912
20d41d85a18d5657a29640321563bbd04c2ffbd0a37a7ba43a4f7d263ce26faf4e1f74f9f4b590c69229ae571fe37fa639b5b8eb48bd9a55
e6b4b8f408c7010d0601e7eda0c309a1a42720d6d06b5759fdc4e1efe22d076d6c44d42f508d67be462914d28b8edce32e7094305164af17
be88bbb86c59c13d8e9d09ab98105f69c2d1dd134dbcd3b0863658f53159db64c0e139d180f3c89b8296d0ae324419c06fa87fc7daaf34c1
a456f9369769e8f08902124a0314c7a06537a06e32411f4f93415950a17badfa7442b6217434a3a05ef45be5f10bd7b2ef8ea00c431edec5
186e452c4466aa4383b4c00210d52e7922dbf9771e8b47e229a9b7b73c8d10fd7ef0b6e41530f91f24a3ed9ab71fa38b98b2fe4746d51d68
4ae7fdcae9453f195a8ead5cbe1a7b9699673b52c40ab27927464887be53237f7f3a21b938d40d0ec9e15b1d5130b13ffed81373a53e2b43
841981c3bfeec3f60cfeca75d9d8dc17f46cf0106f2422b59aec580a58f342272e3a5e575a055ddb051390c54c24c6ecb1e0aceb075f6056
"""

RFC_INVALID = """
8e24f838059ee9fef1e209126defe53dcd74ef9b6304601c6966099effffffffffffffffffffffffffffffffffffffffffffffffffffffff
86fcc7212bd4a0b980928666dc28c444a605ef38e09fb569e28d4443ffffffffffffffffffffffffffffffffffffffffffffffffffffffff
866d54bd4c4ff41a55d4eefdbeca73cbd653c7bd3135b383708ec0bdffffffffffffffffffffffffffffffffffffffffffffffffffffffff
4a380ccdab9c86364a89e77a464d64f9157538cfdfa686adc0d5ece4ffffffffffffffffffffffffffffffffffffffffffffffffffffffff
f22d9d4c945dd44d11e0b1d3d3d358d959b4844d83b08c44e659d79fffffffffffffffffffffffffffffffffffffffffffffffffffffffff
8cdffc681aa99e9c818c8ef4c3808b58e86acdef1ab68c8477af185bffffffffffffffffffffffffffffffffffffffffffffffffffffffff
0e1c12ac7b5920effbd044e897c57634e2d05b5c27f8fa3df8a086a1ffffffffffffffffffffffffffffffffffffffffffffffffffffffff
15141bd2121837ef71a0016bd11be757507221c26542244f23806f3fd3496b7d4c36826276f3bf5deea2c60c4fa4cec69946876da497e795
455d380238434ab740a56267f4f46b7d2eb2dd8ee905e51d7b0ae8a6cb2bae501e67df34ab21fa45946068c9f233939b1d9521a998b7cb93
810b1d8e8bf3a9c023294bbfd3d905a97531709bdc0f42390feedd7010f77e98686d400c9c86ed250ceecd9de0a18888ffecda0f4ea1c60d
d3af9cc41be0e5de83c0c6273bedcb9351970110044a9a41c7b9b2267cdb9d7bf4dc9c2fdb8bed32878184604f1d9944305a8df4274ce301
9312bcab09009e4330ff89c4bc1e9e000d863efc3c863d3b6c507a40fd2cdefde1bf0892b4b5ed9780b91ed1398fb4a7344c605aa5efda74
53d11bce9e62a29d63ed82ae93761bdd76e38c21e2822d6ebee5eb1c5b8a03eaf9df749e2490eda9d8ac27d1f71150de93668074d18d1c3a
697c1aed3cd8858515d4be8ac158b229fe184d79cb2b06e49210a6f3a7cd537bcd9bd390d96c4ab6a4406da5d93640726285370cfa95df80
58ad48715c9a102569b68b88362a4b0645781f5a19eb7e59c6a4686fd0f0750ff42e3d7af1ab38c29d69b670f31258919c9fdbf6093d06c0
8ca37ee2b15693f06e910cf43c4e32f1d5551dda8b1e48cb6ddd55e440dbc7b296b601919a4e4069f59239ca247ff693f7daa42f086122b1
982c0ec7f43d9f97c0a74b36db0abd9ca6bfb98123a90782787242c8a523cdc76df14a910d54471127e7662a1059201f902940cd39d57af5
baa9ab82d07ca282b968a911a6c3728d74bf2fe258901925787f03ee4be7e3cb6684fd1bcfe5071a9a974ad249a4aaa8ca81264216c68574
2ed9ffe2ded67a372b181ac524996402c42970629db03f5e8636cbaf6074b523d154a7a8c4472c4c353ab88cd6fec7da7780834cc5bd5242
f063769e4241e76d815800e4933a3a144327a30ec40758ad3723a788388399f7b3f5d45b6351eb8eddefda7d5bff4ee920d338a8b89d8b63
5a0104f1f55d152ceb68bc138182499891d90ee8f09b40038ccc1e07cb621fd462f781d045732a4f0bda73f0b2acf94355424ff0388d4b9c
"""


def rfc_lines(block):
    return [bytes.fromhex(line.replace(" ", "")) for line in block.split("\n") if line.strip()]


def self_test():
    acc = IDENTITY
    for i, expected in enumerate(rfc_lines(RFC_MULTIPLES)):
        assert encode(acc) == expected, f"RFC 9496 B.1 multiple {i}"
        assert equals(decode(expected), acc), f"RFC 9496 B.1 decode {i}"
        assert encode(mul(i, GENERATOR)) == expected
        acc = add(acc, GENERATOR)
    for i, bad in enumerate(rfc_lines(RFC_INVALID)):
        assert decode(bad) is None, f"RFC 9496 B.2 invalid encoding {i}"
    assert equals(mul(L, GENERATOR), IDENTITY)


# --- Test vectors -----------------------------------------------------------------------------


def h(label):
    """Deterministic 56-byte test material."""
    return hashlib.shake_256(b"decaf448-schnorr-vectors/" + label.encode()).digest(LEN)


def scalar(label):
    return bytes_le(int_le(hashlib.shake_256(label.encode()).digest(WIDE)) % L)


def vectors():
    rows = []

    def ok(sk, msg, aux, comment):
        pk = pubkey_gen(sk)
        sig = sign(sk, msg, aux)
        rows.append((sk.hex().upper(), pk.hex().upper(), aux.hex().upper(), msg.hex().upper(),
                     sig.hex().upper(), "TRUE", comment))
        return pk, sig

    def bad(pk, msg, sig, comment):
        assert not verify(pk, msg, sig), comment
        rows.append(("", pk.hex().upper(), "", msg.hex().upper(), sig.hex().upper(), "FALSE",
                     comment))

    m32 = bytes(range(32))
    pk0, sig0 = ok(bytes_le(3), bytes(32), bytes(32), "secret key 3; zero message and aux")
    ok(scalar("sk1"), m32, bytes([0xff] * 32), "")
    ok(scalar("sk2"), b"", bytes(range(32, 64)), "empty message")
    ok(bytes_le(L - 1), bytes([0x5a] * 32), bytes(32), "secret key l - 1")
    ok(scalar("sk3"), bytes(range(256)) * 4, h("aux")[:32], "1024-byte message")
    pk1, sig1 = ok(scalar("sk4"), b"\x01", bytes([0x11] * 32), "one-byte message")

    # Public key failures.
    p_bytes = bytes_le(P)
    bad(p_bytes, m32, sig0, "public key is p (non-canonical)")
    bad(bytes(LEN), bytes(32), sig0, "public key is the identity")
    neg_pk = bytes_le(P - int_le(pk0))
    bad(neg_pk, bytes(32), sig0, "public key is a negative field element")
    nonsquare = rfc_lines(RFC_INVALID)[14]
    bad(nonsquare, bytes(32), sig0, "public key does not decode (non-square)")

    # Signature failures, all against pk0 / message 0 / sig0.
    msg0 = bytes(32)
    r0, s0 = sig0[:LEN], int_le(sig0[LEN:])
    bad(pk0, msg0, r0 + bytes_le((s0 + 1) % L), "s changed")
    bad(pk0, b"\x01" + msg0[1:], sig0, "message changed")
    bad(pk0, msg0, bytes(LEN) + sig0[LEN:], "R is the identity")
    bad(pk0, msg0, bytes_le(P) + sig0[LEN:], "R is p (non-canonical)")
    bad(pk0, msg0, bytes_le(P - int_le(r0)) + sig0[LEN:], "R is a negative field element")
    bad(pk0, msg0, nonsquare + sig0[LEN:], "R does not decode (non-square)")
    bad(pk0, msg0, r0 + bytes_le(L), "s is l")
    s_wrapped = s0 + L
    if s_wrapped < 2**448:
        bad(pk0, msg0, r0 + s_wrapped.to_bytes(LEN, "little"), "s is s + l (non-canonical)")
    bad(pk0, msg0, r0 + bytes_le(L - s0), "s negated")
    bad(pk1, msg0, sig0, "signature for another public key")
    # R replaced by -R: the same point modulo nothing; decaf encodes -R differently.
    bad(pk0, msg0, encode(neg(decode(r0))) + sig0[LEN:], "R negated")

    return rows


def write_csv(rows):
    out = io.StringIO()
    w = csv.writer(out, lineterminator="\n")
    w.writerow(["index", "secret key", "public key", "aux_rand", "message", "signature",
                "verification result", "comment"])
    for i, row in enumerate(rows):
        w.writerow([i, *row])
    return out.getvalue()


def check_csv(text):
    for row in csv.DictReader(io.StringIO(text)):
        pk = bytes.fromhex(row["public key"])
        msg = bytes.fromhex(row["message"])
        sig = bytes.fromhex(row["signature"])
        expected = row["verification result"] == "TRUE"
        if row["secret key"]:
            sk = bytes.fromhex(row["secret key"])
            assert pubkey_gen(sk) == pk
            assert sign(sk, msg, bytes.fromhex(row["aux_rand"])) == sig
        assert verify(pk, msg, sig) == expected, row["index"]


def main():
    self_test()
    path = pathlib.Path(__file__).resolve().parent.parent / "vectors" / "decaf448_schnorr_v1.csv"
    text = write_csv(vectors())
    if "--write" in sys.argv:
        path.parent.mkdir(exist_ok=True)
        path.write_text(text)
        print(f"wrote {path}")
    elif path.read_text() != text:
        print(f"error: {path} is stale; rerun with --write", file=sys.stderr)
        return 1
    check_csv(path.read_text())
    print("ok: RFC 9496 vectors and the signature vectors pass")
    return 0


if __name__ == "__main__":
    sys.exit(main())
