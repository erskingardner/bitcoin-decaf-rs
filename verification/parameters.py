"""Connect Rust constants to integer identities, ECPP and PARI/GP curve checks."""
from pathlib import Path
import re
import runpy
import subprocess

root = Path(__file__).resolve().parents[1]
src = root / "src"
p = 2**448 - 2**224 - 1
order = 2**446 - 13818066809895115352007386748515426880336692474882178609894547503885


def require(condition, what):
    if not condition:
        raise SystemExit(f"verification failed: {what}")


def capture(pattern, text):
    matches = re.findall(pattern, text)
    require(len(matches) == 1, f"expected one match for {pattern}")
    return matches[0]


def le(s):
    return int.from_bytes(bytes.fromhex(s), "little")


scalar = (src / "scalar.rs").read_text()
require(int(capture(r'Order,\s*U448,\s*"([0-9a-f]{112})"', scalar), 16) == order, "scalar order")
radix = capture(r'Scalar::ONE\.as_montgomery\(\)\.cmp_vartime\(&U448::from_be_hex\(\s*"([0-9a-f]{112})"', scalar)
require(int(radix, 16) == 2**448 % order, "scalar Montgomery radix")
require(65535 < order < 2**446, "identifier injection and recoding bound")
point = (src / "point.rs").read_text()


def constant(name):
    return le(capture(r"const " + name + r': Fe = Fe::from_hex_le\(\s*"([0-9a-f]{112})"', point))


d = constant("D")
a = constant("SQRT_MINUS_D")
inv = constant("INVSQRT_MINUS_D")
require(d == p - 39081 and int(capture(r"ONE_MINUS_D: Fe = Fe::from_u64\((\d+)\)", point)) == 39082,
        "Edwards parameter")
require(p % 4 == 3 and pow(d, (p-1)//2, p) == p-1, "nonsquare d")
require(0 < a < p and a % 2 == 0 and a*a % p == 39081 and inv < p and inv*a % p == 1,
        "inverse square-root constants")

# Evaluate the actual straight-line chain symbolically in the exponent.
# Refuse to skip an unrecognized statement when the implementation changes.
field = (src / "field.rs").read_text()
chain = capture(r"(?s)fn pow_p_minus_3_div_4\(&self\) -> Self \{(.*?)\n    \}", field)
powers = {}
for line in chain.splitlines():
    line = line.partition("//")[0].strip()
    if not line:
        continue
    if line == "let x1 = *self;":
        powers["x1"] = 1
        continue
    m = re.fullmatch(r"(?:let (x\d+) = )?(x\d+)\.(?:square\(\)|sqn\((\d+)\))\.mul\(&(x\d+)\);?", line)
    require(m, f"unrecognized chain step {line}")
    out, base, n, factor = m.groups()
    exponent = (powers[base] << int(n or 1)) + powers[factor]
    if out:
        require(exponent == (1 << int(out[1:])) - 1, f"chain exponent {out}")
    powers[out] = exponent
require(powers[None] == (p-3)//4, "inverse square-root exponent")

# Edwards -> Montgomery (U,V) -> short a1=a3=a6=0 Weierstrass (B U,B² V).
# A representative may differ by 2-torsion. Doubling removes that ambiguity.
table = (src / "table.rs").read_text()
generators = re.findall(r'\bstatic COMB:[^\n]+?= \[\s*\[\s*Affine::from_xy\('
                        r'"([0-9a-f]{112})", "([0-9a-f]{112})"\)', table)
require(len(generators) == 2 and generators[0] == generators[1], "shared table generator")
x, y = map(le, generators[0])
require(x < p and y < p and (x*x+y*y-1-d*x*x*y*y) % p == 0, "table generator")
decaf_encode = runpy.run_path(str(root / "reference" / "decaf448_schnorr.py"))["encode"]
require(decaf_encode((x, y)) == bytes.fromhex("66" * 28 + "33" * 28),
        "RFC 9496 canonical generator encoding")
gp = f"""
p={p}; l={order}; d=Mod({d},p); x=Mod({x},p); y=Mod({y},p);
check(ok)=if(!ok,quit(1));
for(i=1,2,N=[p,l][i];cert=primecert(N);check(cert[1][1]==N && primecertisvalid(cert)));
A=2*(1+d)/(1-d); B=4/(1-d); E=ellinit([0,A*B,0,B^2,0]);
U=(1+y)/(1-y); V=U/x; P=[B*U,B^2*V];
check(ellisoncurve(E,P)); Q=ellmul(E,P,2); check(Q!=[0] && ellmul(E,Q,l)==[0]);
check(ellcard(E)==4*l);
print("decaf-parameters-ok")
"""
check = subprocess.run(["gp", "-fq", "-s", "256M"], input=gp, text=True, capture_output=True,
                       timeout=240, check=True)
require(not check.stderr and check.stdout.strip() == "decaf-parameters-ok", check.stderr or check.stdout)
print("Verified Rust parameters, Montgomery radix, RFC generator encoding, exponent chain, "
      "ECPP for p and l, order of 2G and cardinality 4l")
