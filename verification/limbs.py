"""Translate the two locked Fiat P448 unsigned arithmetic programs to Lean."""
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
P = 2**448 - 2**224 - 1
# Also pin the helper definitions, Rust types, indexers and casts that the
# restricted translator relies on. Changing a backend requires explicit review.
DIGEST = {
    32: "19094bb8aa17128813dd33a2348a574413d5b58e20aa366759f258a1aea06a3d",
    64: "9a3dd9d5567b28899b84d73403850e75a52ff21f81824b866af89d046a8fadb6",
}
OPS = {"relax": 1, "add": 2, "sub": 2, "opp": 1, "carry": 1, "carry_mul": 2, "carry_square": 1}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sources():
    meta = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--locked", "--format-version=1"], cwd=ROOT))
    packages = [p for p in meta["packages"] if p["name"] == "fiat-crypto"]
    require(len(packages) == 1, "expected exactly one fiat-crypto resolution")
    directory = Path(packages[0]["manifest_path"]).parent / "src"
    for width, digest in DIGEST.items():
        raw = (directory / f"p448_solinas_{width}.rs").read_bytes()
        require(hashlib.sha256(raw).hexdigest() == digest, f"review changed Fiat source ({width})")
        yield width, raw.decode()


# Compute a candidate divisibility witness in the free integer polynomial
# ring. Lean independently checks the equality, including every carry term.
@dataclass
class Poly:
    coeffs: dict

    def __add__(self, other):
        out = self.coeffs.copy()
        for term, value in other.coeffs.items():
            out[term] = out.get(term, 0) + value
        return Poly(out)

    def __sub__(self, other):
        return self + other * constant(-1)

    def __mul__(self, other):
        out = {}
        for a, x in self.coeffs.items():
            for b, y in other.coeffs.items():
                term = tuple(sorted(a+b))
                out[term] = out.get(term, 0) + x*y
        return Poly(out)

    def witness(self):
        require(all(c % P == 0 for c in self.coeffs.values()), "not congruent modulo p")
        return " + ".join("*".join([f"({c//P})", *term])
                          for term, c in self.coeffs.items() if c) or "0"


def constant(n):
    return Poly({(): n})


def symbol(name):
    return Poly({(name,): 1})


@dataclass
class Expr:
    # Typed bounds, a Lean expression, its polynomial form and the polynomial.
    lo: int
    hi: int
    code: str
    algebra: str
    poly: Poly
    width: int | None = None  # unsuffixed literals acquire their operand's type

    def fit(self, width):
        require(0 <= self.lo <= self.hi < 2**width, f"out of range for u{width}: {self.code}")
        self.width = width
        self.code = f"(fit {2**width-1} {self.code} (by decide))"
        return self


TOKEN = re.compile(r"\*IndexConst\(arg[12]\)\.index\(\d+\)|0x[0-9a-f]+|\d+|x\d+|as|u\d+|fiat_p448_u1|>>|[()&+*-]")


class Routine:
    def __init__(self, width, op):
        self.width = width
        self.op = op
        self.bits = 7 * width // 8
        self.radix = 2**self.bits
        self.count = 448 // self.bits
        self.hi = self.radix * (3 if op.startswith("carry") else 1)
        self.out_hi = self.radix * (1 if op.startswith("carry") else 3)
        self.inputs = [[f"{a}{i}" for i in range(self.count)] for a in "ab"[:OPS[op]]]
        self.vars = {}
        self.outputs = {}
        self.quotients = {}
        self.bindings = []

    def parse(self, it):
        tok = next(it)
        if tok.startswith("*IndexConst"):
            arg, index = map(int, re.findall(r"\d+", tok))
            name = self.inputs[arg-1][index]
            return Expr(0, self.hi, name, name, symbol(name), self.width)
        if tok.startswith("x"):
            e = self.vars[tok]
            return Expr(e.lo, e.hi, tok, e.algebra, e.poly, e.width)
        if tok[0].isdigit():
            k = int(tok, 0)
            return Expr(k, k, f"(lit {k})", str(k), constant(k))
        require(tok == "(", f"unexpected token {tok}")
        left = self.parse(it)
        op = next(it)
        if op == ")":
            return left
        if op == "as":
            ty = next(it)
            require(ty in ("u32", "u64", "u128", "fiat_p448_u1"), f"unexpected cast {ty}")
            value = left.fit(8 if ty == "fiat_p448_u1" else int(ty[1:]))
        else:
            right = self.parse(it)
            if op in ("&", ">>"):
                require(left.width and self.bits < left.width, "invalid split width")
                require(right.lo == right.hi == (self.radix-1 if op == "&" else self.bits),
                        "unexpected mask or shift")
                # A matched high/low pair uses exactly the same dividend.
                q = self.quotients.setdefault(left.code, f"q{len(self.quotients)}")
                if op == ">>":
                    value = Expr(0, left.hi // self.radix, f"(high {self.radix} {left.code} (by decide))",
                                 q, symbol(q))
                else:
                    value = Expr(0, self.radix-1, f"(low {self.radix} {left.code} (by decide))",
                                 f"({left.algebra}-{self.radix}*{q})", left.poly - constant(self.radix)*symbol(q))
                value.width = left.width
            else:
                width = left.width or right.width
                require(width and left.width in (None, width) and right.width in (None, width),
                        "mixed unsigned arithmetic")
                alg = f"({left.algebra}{op}{right.algebra})"
                if op == "+":
                    value = Expr(left.lo+right.lo, left.hi+right.hi,
                                 f"(add {left.code} {right.code})", alg, left.poly+right.poly)
                elif op == "-":
                    value = Expr(left.lo-right.hi, left.hi-right.lo,
                                 f"(sub {left.code} {right.code} (by decide))", alg, left.poly-right.poly)
                else:
                    require(op == "*", f"unsupported operation {op}")
                    value = Expr(left.lo*right.lo, left.hi*right.hi,
                                 f"(mul {left.code} {right.code})", alg, left.poly*right.poly)
                value.fit(width)
        require(next(it) == ")", "unbalanced expression")
        return value

    def read(self, source):
        bodies = re.findall(r"(?ms)^pub const fn fiat_p448_"+self.op+r"\([^\n]*\) \{\n(.*?)^\}", source)
        require(len(bodies) == 1, f"missing or duplicate routine {self.op}")
        for line in bodies[0].splitlines():
            if match := re.fullmatch(r"  let (x\d+): (u\d+|fiat_p448_u1) = (.*);", line):
                name, ty, rhs = match.groups()
                width = 8 if ty == "fiat_p448_u1" else int(ty[1:])
                tokens = TOKEN.findall(rhs)
                require("".join(tokens) == rhs.replace(" ", ""), f"unsupported expression {rhs}")
                it = iter(tokens)
                val = self.parse(it)
                require(val.width == width, f"unexpected inferred width in {line}")
                require(next(it, None) is None and name not in self.vars, f"invalid assignment {line}")
                self.vars[name] = val
                self.bindings.append(f"  let {name} : Limb {val.lo} {val.hi} := {val.code}")
            elif match := re.fullmatch(r"  \*IndexConst\(&mut out1\)\.index_mut\((\d+)\) = (x\d+);", line):
                index, name = match.groups()
                require(int(index) not in self.outputs, "duplicate output")
                require(self.vars[name].width == self.width, "wrong output word width")
                self.outputs[int(index)] = name
            else:
                raise ValueError(f"unrecognized statement {line}")
        require(set(self.outputs) == set(range(self.count)), "missing output")

    def lean(self):
        out = [self.outputs[i] for i in range(self.count)]
        def evaluate(xs, project):
            return sum((project(x)*constant(self.radix**i) for i,x in enumerate(xs)), constant(0))

        args = [evaluate(xs, symbol) for xs in self.inputs]
        op = {"carry_mul":"*", "carry_square":"*", "add":"+", "sub":"-", "opp":"-"}.get(self.op)
        if self.op == "opp":
            args.insert(0, constant(0))
        if self.op == "carry_square":
            args.append(args[0])
        target = {None: lambda x: x, "+":Poly.__add__, "-":Poly.__sub__, "*":Poly.__mul__}[op](*args)
        witness = (evaluate(out, lambda name:self.vars[name].poly) - target).witness()

        def weighted(xs):
            return "(" + " + ".join(f"{self.radix**i}*{x}" for i,x in enumerate(xs)) + ")"

        def equation(lhs, inputs):
            rhs = [weighted(row) for row in inputs]
            if self.op == "opp":
                rhs.insert(0, "")
            if self.op == "carry_square":
                rhs.append(rhs[0])
            return f"{weighted(lhs)} - ({(op or '').join(rhs)})"

        inputs = sum(self.inputs, [])
        universal = " ".join(inputs + list(self.quotients.values()))
        ident = self.op + str(self.width)
        eq = equation([self.vars[name].algebra for name in out], self.inputs)

        def cast(xs):
            value = weighted([x+".val" for x in xs])
            return f"(({value} : ℤ) : ZMod P448)"

        lhs = cast(out)
        rhs = [cast(row) for row in self.inputs]
        if self.op == "opp":
            rhs.insert(0, "")
        if self.op == "carry_square":
            rhs.append(rhs[0])
        actual = f"{lhs} = {(op or '').join(rhs)}"
        rewrite = {None: "", "+": "  rw [← Int.cast_add]", "*": "  rw [← Int.cast_mul]",
                   "-": "  rw [← Int.cast_sub]"}[op]
        if self.op == "opp":
            rewrite = "  rw [← Int.cast_neg]"
        params = [x+".val" for x in inputs] + [f"({x}.val / {self.radix})" for x in self.quotients]
        fits = " ∧ ".join(f"{x}.val ≤ {self.out_hi}" for x in out)
        proof = ", ".join(f"le_trans {x}.upper (by decide)" for x in out)
        return f"""
private theorem {ident}_poly ({universal} : ℤ) :
    {P} ∣ {eq} := by
  refine ⟨{witness}, ?_⟩
  ring

theorem {ident} ({" ".join(inputs)} : Limb 0 {self.hi}) :
{chr(10).join(self.bindings)}
  ({fits}) ∧ {actual} := by
  intro {' '.join(self.vars)}
  refine ⟨⟨{proof}⟩, ?_⟩
{rewrite}
  apply field_congruent
  exact {ident}_poly {' '.join(params)}
"""
