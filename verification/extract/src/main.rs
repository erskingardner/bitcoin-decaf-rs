//! Translate a deliberately small, pure Rust subset to Lean. No expansion of
//! macros, implicit fallback for new expressions, or execution of the inputs.
mod guards;
use quote::ToTokens;
use std::{collections::BTreeMap, env, fs, path::Path};
use syn::{Block, Expr, ImplItem, Item, Pat, Stmt};

fn tokens(t: impl ToTokens) -> String {
    t.to_token_stream().to_string()
}

fn identifier(s: &str) -> String {
    assert!(s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'));
    match s {
        "self" => "this".into(),
        "D" => "d".into(),
        "ONE_MINUS_D" => "(1 - d)".into(),
        "SQRT_MINUS_D" => "root".into(),
        "INVSQRT_MINUS_D" => "invRoot".into(),
        "None" => "none".into(),
        _ => s.into(),
    }
}

fn expr(e: &Expr) -> String {
    match e {
        Expr::Reference(r) if r.mutability.is_none() => expr(&r.expr),
        Expr::Paren(p) => expr(&p.expr),
        Expr::Lit(k) if tokens(k).parse::<u32>().is_ok() => tokens(k),
        Expr::Path(p) if tokens(p) == "Fe :: ONE" => "(1 : F)".into(),
        Expr::Path(p) => identifier(&tokens(p)),
        Expr::Field(f) => format!("{}.{}", expr(&f.base), identifier(&tokens(&f.member))),
        Expr::Unary(u) => match u.op {
            syn::UnOp::Not(_) => format!("(¬ {})", expr(&u.expr)),
            syn::UnOp::Deref(_) => expr(&u.expr),
            _ => panic!("unsupported unary expression {}", tokens(e)),
        },
        Expr::Binary(b) if matches!(b.op, syn::BinOp::BitAnd(_)) => {
            format!("({} ∧ {})", expr(&b.left), expr(&b.right))
        }
        Expr::Tuple(t) => format!(
            "({})",
            t.elems.iter().map(expr).collect::<Vec<_>>().join(", ")
        ),
        Expr::Struct(s) => {
            let fields = s
                .fields
                .iter()
                .map(|f| format!("{} := {}", identifier(&tokens(&f.member)), expr(&f.expr)))
                .collect::<Vec<_>>()
                .join(", ");
            match &s.rest {
                Some(base) => format!("{{ {} with {fields} }}", expr(base)),
                None => format!(
                    "{{ {fields} : {} F }}",
                    match tokens(&s.path).as_str() {
                        "Self" | "Point" => "Point",
                        "Completed" => "Completed",
                        "Cached" => "Cached",
                        path => panic!("unsupported struct {path}"),
                    }
                ),
            }
        }
        Expr::Call(c) => {
            let args = c.args.iter().map(expr).collect::<Vec<_>>();
            match (tokens(&c.func).as_str(), args.as_slice()) {
                ("Fe :: from_u64", [v]) => format!("({v} : F)"),
                ("Fe :: sqrt_ratio_m1", [u, v]) => format!("(sqrtRatio norm {u} {v})"),
                ("Some", [v]) => format!("(some {v})"),
                ("double_xyz", [x, y, z]) => format!("(doubleXYZ {x} {y} {z})"),
                _ => panic!("unsupported call {}", tokens(c)),
            }
        }
        Expr::Match(m) => {
            assert_eq!(tokens(&m.expr), "z2");
            assert_eq!(m.arms.len(), 2);
            assert_eq!(tokens(&m.arms[0].pat), "Some (z2)");
            assert_eq!(tokens(&m.arms[1].pat), "None");
            assert!(
                m.arms
                    .iter()
                    .all(|a| a.guard.is_none() && a.attrs.is_empty())
            );
            format!(
                "(match z2 with | some z2 => {} | none => {})",
                expr(&m.arms[0].body),
                expr(&m.arms[1].body)
            )
        }
        Expr::MethodCall(m) => {
            // The decoder returns a predicate and its candidate point. These
            // are exactly the arguments to bool::then, after the byte parser.
            if m.method == "then" {
                assert_eq!(tokens(&m.receiver), "bool :: from (ok)");
                assert_eq!(m.args.len(), 1);
                let Expr::Closure(f) = &m.args[0] else {
                    panic!("expected closure")
                };
                assert!(f.inputs.is_empty());
                return format!("(ok, {})", expr(&f.body));
            }
            let x = expr(&m.receiver);
            let args = m.args.iter().map(expr).collect::<Vec<_>>();
            // Tight and loose limbs represent the same field values. The guarded
            // wrappers establish which Fiat operation and bounds apply to each.
            match (m.method.to_string().as_str(), args.as_slice()) {
                ("mul", [y]) => format!("({x} * {y})"),
                ("add" | "add_loose", [y]) => format!("({x} + {y})"),
                ("sub" | "sub_loose", [y]) => format!("({x} - {y})"),
                ("relax", []) => x,
                ("neg", []) => format!("(-{x})"),
                ("square", []) => format!("({x} ^ 2)"),
                ("sqn", [n]) => format!("({x} ^ (2 ^ {n} : ℕ))"),
                ("pow_p_minus_3_div_4", []) => format!("(chain {x})"),
                ("abs", []) => format!("(norm {x})"),
                ("ct_eq", [y]) => format!("({x} = {y})"),
                ("is_negative", []) => format!("(negative {x})"),
                ("is_zero", []) => format!("({x} = 0)"),
                ("encode", []) => x, // value immediately before serialization
                ("cached", []) => format!("(cached d {x})"),
                ("to_extended", []) => format!("(extended {x})"),
                ("to_projective", []) => format!("(projective {x})"),
                ("add_cached", [q]) => format!("(addCached {x} {q})"),
                ("add_parts", [a, b, c, t, z]) => format!("(parts {x} {a} {b} {c} {t} {z})"),
                _ => panic!("unsupported method {}", tokens(m)),
            }
        }
        _ => panic!("unsupported expression {}", tokens(e)),
    }
}

fn pattern(p: &Pat) -> String {
    match p {
        Pat::Ident(i) if i.by_ref.is_none() && i.mutability.is_none() && i.subpat.is_none() => {
            identifier(&i.ident.to_string())
        }
        Pat::Tuple(t) => format!(
            "({})",
            t.elems.iter().map(pattern).collect::<Vec<_>>().join(", ")
        ),
        Pat::Wild(_) => "_".into(),
        _ => panic!("unsupported binding {}", tokens(p)),
    }
}

fn translate(block: &Block) -> String {
    let mut body = String::new();
    let (last, stmts) = block.stmts.split_last().unwrap();
    for stmt in stmts {
        let Stmt::Local(local) = stmt else {
            panic!("unexpected statement {}", tokens(stmt))
        };
        let init = local.init.as_ref().unwrap();
        assert!(local.attrs.is_empty() && init.diverge.is_none());
        let line = match tokens(stmt).as_str() {
            "let s = Fe :: from_bytes_canonical (bytes) ? ;" => continue,
            "let Self { x : x0 , y : _ , z : z0 , t : t0 , } = self ;" => {
                "let (x0, z0, t0) := (this.x, this.z, this.t)".into()
            }
            _ => format!("let {} := {}", pattern(&local.pat), expr(&init.expr)),
        };
        body.push_str(&format!("  {line}\n"));
    }
    let Stmt::Expr(result, None) = last else {
        panic!("expected expression return")
    };
    body + "  " + &expr(result)
}

type Methods = BTreeMap<String, (String, Block)>;

fn methods(file: &Path) -> Methods {
    let tree = syn::parse_file(&fs::read_to_string(file).unwrap()).unwrap();
    let mut methods = Methods::new();
    for item in tree.items {
        match item {
            Item::Impl(i) => {
                let ty = tokens(&i.self_ty);
                for method in i.items {
                    let (name, args, block) = match method {
                        ImplItem::Fn(f) => (f.sig.ident, tokens(f.sig.inputs), f.block),
                        // Check associated constants as zero-argument expressions.
                        ImplItem::Const(c) => {
                            let value = c.expr;
                            (c.ident, String::new(), syn::parse_quote!({ #value }))
                        }
                        _ => continue,
                    };
                    assert!(
                        methods
                            .insert(format!("{ty}.{name}"), (args, block))
                            .is_none()
                    );
                }
            }
            Item::Fn(f) => {
                assert!(
                    methods
                        .insert(f.sig.ident.to_string(), (tokens(f.sig.inputs), *f.block))
                        .is_none()
                );
            }
            _ => {}
        }
    }
    methods
}

fn emit(methods: &Methods, key: &str, inputs: &str, signature: &str) {
    let (params, block) = &methods[key];
    assert_eq!(inputs, params, "{key} parameter order");
    println!("\nnoncomputable def {signature} :=\n{}", translate(block));
}

fn main() {
    let dir = env::args().nth(1).unwrap();
    let src = Path::new(&dir);
    let fe = methods(&src.join("field.rs"));
    let point = methods(&src.join("point.rs"));
    guards::check(&fe, &point);
    println!("{}", include_str!("header.lean").trim_end());
    emit(
        &fe,
        "Fe.pow_p_minus_3_div_4",
        "& self",
        "chain (this : F) : F",
    );
    emit(
        &fe,
        "Fe.sqrt_ratio_m1",
        "u : & Self , v : & Self",
        "sqrtRatio (norm : F → F) (u v : F) : Prop × F",
    );
    for (key, sig) in [
        (
            "Completed.to_extended",
            "extended (this : Completed F) : Point F",
        ),
        (
            "Completed.to_projective",
            "projective (this : Completed F) : F × F × F",
        ),
        ("Point.double", "double (this : Point F) : Point F"),
        ("Point.cached", "cached (d : F) (this : Point F) : Cached F"),
        ("Point.neg", "neg (this : Point F) : Point F"),
        ("Point.is_identity", "identity (this : Point F) : Prop"),
        ("Affine.as_point", "asPoint (this : Affine F) : Point F"),
    ] {
        if key == "Point.double" {
            emit(
                &point,
                "double_xyz",
                "x : & Fe , y : & Fe , z : & Fe",
                "doubleXYZ (x y z : F) : Completed F",
            );
        }
        emit(&point, key, "& self", sig);
    }
    emit(
        &point,
        "Point.add_parts",
        "& self , x2 : & Fe , y2 : & Fe , xpy2 : & Fe , dt2 : & Fe , z2 : Option < & Fe >",
        "parts (this : Point F) (x2 y2 xpy2 dt2 : F) (z2 : Option F) : Point F",
    );
    emit(
        &point,
        "Point.add_cached",
        "& self , q : & Cached",
        "addCached (this : Point F) (q : Cached F) : Point F",
    );
    emit(
        &point,
        "Point.sub_cached",
        "& self , q : & Cached",
        "subCached (this : Point F) (q : Cached F) : Point F",
    );
    emit(
        &point,
        "Point.add_affine",
        "& self , q : & Affine",
        "addAffine (this : Point F) (q : Affine F) : Point F",
    );
    emit(
        &point,
        "Point.add",
        "& self , other : & Self",
        "add (d : F) (this other : Point F) : Point F",
    );
    emit(
        &point,
        "Point.ct_eq",
        "& self , other : & Self",
        "equal (this other : Point F) : Prop",
    );
    emit(
        &point,
        "Point.decode",
        "bytes : & [u8 ; 56]",
        "decode (norm : F → F) (negative : F → Prop) (d root invRoot s : F) : Prop × Point F",
    );
    emit(
        &point,
        "Point.encode",
        "& self",
        "encode (norm : F → F) (d root invRoot : F) (this : Point F) : F",
    );
    println!("\nend Decaf.Rust");
}
