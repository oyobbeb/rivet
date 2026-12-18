//! A deliberately small language: a standalone, side-effect-free integer formula.
//! Accept known nodes explicitly. Never attempt textual replacements in opaque syntax.
use syn::{BinOp, Block, Expr, FnArg, Ident, ItemFn, Lit, Pat, ReturnType, Stmt, Type, Visibility};

const UNSUPPORTED: &str = "expected one plain integer or boolean formula (see README)";
type Result<T> = std::result::Result<T, &'static str>;

fn primitive(ty: &Type) -> bool {
    let Type::Path(p) = ty else { return false };
    p.qself.is_none()
        && p.path.get_ident().is_some_and(|i| {
            matches!(
                i.to_string().as_str(),
                "u8" | "u16"
                    | "u32"
                    | "u64"
                    | "u128"
                    | "usize"
                    | "i8"
                    | "i16"
                    | "i32"
                    | "i64"
                    | "i128"
                    | "isize"
                    | "bool"
            )
        })
}

#[derive(Default)]
struct Scope<'a> {
    // A binding's serial number stays stable even after it leaves scope.
    active: Vec<(String, Ident)>,
    names: Vec<String>,
    restore: Option<&'a [String]>,
}

impl Scope<'_> {
    fn bind(&mut self, pat: &mut Pat) -> Result<()> {
        let Pat::Ident(p) = pat else {
            return Err(UNSUPPORTED);
        };
        if !p.attrs.is_empty() || p.by_ref.is_some() || p.mutability.is_some() || p.subpat.is_some()
        {
            return Err(UNSUPPORTED);
        }
        let src = p.ident.to_string();
        let n = self.names.len();
        let placeholder = format!("v{n}");
        let target = match self.restore {
            None => placeholder,
            Some(originals) => {
                if src != placeholder {
                    return Err("invalid binding order");
                }
                originals.get(n).ok_or("incomplete name map")?.clone()
            }
        };
        p.ident = syn::parse_str(&target).map_err(|_| "invalid name in table")?;
        self.names.push(src.clone());
        self.active.push((src, p.ident.clone()));
        Ok(())
    }

    fn block(&mut self, block: &mut Block) -> Result<()> {
        let depth = self.active.len();
        for stmt in &mut block.stmts {
            match stmt {
                Stmt::Local(local) if local.attrs.is_empty() => {
                    let init = local.init.as_mut().ok_or(UNSUPPORTED)?;
                    if init.diverge.is_some() {
                        return Err(UNSUPPORTED);
                    }
                    // In 'let x = x + 1', the RHS still resolves to the older x.
                    self.expr(&mut init.expr)?;
                    self.bind(&mut local.pat)?;
                }
                Stmt::Expr(expr, _) => self.expr(expr)?,
                _ => return Err(UNSUPPORTED),
            }
        }
        self.active.truncate(depth);
        Ok(())
    }

    fn expr(&mut self, expr: &mut Expr) -> Result<()> {
        match expr {
            Expr::Path(p) if p.attrs.is_empty() && p.qself.is_none() => {
                let name = p.path.get_ident().ok_or(UNSUPPORTED)?.to_string();
                let (_, target) = self
                    .active
                    .iter()
                    .rev()
                    .find(|(src, _)| *src == name)
                    .ok_or("only local variables and parameters may be referenced")?;
                p.path = target.clone().into();
            }
            Expr::Lit(l) if l.attrs.is_empty() && matches!(l.lit, Lit::Int(_) | Lit::Bool(_)) => {}
            Expr::Paren(p) if p.attrs.is_empty() => self.expr(&mut p.expr)?,
            Expr::Unary(u)
                if u.attrs.is_empty() && matches!(u.op, syn::UnOp::Neg(_) | syn::UnOp::Not(_)) =>
            {
                self.expr(&mut u.expr)?
            }
            Expr::Binary(b)
                if b.attrs.is_empty()
                    && matches!(
                        b.op,
                        BinOp::Add(_)
                            | BinOp::Sub(_)
                            | BinOp::Mul(_)
                            | BinOp::Div(_)
                            | BinOp::Rem(_)
                            | BinOp::Eq(_)
                            | BinOp::Ne(_)
                            | BinOp::Lt(_)
                            | BinOp::Le(_)
                            | BinOp::Gt(_)
                            | BinOp::Ge(_)
                            | BinOp::And(_)
                            | BinOp::Or(_)
                    ) =>
            {
                self.expr(&mut b.left)?;
                self.expr(&mut b.right)?;
            }
            Expr::Block(b) if b.attrs.is_empty() && b.label.is_none() => {
                self.block(&mut b.block)?
            }
            Expr::If(i) if i.attrs.is_empty() => {
                self.expr(&mut i.cond)?;
                self.block(&mut i.then_branch)?;
                if let Some((_, other)) = &mut i.else_branch {
                    self.expr(other)?;
                }
            }
            Expr::Return(r) if r.attrs.is_empty() => {
                self.expr(r.expr.as_deref_mut().ok_or(UNSUPPORTED)?)?
            }
            _ => return Err(UNSUPPORTED),
        }
        Ok(())
    }
}

pub fn rewrite(source: &str, restore: Option<&[String]>) -> Result<(String, Vec<String>)> {
    // Keep the parser's input and recursive expression depth bounded.
    if source.len() as u64 > super::SOURCE_LIMIT
        || source
            .bytes()
            .filter(|b| {
                matches!(
                    *b,
                    b'(' | b'['
                        | b'{'
                        | b'!'
                        | b'-'
                        | b'+'
                        | b'*'
                        | b'/'
                        | b'%'
                        | b'<'
                        | b'>'
                        | b'&'
                        | b'|'
                        | b'='
                )
            })
            .count()
            > 128
    {
        return Err("formula exceeds size or complexity limit");
    }
    let mut item: ItemFn = syn::parse_str(source).map_err(|_| UNSUPPORTED)?;
    let sig = &mut item.sig;
    if !item.attrs.is_empty()
        || !matches!(item.vis, Visibility::Inherited | Visibility::Public(_))
        || sig.constness.is_some()
        || sig.asyncness.is_some()
        || sig.unsafety.is_some()
        || sig.abi.is_some()
        || sig.variadic.is_some()
        || !sig.generics.params.is_empty()
        || sig.generics.where_clause.is_some()
        || !matches!(&sig.output,ReturnType::Type(_,ty) if primitive(ty))
    {
        return Err(UNSUPPORTED);
    }
    let mut scope = Scope {
        restore,
        ..Default::default()
    };
    for arg in &mut sig.inputs {
        let FnArg::Typed(a) = arg else {
            return Err(UNSUPPORTED);
        };
        if !a.attrs.is_empty() || !primitive(&a.ty) {
            return Err(UNSUPPORTED);
        }
        scope.bind(&mut a.pat)?;
    }
    scope.block(&mut item.block)?;
    if restore.is_some_and(|originals| originals.len() != scope.names.len()) {
        return Err("name map length mismatch");
    }
    let file = syn::File {
        shebang: None,
        attrs: vec![],
        items: vec![syn::Item::Fn(item)],
    };
    Ok((prettyplease::unparse(&file), scope.names))
}
