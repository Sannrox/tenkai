//! Proofs of the grant merge and of its functions' contracts, for every input
//! within their bounds (#1670, #1671).
//! Collections and capability names are the stand-ins of `model.rs`.

use super::model::{CAPABILITIES, NAMES};
use super::*;

fn effective() -> EffectiveGrants<'static> {
    EffectiveGrants {
        capabilities: BTreeSet::from_bits(kani::any::<u8>() & 0b1111),
        environment: if kani::any() {
            Some(NAMES[usize::from(kani::any::<u8>() % 3)])
        } else {
            None
        },
        channel_bindings: BTreeSet::from_bits(kani::any::<u8>() & 0b111),
        product_bindings: BTreeSet::from_bits(kani::any::<u8>() & 0b111),
        principal_kind: if kani::any() {
            PrincipalKind::Human
        } else {
            PrincipalKind::Service
        },
    }
}

/// Exact here: no name in the proofs has whitespace to trim.
fn untrimmed(value: &str) -> &str {
    value
}

fn letter(value: u8) -> String {
    // SAFETY: every caller passes an ASCII letter.
    unsafe { String::from_utf8_unchecked(vec![value]) }
}

fn any_name() -> String {
    letter(b'a' + kani::any::<u8>() % 3)
}

fn list() -> Vec<String> {
    if kani::any() {
        vec![any_name()]
    } else {
        vec![]
    }
}

fn capability() -> String {
    letter(match kani::any::<u8>() % 4 {
        0 => b'r',
        1 => b'p',
        2 => b'm',
        _ => b'd',
    })
}

fn rule() -> OidcGrantRule {
    OidcGrantRule {
        value: String::new(),
        capabilities: vec![capability(), capability()],
        environment: if kani::any() { Some(any_name()) } else { None },
        channels: list(),
        products: list(),
        kind: if kani::any() {
            Some("service".to_string())
        } else {
            None
        },
    }
}

#[kani::proof]
#[kani::unwind(6)]
fn covers_is_reflexive() {
    let grant = effective();
    assert!(grant.covers(&grant));
}

#[kani::proof]
#[kani::unwind(6)]
fn covers_is_transitive() {
    let (a, b, c) = (effective(), effective(), effective());
    kani::assume(a.covers(&b) && b.covers(&c));
    assert!(a.covers(&c));
}

/// Whether `grant` allows `capability` on this environment, channel and product.
fn allows(
    grant: &EffectiveGrants<'_>,
    capability: &DeliveryCapability,
    environment: &str,
    channel: &'static str,
    product: &'static str,
) -> bool {
    grant.capabilities.contains(capability)
        && grant
            .environment
            .is_none_or(|only| only.as_bytes()[0] == environment.as_bytes()[0])
        && (grant.channel_bindings.is_empty() || grant.channel_bindings.contains(&channel))
        && (grant.product_bindings.is_empty() || grant.product_bindings.contains(&product))
}

/// Whether `after` allows whatever `before` does, to the same kind of
/// principal. Checked for any one action, so for each of them.
pub(super) fn not_narrower(after: &EffectiveGrants<'_>, before: &EffectiveGrants<'_>) -> bool {
    let capability = &CAPABILITIES[usize::from(kani::any::<u8>() % 4)];
    let [environment, channel, product] =
        [(); 3].map(|()| NAMES[usize::from(kani::any::<u8>() % 3)]);
    after.principal_kind == before.principal_kind
        && (!allows(before, capability, environment, channel, product)
            || allows(after, capability, environment, channel, product))
}

#[kani::proof_for_contract(EffectiveGrants::covers)]
#[kani::unwind(8)]
fn covers_contract() {
    effective().covers(&effective());
}

impl<'a> RuleGrants<'a> {
    fn any_add(&mut self, _: &'a OidcGrantRule) -> Result<(), AuthError> {
        if kani::any() {
            Ok(())
        } else {
            Err(AuthError::Forbidden(String::new()))
        }
    }
    fn any_resolve(&self) -> Result<EffectiveGrants<'a>, AuthError> {
        if kani::any() {
            Ok(effective())
        } else {
            Err(AuthError::Forbidden(String::new()))
        }
    }
}

#[kani::proof]
#[kani::unwind(8)]
#[kani::stub(RuleGrants::add, RuleGrants::any_add)]
#[kani::stub(RuleGrants::resolve, RuleGrants::any_resolve)]
fn stored_rules_never_narrow() {
    let stored = std::mem::ManuallyDrop::new([(); 4].map(|()| OidcGrantRule {
        value: String::new(),
        capabilities: vec![],
        environment: None,
        channels: vec![],
        products: vec![],
        kind: None,
    }));
    let file = effective();
    let start = EffectiveGrants {
        capabilities: file.capabilities.clone(),
        environment: file.environment,
        channel_bindings: file.channel_bindings.clone(),
        product_bindings: file.product_bindings.clone(),
        principal_kind: file.principal_kind,
    };
    let merged = widen(RuleGrants::default(), start, stored.iter(), |_| {});
    assert!(not_narrower(&merged, &file));
}

#[kani::proof]
#[kani::unwind(8)]
#[kani::stub(str::trim, untrimmed)]
fn one_file_one_stored() {
    let file = std::mem::ManuallyDrop::new([rule()]);
    let stored = std::mem::ManuallyDrop::new([rule()]);
    #[cfg(test)]
    eprintln!(
        "counterexample: file rule {:?}, stored rule {:?}",
        file[0], stored[0]
    );
    let mut base = std::mem::ManuallyDrop::new(RuleGrants::default());
    assert!(base.add(&file[0]).is_ok());
    let Ok(base) = base.resolve() else {
        unreachable!()
    };
    let merged =
        std::mem::ManuallyDrop::new(merge(file.iter(), stored.iter(), kani::any(), |_| {}));
    let Ok(merged) = &*merged else {
        panic!("the file's grant was refused")
    };
    assert!(not_narrower(merged, &base));
}

/// What the contracts say about the grants.
impl RuleGrants<'_> {
    /// Every environment in `scoped` grants a capability.
    pub(super) fn scopes_grant(&self) -> bool {
        self.scoped.values().all(|scoped| !scoped.is_empty())
    }
    pub(super) fn grants_anything(&self) -> bool {
        !self.fleet.is_empty() || self.scoped.values().any(|scoped| !scoped.is_empty())
    }
    pub(super) fn manages_fleet(&self) -> bool {
        self.fleet.contains(&DeliveryCapability::Management)
    }
    /// Nothing `before` had is gone.
    fn keeps(&self, before: &RuleGrants<'_>) -> bool {
        self.fleet.is_superset(&before.fleet)
            && NAMES.iter().all(|name| match before.scoped.get(name) {
                None => true,
                Some(before) => self
                    .scoped
                    .get(name)
                    .is_some_and(|scoped| scoped.is_superset(before)),
            })
            && self.channel_bindings.is_superset(&before.channel_bindings)
            && self.product_bindings.is_superset(&before.product_bindings)
            && (self.unrestricted_publication || !before.unrestricted_publication)
            && (self.principal_kind == PrincipalKind::Service
                || before.principal_kind == PrincipalKind::Human)
    }
}

/// Any grants, up to one scoped set per name.
fn grants() -> std::mem::ManuallyDrop<RuleGrants<'static>> {
    let any = effective();
    let mut grants = RuleGrants {
        fleet: any.capabilities,
        scoped: BTreeMap::new(),
        channel_bindings: any.channel_bindings,
        product_bindings: any.product_bindings,
        unrestricted_publication: kani::any(),
        principal_kind: any.principal_kind,
    };
    for name in NAMES {
        if kani::any() {
            *grants.scoped.entry(name).or_default() =
                BTreeSet::from_bits(kani::any::<u8>() & 0b1111);
        }
    }
    std::mem::ManuallyDrop::new(grants)
}

#[kani::proof_for_contract(RuleGrants::is_empty)]
#[kani::unwind(8)]
fn is_empty_contract() {
    grants().is_empty();
}

/// The contract of `add`. As attributes on the function it does not finish:
/// the prover then also tracks every write.
#[kani::proof]
#[kani::unwind(8)]
#[kani::stub(str::trim, untrimmed)]
fn add_contract() {
    let rule = std::mem::ManuallyDrop::new(rule());
    let mut grants = grants();
    kani::assume(grants.scopes_grant());
    let before = grants.clone();
    let added = std::mem::ManuallyDrop::new(grants.add(&rule));
    assert!(grants.keeps(&before));
    assert!(grants.scopes_grant());
    assert!(added.is_err() || grants.grants_anything());
}

#[kani::proof_for_contract(RuleGrants::resolve)]
#[kani::unwind(8)]
fn resolve_contract() {
    let _ = std::mem::ManuallyDrop::new(grants().resolve());
}

#[kani::proof]
#[kani::unwind(8)]
fn withheld_rule_refuses() {
    let stored = std::mem::ManuallyDrop::new([rule()]);
    let merged = std::mem::ManuallyDrop::new(merge([].iter(), stored.iter(), true, |_| {}));
    assert!(matches!(&*merged, Err(AuthError::Forbidden(_))));
}
