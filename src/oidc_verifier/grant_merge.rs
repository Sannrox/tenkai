//! The grants a token gets from the grant file's rules and the stored ones
//! (#847): the file stays authoritative for a principal it grants.
//!
//! `proofs.rs` proves that promise, and the `kani::requires` and
//! `kani::ensures` contracts here, on these functions for every input within
//! its bounds; `scripts/ci/prove.py` runs it.

#[cfg(not(kani))]
use std::collections::{BTreeMap, BTreeSet};

// The prover cannot bound the standard trees or compare long strings in
// reasonable time, so the proofs swap in a small model of both.
#[cfg(kani)]
use model::{BTreeMap, BTreeSet, OrDefault as _, parse_delivery_capability};

use super::OidcGrantRule;
#[cfg(not(kani))]
use crate::assertion_verifier::parse_delivery_capability;
use crate::auth_context::{AuthError, DeliveryCapability, PrincipalKind};

/// The effective grants of the matching `file` and `stored` rules.
///
/// `withheld` says that a stored rule matching this token is not applied on
/// this replica (#850). `skipped` is told each stored rule that would narrow
/// the file's grant.
pub(super) fn merge<'a>(
    file: impl Iterator<Item = &'a OidcGrantRule>,
    stored: impl Iterator<Item = &'a OidcGrantRule>,
    withheld: bool,
    skipped: impl Fn(&OidcGrantRule),
) -> Result<EffectiveGrants<'a>, AuthError> {
    let mut matched = RuleGrants::default();
    for rule in file {
        matched.add(rule)?;
    }
    if matched.is_empty() {
        // A withheld stored rule might have confined what the others give
        // this token, so it gets none of them.
        if withheld {
            return Err(AuthError::Forbidden(
                "a stored grant rule for this token is not applied on this replica; retry once every replica runs a release that reads it".into(),
            ));
        }
        for rule in stored {
            matched.add(rule)?;
        }
        return matched.resolve();
    }
    let file = matched.resolve()?;
    Ok(widen(matched, file, stored, skipped))
}

/// Apply each stored rule that confines nothing the grants so far leave open;
/// any other is skipped, never refused.
fn widen<'a>(
    mut matched: RuleGrants<'a>,
    mut effective: EffectiveGrants<'a>,
    stored: impl Iterator<Item = &'a OidcGrantRule>,
    skipped: impl Fn(&OidcGrantRule),
) -> EffectiveGrants<'a> {
    for rule in stored {
        let mut widened = matched.clone();
        match widened.add(rule).and_then(|()| widened.resolve()) {
            Ok(next) if next.covers(&effective) => {
                matched = widened;
                effective = next;
            }
            _ => skipped(rule),
        }
    }
    effective
}

/// The grants of the rules a token matched, before its environment binding
/// is resolved.
#[derive(Clone)]
struct RuleGrants<'a> {
    fleet: BTreeSet<DeliveryCapability>,
    scoped: BTreeMap<&'a str, BTreeSet<DeliveryCapability>>,
    channel_bindings: BTreeSet<&'a str>,
    product_bindings: BTreeSet<&'a str>,
    unrestricted_publication: bool,
    principal_kind: PrincipalKind,
}

impl Default for RuleGrants<'_> {
    fn default() -> Self {
        Self {
            fleet: BTreeSet::new(),
            scoped: BTreeMap::new(),
            channel_bindings: BTreeSet::new(),
            product_bindings: BTreeSet::new(),
            unrestricted_publication: false,
            principal_kind: PrincipalKind::Human,
        }
    }
}

impl<'a> RuleGrants<'a> {
    /// Whether no rule matched (every valid rule grants a capability).
    #[cfg_attr(kani,
        kani::requires(self.scopes_grant()),
        kani::ensures(|empty| *empty == !self.grants_anything()),
    )]
    fn is_empty(&self) -> bool {
        self.fleet.is_empty() && self.scoped.is_empty()
    }

    /// Add one matched rule. It only ever adds, and a service stays one.
    fn add(&mut self, rule: &'a OidcGrantRule) -> Result<(), AuthError> {
        let capabilities = rule
            .capabilities
            .iter()
            .map(|value| parse_delivery_capability(value))
            .collect::<Result<BTreeSet<_>, _>>()?;
        if capabilities.contains(&DeliveryCapability::Publish)
            || capabilities.contains(&DeliveryCapability::Management)
        {
            self.unrestricted_publication |= rule.products.is_empty();
            self.product_bindings
                .extend(rule.products.iter().map(String::as_str));
        }
        match &rule.environment {
            None => self.fleet.extend(capabilities),
            Some(environment) => self
                .scoped
                .entry(environment)
                .or_default()
                .extend(capabilities),
        }
        if rule.kind.as_deref() == Some("service") {
            self.principal_kind = PrincipalKind::Service;
        }
        for channel in &rule.channels {
            let channel = channel.trim();
            if !channel.is_empty() {
                self.channel_bindings.insert(channel);
            }
        }
        Ok(())
    }

    /// The effective grants; refused when management is confined to more
    /// than one environment.
    #[cfg_attr(kani,
        kani::ensures(|resolved| resolved.is_err() == (self.scoped.len() > 1 && !self.manages_fleet())),
        kani::ensures(|resolved| resolved.as_ref().map_or(true, |to|
            to.environment.is_some() == (self.scoped.len() == 1 && !self.manages_fleet())
            && to.channel_bindings.is_empty() == (self.manages_fleet() || self.channel_bindings.is_empty())
            && to.product_bindings.is_empty() == (self.manages_fleet()
                || self.unrestricted_publication
                || self.product_bindings.is_empty()))),
    )]
    fn resolve(&self) -> Result<EffectiveGrants<'a>, AuthError> {
        let mut capabilities = self.fleet.clone();
        let mut channel_bindings = self.channel_bindings.clone();
        let mut product_bindings = self.product_bindings.clone();
        // Fleet management already covers every environment.
        let fleet_management = capabilities.contains(&DeliveryCapability::Management);
        let environment = match self.scoped.len() {
            0 => None,
            _ if fleet_management => None,
            1 => self.scoped.first_key_value().map(|(environment, scoped)| {
                capabilities.extend(scoped.iter().copied());
                *environment
            }),
            _ => {
                return Err(AuthError::Forbidden(
                    "OIDC grants confine management to more than one environment; grant fleet management or one environment".into(),
                ));
            }
        };
        if fleet_management {
            channel_bindings.clear();
        }
        if fleet_management || self.unrestricted_publication {
            product_bindings.clear();
        }
        Ok(EffectiveGrants {
            capabilities,
            environment,
            channel_bindings,
            product_bindings,
            principal_kind: self.principal_kind,
        })
    }
}

/// What a token is granted. Empty binding sets confine nothing.
pub(super) struct EffectiveGrants<'a> {
    pub(super) capabilities: BTreeSet<DeliveryCapability>,
    pub(super) environment: Option<&'a str>,
    pub(super) channel_bindings: BTreeSet<&'a str>,
    pub(super) product_bindings: BTreeSet<&'a str>,
    pub(super) principal_kind: PrincipalKind,
}

impl<'a> EffectiveGrants<'a> {
    /// Whether this grants at least what `base` does: every capability, the
    /// same principal kind, and no environment, channel or product binding
    /// that confines what `base` leaves open.
    #[cfg_attr(kani, kani::ensures(|covers| !*covers || proofs::not_narrower(self, base)))]
    fn covers(&self, base: &Self) -> bool {
        let open = |after: &BTreeSet<&'a str>, before: &BTreeSet<&'a str>| {
            after.is_empty() || (!before.is_empty() && after.is_superset(before))
        };
        self.capabilities.is_superset(&base.capabilities)
            && self.principal_kind == base.principal_kind
            && (self.environment.is_none() || self.environment == base.environment)
            && open(&self.channel_bindings, &base.channel_bindings)
            && open(&self.product_bindings, &base.product_bindings)
    }
}

#[cfg(any(kani, test))]
mod model;
#[cfg(kani)]
mod proofs;
