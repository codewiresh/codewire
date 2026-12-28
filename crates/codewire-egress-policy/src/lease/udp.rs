//! Opt-in outbound workload UDP admission with protected-address enforcement
//! and intercepted-host QUIC (UDP 443) protection (SPEC "Networking and egress",
//! journey `opt-in-outbound-udp` in `docs/journeys/network-and-egress.md`).

use std::net::IpAddr;

use crate::{DecisionReason, EgressRequest, PolicyDecision, RouteClass};

use super::{
    DnsLease, DnsResolution, EgressLeaseTable, ExpiredLease, LeaseError, LeaseInstant, Refusal,
    RefusalReason, lease_allowed,
};

const DNS_PORT: u16 = 53;

/// One admitted outbound workload UDP destination.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UdpAdmission {
    address: IpAddr,
    port: u16,
    route_class: RouteClass,
    hostname: Option<String>,
    lease_expires_at: Option<LeaseInstant>,
    decision: PolicyDecision,
}

impl UdpAdmission {
    pub fn address(&self) -> IpAddr {
        self.address
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn route_class(&self) -> RouteClass {
        self.route_class
    }

    pub fn hostname(&self) -> Option<&str> {
        self.hostname.as_deref()
    }

    pub fn lease_expires_at(&self) -> Option<LeaseInstant> {
        self.lease_expires_at
    }

    pub fn decision(&self) -> &PolicyDecision {
        &self.decision
    }
}

/// Outcome of judging one outbound workload UDP destination.
#[derive(Debug, PartialEq, Eq)]
pub enum UdpVerdict {
    Allowed(UdpAdmission),
    LeaseExpired(ExpiredLease),
    Refused(Refusal),
}

impl EgressLeaseTable {
    /// Admit one outbound workload UDP destination, refusing immediately if
    /// only an expired DNS lease matches.
    pub fn admit_udp(
        &mut self,
        address: IpAddr,
        port: u16,
        route_class: RouteClass,
        now: LeaseInstant,
    ) -> Result<Result<UdpAdmission, Refusal>, LeaseError> {
        Ok(
            match self.admit_udp_or_expired(address, port, route_class, now)? {
                UdpVerdict::Allowed(admission) => Ok(admission),
                UdpVerdict::Refused(refusal) => Err(refusal),
                UdpVerdict::LeaseExpired(expired) => {
                    Err(self.refuse(RefusalReason::LeaseExpired, expired.decision))
                }
            },
        )
    }

    /// Admit one outbound workload UDP destination using direct-IP policy or
    /// active DNS lease evidence.
    ///
    /// Enforcement order:
    /// 1. Policies without any UDP allow rule (including built-ins `open`,
    ///    `web`, and `locked`) refuse all non-DNS UDP with
    ///    [`RefusalReason::UdpNotCarried`] before address classification, so
    ///    background UDP probes to peer RFC1918 endpoints (such as managed
    ///    tailnet discovery) do not surface as protected-address bursts.
    /// 2. Whenever a policy opts into outbound UDP, protected and host/refused
    ///    addresses (`HostAddressSet`, RFC1918, loopback, link-local,
    ///    metadata, etc.) are always refused first, identically to TCP.
    /// 3. Raw workload UDP on port 53 and any destination whose address is
    ///    attributed to a hostname bound for front-door interception on `port`
    ///    (such as UDP 443 / QUIC for model providers, GitHub, or host-bound
    ///    secret hosts) are refused as [`RefusalReason::UdpNotCarried`] before
    ///    any allow rule, so HTTP/3 clients fall back to intercepted TCP HTTPS.
    /// 4. Direct CIDR allow rules and active/expired DNS-attributed named
    ///    rules are evaluated deny-first, identically to TCP.
    pub fn admit_udp_or_expired(
        &mut self,
        address: IpAddr,
        port: u16,
        route_class: RouteClass,
        now: LeaseInstant,
    ) -> Result<UdpVerdict, LeaseError> {
        self.purge_expired(now);
        let direct_request = EgressRequest::udp(address, port, None, route_class)?;
        if !self.policy.allows_any_udp() {
            return Ok(UdpVerdict::Refused(self.refuse_udp()));
        }
        if let Some(class) = self.host_addresses.classify(address) {
            let decision = self
                .policy
                .deny(DecisionReason::ProtectedAddress(class), None);
            return Ok(UdpVerdict::Refused(
                self.refuse(RefusalReason::ProtectedAddress, decision),
            ));
        }
        let direct_decision = self.policy.evaluate(&direct_request);
        if matches!(direct_decision.reason, DecisionReason::ProtectedAddress(_)) {
            return Ok(UdpVerdict::Refused(
                self.refuse(RefusalReason::ProtectedAddress, direct_decision),
            ));
        }
        // Raw workload UDP to external port 53 is always refused so guests
        // cannot bypass the broker's DNS resolver, DNS leases, or interception
        // bindings.
        if port == DNS_PORT {
            let decision = self.policy.deny(DecisionReason::DefaultDeny, None);
            return Ok(UdpVerdict::Refused(
                self.refuse(RefusalReason::UdpNotCarried, decision),
            ));
        }
        // Refuse UDP on any port bound for TLS front-door interception (e.g.
        // UDP 443 / QUIC) before checking allow rules, so a broad UDP CIDR
        // rule cannot bypass credential interception.
        if self.udp_hits_intercepted_host(address, port, route_class) {
            let decision = self.policy.deny(DecisionReason::InterceptBinding, None);
            return Ok(UdpVerdict::Refused(
                self.refuse(RefusalReason::UdpNotCarried, decision),
            ));
        }
        // On any port present in InterceptSet, broad CIDR rules (0.0.0.0/0,
        // ::/0, allow-public-udp) never authorize unleased direct-IP UDP:
        // either an explicit narrow CIDR rule or a non-intercepted DNS lease
        // is required.
        let unleased_intercepted_port = self.intercepts.intercepts_port(port)
            && !self
                .policy
                .has_explicit_narrow_udp_cidr_allow(address, port, route_class);
        if direct_decision.is_allowed() && !unleased_intercepted_port {
            return Ok(UdpVerdict::Allowed(UdpAdmission {
                address,
                port,
                route_class,
                hostname: None,
                lease_expires_at: None,
                decision: direct_decision,
            }));
        }

        let mut expired = None;
        for lease in &self.leases {
            if lease.address != address || lease.route_class != route_class {
                continue;
            }
            let named_request = EgressRequest::udp(address, port, Some(&lease.name), route_class)?;
            let decision = self.policy.evaluate(&named_request);
            if !decision.is_allowed() {
                continue;
            }
            if lease.is_active(now) {
                return Ok(UdpVerdict::Allowed(UdpAdmission {
                    address,
                    port,
                    route_class,
                    hostname: Some(lease.name.clone()),
                    lease_expires_at: Some(lease.expires_at),
                    decision,
                }));
            }
            if expired.is_none() {
                expired = Some(lease.name.clone());
            }
        }
        if let Some(name) = expired {
            return Ok(UdpVerdict::LeaseExpired(ExpiredLease {
                name,
                address,
                port,
                route_class,
                decision: direct_decision,
            }));
        }
        if unleased_intercepted_port {
            let decision = self.policy.deny(DecisionReason::InterceptBinding, None);
            return Ok(UdpVerdict::Refused(
                self.refuse(RefusalReason::UdpNotCarried, decision),
            ));
        }
        let reason = self.udp_refusal_reason(&direct_request);
        Ok(UdpVerdict::Refused(self.refuse(reason, direct_decision)))
    }

    /// Finish a UDP admission that found only an expired DNS lease after
    /// re-resolving [`ExpiredLease::name`] once.
    pub fn readmit_expired_udp(
        &mut self,
        expired: ExpiredLease,
        resolution: Option<DnsResolution>,
        now: LeaseInstant,
    ) -> Result<Result<UdpAdmission, Refusal>, LeaseError> {
        let ExpiredLease {
            name,
            address,
            port,
            route_class,
            decision,
        } = expired;
        let Some(resolution) = resolution else {
            return Ok(Err(self.refuse(RefusalReason::LeaseExpired, decision)));
        };
        match self.admit_resolution(&name, route_class, resolution, now)? {
            Err(refusal) => return Ok(Err(refusal)),
            Ok(admitted) if !admitted.addresses.contains(&address) => {
                return Ok(Err(self.refuse(RefusalReason::LeaseExpired, decision)));
            }
            Ok(_) => {}
        }
        Ok(
            match self.admit_udp_or_expired(address, port, route_class, now)? {
                UdpVerdict::Allowed(admission) => Ok(admission),
                UdpVerdict::Refused(refusal) => Err(refusal),
                UdpVerdict::LeaseExpired(again) => {
                    Err(self.refuse(RefusalReason::LeaseExpired, again.decision))
                }
            },
        )
    }

    /// Whether the current policy and interception set still admit an active
    /// outbound UDP flow after a live policy or interception update.
    pub fn still_admits_udp(&self, admission: &UdpAdmission) -> bool {
        let UdpAdmission {
            address,
            port,
            route_class,
            ..
        } = *admission;
        if port == DNS_PORT
            || self.host_addresses.classify(address).is_some()
            || !self.policy.allows_any_udp()
            || self.udp_hits_intercepted_host(address, port, route_class)
            || admission
                .hostname
                .as_deref()
                .is_some_and(|name| self.intercepts.binds(name, port))
        {
            return false;
        }
        let unleased_intercepted_port = self.intercepts.intercepts_port(port)
            && !self
                .policy
                .has_explicit_narrow_udp_cidr_allow(address, port, route_class);
        let allowed = |hostname: Option<&str>| {
            EgressRequest::udp(address, port, hostname, route_class)
                .is_ok_and(|request| self.policy.evaluate(&request).is_allowed())
        };
        let own_name = admission.hostname.as_deref().filter(|name| {
            lease_allowed(
                &self.policy,
                &self.intercepts,
                &DnsLease {
                    name: (*name).to_owned(),
                    address,
                    route_class,
                    expires_at: LeaseInstant::ZERO,
                },
            )
        });
        (!unleased_intercepted_port && allowed(None))
            || own_name
                .into_iter()
                .chain(
                    self.leases_at(address, route_class)
                        .map(|lease| lease.name.as_str()),
                )
                .any(|hostname| allowed(Some(hostname)))
    }

    fn udp_hits_intercepted_host(
        &self,
        address: IpAddr,
        port: u16,
        route_class: RouteClass,
    ) -> bool {
        self.leases_at(address, route_class)
            .any(|lease| self.intercepts.binds(&lease.name, port))
    }

    fn udp_refusal_reason(&self, direct_request: &EgressRequest) -> RefusalReason {
        let address = direct_request
            .address()
            .expect("a UDP request always carries its address");
        let route_class = direct_request.route_class();
        let mut named = false;
        for lease in &self.leases {
            if lease.address != address || lease.route_class != route_class {
                continue;
            }
            named = true;
            if EgressRequest::udp(
                address,
                direct_request.port(),
                Some(&lease.name),
                route_class,
            )
            .is_ok_and(|request| self.policy.allows_on_another_port(&request))
            {
                return RefusalReason::PortNotAllowed;
            }
        }
        if self.policy.allows_on_another_port(direct_request) {
            RefusalReason::PortNotAllowed
        } else if named {
            RefusalReason::NameNotAllowed
        } else {
            RefusalReason::AddressNotAllowed
        }
    }
}

#[cfg(test)]
mod tests;
