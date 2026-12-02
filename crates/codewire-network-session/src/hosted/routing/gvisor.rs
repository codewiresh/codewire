//! Dual-default main-table egress routing for gVisor (`runsc`) Sandboxes (#6935).
//!
//! gVisor's userspace netstack does not implement Linux policy routing tables
//! (`RTM_GETRULE`, `RTM_NEWRULE`, and `RTM_NEWROUTE` outside `RT_TABLE_MAIN`
//! return `EOPNOTSUPP`). Instead, the pinned `egress-tunnel` native sidecar
//! installs two default routes in the main table (`254`):
//!
//! 1. `0.0.0.0/0 via 192.0.2.1 dev cwegress0` **first** — captures all unbound
//!    workspace traffic into the TUN and `cw-egress`.
//! 2. `0.0.0.0/0 via <eth0 gateway> dev eth0` **second** — selected by gVisor's
//!    `FindRoute` when a socket binds `eth0`'s local IPv4 address (platform
//!    dials via [`super::super::pod_interface`] and inbound replies on `eth0`).

use std::net::Ipv4Addr;
use std::time::Instant;

use netlink_packet_core::NLM_F_CREATE;
use netlink_packet_route::route::{
    RouteAddress, RouteAttribute, RouteMessage, RouteProtocol, RouteScope, RouteType,
};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};

use super::netlink::RouteSocket;
use super::{
    CONFIGURE_BOUND, MAIN_TABLE, Plan, RoutingError, VERIFY_BOUND, address_and_link, disable_ipv6,
    gateway, ipv6_off, is_default_in, oif, plan, routes, table_header,
};
use crate::hosted::HOSTED_GATEWAY;

/// Configure `cwegress0` and dual-default main-table routing, then read it back.
pub fn configure() -> Result<(), RoutingError> {
    disable_ipv6()?;
    let mut socket = RouteSocket::open(Instant::now() + CONFIGURE_BOUND)?;
    let plan = plan(&mut socket)?;
    address_and_link(&mut socket, &plan)?;
    install_dual_defaults(&mut socket, &plan)?;
    read_back(&mut socket, &plan)?;
    ipv6_off()
}

/// Verify that `cwegress0` is present, IPv6 is disabled (or absent), and the
/// main table holds `cwegress0` as the first default and `eth0` as the second.
pub fn verify() -> Result<(), RoutingError> {
    ipv6_off()?;
    let mut socket = RouteSocket::open(Instant::now() + VERIFY_BOUND)?;
    let plan = plan(&mut socket)?;
    read_back(&mut socket, &plan)
}

fn install_dual_defaults(socket: &mut RouteSocket, plan: &Plan) -> Result<(), RoutingError> {
    let existing = routes(socket)?;
    if check(&existing, plan).is_ok() {
        return Ok(());
    }
    for route in existing {
        if is_default_in(&route, MAIN_TABLE) {
            socket.request(
                "remove an existing default route from the main table",
                RouteNetlinkMessage::DelRoute(route),
                0,
            )?;
        }
    }
    // Use NLM_F_CREATE without NLM_F_REPLACE so both default routes coexist in
    // order: cwegress0 first (unbound workspace traffic), eth0 second (local-IP
    // bound platform dials and inbound eth0 replies).
    socket.request(
        "add the TUN default route ahead of eth0",
        RouteNetlinkMessage::NewRoute(main_default_route(HOSTED_GATEWAY, plan.tun)),
        NLM_F_CREATE,
    )?;
    socket.request(
        "add the Pod interface fallback default route",
        RouteNetlinkMessage::NewRoute(main_default_route(plan.pod_gateway, plan.pod)),
        NLM_F_CREATE,
    )
}

/// A main-table IPv4 default route without `RTA_TABLE`: gVisor's `RTM_NEWROUTE`
/// reads `rtm_table` from the header and refuses the `RTA_TABLE` attribute.
fn main_default_route(gateway: Ipv4Addr, interface: u32) -> RouteMessage {
    let mut route = RouteMessage::default();
    route.header.address_family = AddressFamily::Inet;
    route.header.destination_prefix_length = 0;
    route.header.table = table_header(MAIN_TABLE);
    route.header.protocol = RouteProtocol::Boot;
    route.header.scope = RouteScope::Universe;
    route.header.kind = RouteType::Unicast;
    route.attributes = vec![
        RouteAttribute::Gateway(RouteAddress::Inet(gateway)),
        RouteAttribute::Oif(interface),
    ];
    route
}

fn read_back(socket: &mut RouteSocket, plan: &Plan) -> Result<(), RoutingError> {
    let routes = routes(socket)?;
    check(&routes, plan)
}

fn check(routes: &[RouteMessage], plan: &Plan) -> Result<(), RoutingError> {
    let defaults: Vec<&RouteMessage> = routes
        .iter()
        .filter(|route| is_default_in(route, MAIN_TABLE))
        .collect();
    match defaults.as_slice() {
        [first, second]
            if oif(first) == Some(plan.tun)
                && gateway(first) == Some(HOSTED_GATEWAY)
                && oif(second) == Some(plan.pod)
                && gateway(second) == Some(plan.pod_gateway) =>
        {
            Ok(())
        }
        _ => Err(RoutingError::Readback(
            "the gVisor dual-default main table (TUN first, Pod gateway second)",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_plan() -> Plan {
        Plan {
            tun: 3,
            pod: 2,
            pod_address: Ipv4Addr::new(10, 244, 0, 18),
            pod_gateway: Ipv4Addr::new(10, 244, 0, 1),
        }
    }

    #[test]
    fn main_default_route_omits_rta_table_attribute() {
        let route = main_default_route(HOSTED_GATEWAY, 3);
        assert_eq!(route.header.table, 254);
        assert!(
            !route
                .attributes
                .iter()
                .any(|attr| matches!(attr, RouteAttribute::Table(_))),
            "gVisor refuses RTM_NEWROUTE with RTA_TABLE attribute"
        );
    }

    #[test]
    fn accepts_tun_first_and_pod_second_in_main_table() {
        let plan = test_plan();
        let routes = vec![
            main_default_route(HOSTED_GATEWAY, plan.tun),
            main_default_route(plan.pod_gateway, plan.pod),
        ];
        assert!(check(&routes, &plan).is_ok());
    }

    #[test]
    fn refuses_pod_ahead_of_tun() {
        let plan = test_plan();
        let routes = vec![
            main_default_route(plan.pod_gateway, plan.pod),
            main_default_route(HOSTED_GATEWAY, plan.tun),
        ];
        assert!(matches!(
            check(&routes, &plan),
            Err(RoutingError::Readback(_))
        ));
    }

    #[test]
    fn refuses_missing_secondary_pod_default() {
        let plan = test_plan();
        let routes = vec![main_default_route(HOSTED_GATEWAY, plan.tun)];
        assert!(matches!(
            check(&routes, &plan),
            Err(RoutingError::Readback(_))
        ));
    }
}
