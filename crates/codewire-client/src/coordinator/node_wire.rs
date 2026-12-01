use std::io;

use codewire_tailnet::node::Node;
use uuid::Uuid;

pub(super) fn node_to_proto(
    node: &Node,
) -> Result<codewire_proto::codewire::internal::v1::CoordinateNode, serde_json::Error> {
    Ok(codewire_proto::codewire::internal::v1::CoordinateNode {
        id: node.id.to_string(),
        as_of: Some(buffa_types::Timestamp {
            seconds: node.as_of.timestamp(),
            nanos: i32::try_from(node.as_of.timestamp_subsec_nanos()).unwrap_or(0),
            ..Default::default()
        })
        .into(),
        key: json_wire_string(&node.key)?,
        disco_key: json_wire_string(&node.disco_key)?,
        preferred_derp: node.preferred_derp,
        derp_latency: node
            .derp_latency
            .clone()
            .unwrap_or_default()
            .into_iter()
            .collect(),
        endpoints: node
            .endpoints
            .iter()
            .map(|endpoint| endpoint.0.to_string())
            .collect(),
        addresses: node.addresses.iter().map(ToString::to_string).collect(),
        ..Default::default()
    })
}

pub(super) fn proto_to_node(
    node: codewire_proto::codewire::internal::v1::CoordinateNode,
) -> Result<Node, serde_json::Error> {
    let timestamp = node
        .as_of
        .as_option()
        .ok_or_else(|| node_conversion_error("coordinate node omitted as_of"))?;
    let nanos = u32::try_from(timestamp.nanos)
        .ok()
        .filter(|nanos| *nanos < 1_000_000_000)
        .ok_or_else(|| node_conversion_error("coordinate node has invalid timestamp nanos"))?;
    let as_of = chrono::DateTime::<chrono::Utc>::from_timestamp(timestamp.seconds, nanos)
        .ok_or_else(|| node_conversion_error("coordinate node has invalid timestamp"))?;

    Ok(Node {
        id: Uuid::parse_str(&node.id)
            .map_err(|_| node_conversion_error("coordinate node has invalid id"))?,
        as_of,
        key: json_wire_value(node.key)?,
        disco_key: json_wire_value(node.disco_key)?,
        preferred_derp: node.preferred_derp,
        derp_latency: (!node.derp_latency.is_empty())
            .then(|| node.derp_latency.into_iter().collect()),
        endpoints: node
            .endpoints
            .into_iter()
            .map(json_wire_value)
            .collect::<Result<_, _>>()?,
        addresses: node
            .addresses
            .into_iter()
            .map(json_wire_value)
            .collect::<Result<_, _>>()?,
    })
}

fn json_wire_string<T: serde::Serialize>(value: &T) -> Result<String, serde_json::Error> {
    serde_json::to_value(value)?
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| node_conversion_error("tailnet wire value is not a string"))
}

fn json_wire_value<T: serde::de::DeserializeOwned>(value: String) -> Result<T, serde_json::Error> {
    serde_json::from_value(serde_json::Value::String(value))
}

fn node_conversion_error(message: &'static str) -> serde_json::Error {
    serde_json::Error::io(io::Error::new(io::ErrorKind::InvalidData, message))
}
