//! Best-effort Prometheus queries for per-node physical memory usage (RSS) and
//! Linux PSI memory pressure used by the direct warm-pool reconciler (#8073).

use std::collections::BTreeMap;
use std::time::Duration;

use serde::Deserialize;

use crate::runtime::kubernetes::warm_pools::HostMemorySample;

const PROMETHEUS_TIMEOUT: Duration = Duration::from_secs(2);

const USED_MEMORY_QUERY: &str = "(node_memory_MemTotal_bytes - node_memory_MemAvailable_bytes) * on (instance) group_left (nodename) node_uname_info";
const PSI_SOME_PERCENT_QUERY: &str = "rate(node_pressure_memory_waiting_seconds_total[1m]) * 100 * on (instance) group_left (nodename) node_uname_info";
const PSI_FULL_PERCENT_QUERY: &str = "rate(node_pressure_memory_stalled_seconds_total[1m]) * 100 * on (instance) group_left (nodename) node_uname_info";

#[derive(Deserialize)]
struct QueryResponse {
    status: String,
    data: Option<QueryData>,
}

#[derive(Deserialize)]
struct QueryData {
    result: Vec<VectorSample>,
}

#[derive(Deserialize)]
struct VectorSample {
    metric: BTreeMap<String, String>,
    value: (f64, String),
}

/// Fetch per-node physical memory usage (`MemTotal - MemAvailable`) and Linux
/// PSI memory stall percentages from Prometheus.
///
/// Best-effort: returns an empty map when `prometheus_url` is empty or when
/// Prometheus is temporarily unreachable, so reconciliation never stalls;
/// Kubernetes `MemoryPressure=True` node conditions remain enforced regardless.
pub(crate) async fn fetch_host_memory_samples(
    prometheus_url: &str,
) -> BTreeMap<String, HostMemorySample> {
    let base = prometheus_url.trim().trim_end_matches('/');
    if base.is_empty() {
        return BTreeMap::new();
    }
    let Ok(client) = reqwest::Client::builder()
        .timeout(PROMETHEUS_TIMEOUT)
        .build()
    else {
        return BTreeMap::new();
    };
    let (used, psi_some, psi_full) = tokio::join!(
        query_by_nodename(&client, base, USED_MEMORY_QUERY),
        query_by_nodename(&client, base, PSI_SOME_PERCENT_QUERY),
        query_by_nodename(&client, base, PSI_FULL_PERCENT_QUERY),
    );
    let mut samples: BTreeMap<String, HostMemorySample> = BTreeMap::new();
    for (node, bytes) in used {
        if bytes.is_finite() && bytes >= 0.0 {
            #[allow(clippy::cast_possible_truncation)]
            let used_bytes = bytes.round() as i128;
            samples.entry(node).or_default().used_bytes = used_bytes;
        }
    }
    for (node, pct) in psi_some {
        samples.entry(node).or_default().psi_some_avg10 = Some(pct);
    }
    for (node, pct) in psi_full {
        samples.entry(node).or_default().psi_full_avg10 = Some(pct);
    }
    samples
}

async fn query_by_nodename(
    client: &reqwest::Client,
    base_url: &str,
    query: &str,
) -> BTreeMap<String, f64> {
    let endpoint = format!("{base_url}/api/v1/query");
    let response = match client
        .get(&endpoint)
        .query(&[("query", query)])
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => resp,
        Ok(resp) => {
            tracing::debug!(
                status = %resp.status(),
                "direct warm pool: host memory telemetry query returned non-success status"
            );
            return BTreeMap::new();
        }
        Err(error) => {
            tracing::debug!(
                error = %error,
                "direct warm pool: host memory telemetry query failed"
            );
            return BTreeMap::new();
        }
    };
    let Ok(body) = response.json::<QueryResponse>().await else {
        return BTreeMap::new();
    };
    if body.status != "success" {
        return BTreeMap::new();
    }
    let Some(data) = body.data else {
        return BTreeMap::new();
    };
    parse_nodename_samples(data.result)
}

fn parse_nodename_samples(results: Vec<VectorSample>) -> BTreeMap<String, f64> {
    let mut out = BTreeMap::new();
    for sample in results {
        let Some(node) = sample
            .metric
            .get("nodename")
            .or_else(|| sample.metric.get("node"))
            .filter(|name| !name.is_empty())
        else {
            continue;
        };
        if let Ok(value) = sample.value.1.parse::<f64>() {
            out.insert(node.clone(), value);
        }
    }
    out
}
