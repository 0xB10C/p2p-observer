//! Asks the observer what the event stream cannot say: how many sessions are
//! open right now, what the address book holds, where the header tree is.
//!
//! An event is something that happened; none of these is. A consumer that
//! counts handshakes and results could add up to the open sessions, but only
//! by remembering every connection from its handshake to its result and
//! guessing at the ones that were open when it started -- the state this tool
//! does not keep. The observer already has the numbers, so they are fetched
//! over its RPC and exported as they come: a handful of gauges per network,
//! and still nothing per connection here.
//!
//! A gauge that cannot be refreshed is removed rather than left standing. The
//! last answer of an observer that has stopped answering is not its state,
//! and a dashboard showing it would say all is well for exactly as long as
//! it is not.

use std::time::Duration;

use common::serde_json::Value;
use common::{async_nats, tokio, tracing};

use crate::{Metrics, TARGET};

/// How long one RPC may take. The observer answers from memory, so anything
/// near this is an observer that is not going to answer.
pub const RPC_TIMEOUT: Duration = Duration::from_secs(5);

pub const ADDRESSES_INFO: &str = "addresses.info";
pub const HEADERTREE_TIPS: &str = "headertree.tips";

/// The classes of `addresses.info`, which partition the address book.
const CLASSES: [&str; 4] = ["unknown", "good", "was_good", "bad"];

/// A field of a reply as a gauge value.
fn count(reply: &Value, field: &str) -> Result<i64, String> {
    reply
        .get(field)
        .and_then(Value::as_i64)
        .ok_or_else(|| format!("no count `{field}` in the reply"))
}

/// Parses a reply, turning the RPC's own `{"error": ...}` into an error.
fn parse(reply: &[u8]) -> Result<Value, String> {
    let value: Value =
        common::serde_json::from_slice(reply).map_err(|e| format!("not JSON: {e}"))?;
    match value.get("error") {
        Some(error) => Err(format!("the observer answered with an error: {error}")),
        None => Ok(value),
    }
}

/// Sets the gauges an `addresses.info` reply fills. Nothing is set unless the
/// whole reply reads, so the gauges never mix two answers.
pub fn apply_addresses_info(network: &str, reply: &[u8], metrics: &Metrics) -> Result<(), String> {
    let reply = parse(reply)?;
    let connected = count(&reply, "connected")?;
    let dialing = count(&reply, "dialing")?;
    let mut classes = [0; CLASSES.len()];
    for (value, class) in classes.iter_mut().zip(CLASSES) {
        *value = count(&reply, class)?;
    }

    metrics
        .observer_open_connections
        .with_label_values(&[network])
        .set(connected);
    metrics
        .observer_dialing_attempts
        .with_label_values(&[network])
        .set(dialing);
    for (value, class) in classes.into_iter().zip(CLASSES) {
        metrics
            .observer_addresses
            .with_label_values(&[network, class])
            .set(value);
    }
    Ok(())
}

/// Sets the gauges a `headertree.tips` reply fills: the height of the active
/// tip and how many tips there are.
pub fn apply_chain_tips(network: &str, reply: &[u8], metrics: &Metrics) -> Result<(), String> {
    let reply = parse(reply)?;
    let tips = reply.as_array().ok_or("the reply is not a list of tips")?;
    let active = tips
        .iter()
        .find(|tip| tip.get("status").and_then(Value::as_str) == Some("active"))
        .ok_or("no active tip in the reply")?;
    let height = count(active, "height")?;

    metrics
        .observer_header_tip_height
        .with_label_values(&[network])
        .set(height);
    metrics
        .observer_chain_tips
        .with_label_values(&[network])
        .set(tips.len() as i64);
    Ok(())
}

/// Removes what `method` fills for `network`, after a poll that did not
/// yield an answer. A series that was never set is not there to remove,
/// which is fine.
pub fn clear(network: &str, method: &str, metrics: &Metrics) {
    match method {
        ADDRESSES_INFO => {
            let _ = metrics
                .observer_open_connections
                .remove_label_values(&[network]);
            let _ = metrics
                .observer_dialing_attempts
                .remove_label_values(&[network]);
            for class in CLASSES {
                let _ = metrics
                    .observer_addresses
                    .remove_label_values(&[network, class]);
            }
        }
        HEADERTREE_TIPS => {
            let _ = metrics
                .observer_header_tip_height
                .remove_label_values(&[network]);
            let _ = metrics.observer_chain_tips.remove_label_values(&[network]);
        }
        _ => {}
    }
}

/// One request to the observer of `network`, and what became of it as the
/// `result` label: `ok`, `timeout` or `error`.
async fn poll_method(
    nats: &async_nats::Client,
    network: &str,
    method: &'static str,
    timeout: Duration,
    metrics: &Metrics,
) {
    let subject = format!("p2p-observer.{network}.rpc.{method}");
    let outcome = match tokio::time::timeout(timeout, nats.request(subject, "".into())).await {
        Err(_) => Err(("timeout", format!("no answer within {timeout:?}"))),
        Ok(Err(e)) => Err(("error", e.to_string())),
        Ok(Ok(reply)) => match method {
            ADDRESSES_INFO => apply_addresses_info(network, &reply.payload, metrics),
            _ => apply_chain_tips(network, &reply.payload, metrics),
        }
        .map_err(|e| ("error", e)),
    };
    let result = match outcome {
        Ok(()) => "ok",
        Err((result, error)) => {
            tracing::warn!(target: TARGET, network, method, error, "polling the observer failed");
            clear(network, method, metrics);
            result
        }
    };
    metrics
        .observer_rpc_polls_total
        .with_label_values(&[network, method, result])
        .inc();
}

/// Refreshes every polled gauge of one network.
pub async fn poll(nats: async_nats::Client, network: String, timeout: Duration, metrics: Metrics) {
    poll_method(&nats, &network, ADDRESSES_INFO, timeout, &metrics).await;
    poll_method(&nats, &network, HEADERTREE_TIPS, timeout, &metrics).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    const INFO: &[u8] =
        br#"{"bad":19,"connected":8,"dialing":3,"good":42,"total":2622,"unknown":2556,"was_good":5}"#;
    const TIPS: &[u8] = br#"[
        {"branch_len":0,"hash":"00aa","height":225381,"status":"active"},
        {"branch_len":2,"hash":"00bb","height":225390,"status":"headers-only"},
        {"branch_len":1,"hash":"00cc","height":225100,"status":"headers-only"}
    ]"#;

    /// Every polled series of a network that is currently exported.
    fn exported(metrics: &Metrics) -> Vec<String> {
        let mut out = Vec::new();
        for family in metrics.registry.gather() {
            let name = family.name().to_owned();
            if !name.starts_with("p2pobserver_observer_") || name.ends_with("_total") {
                continue;
            }
            if name.contains("dropped") {
                continue;
            }
            for metric in family.get_metric() {
                let labels: Vec<String> = metric
                    .get_label()
                    .iter()
                    .map(|l| format!("{}={}", l.name(), l.value()))
                    .collect();
                out.push(format!(
                    "{name}{{{}}} {}",
                    labels.join(","),
                    metric.get_gauge().get_value()
                ));
            }
        }
        out.sort();
        out
    }

    #[test]
    fn test_addresses_info_fills_connections_and_classes() {
        let metrics = Metrics::new().unwrap();
        apply_addresses_info("signet", INFO, &metrics).unwrap();
        assert_eq!(
            exported(&metrics),
            [
                "p2pobserver_observer_addresses{class=bad,network=signet} 19",
                "p2pobserver_observer_addresses{class=good,network=signet} 42",
                "p2pobserver_observer_addresses{class=unknown,network=signet} 2556",
                "p2pobserver_observer_addresses{class=was_good,network=signet} 5",
                "p2pobserver_observer_dialing_attempts{network=signet} 3",
                "p2pobserver_observer_open_connections{network=signet} 8",
            ]
        );
    }

    /// The active tip is the height, wherever it sits in the list and
    /// whatever the other tips claim: a longer headers-only branch is not
    /// where the tree is.
    #[test]
    fn test_chain_tips_reads_the_active_tip() {
        let metrics = Metrics::new().unwrap();
        apply_chain_tips("signet", TIPS, &metrics).unwrap();
        assert_eq!(
            exported(&metrics),
            [
                "p2pobserver_observer_chain_tips{network=signet} 3",
                "p2pobserver_observer_header_tip_height{network=signet} 225381",
            ]
        );

        let reordered = br#"[
            {"height":9,"status":"headers-only"},
            {"height":7,"status":"active"}
        ]"#;
        apply_chain_tips("signet", reordered, &metrics).unwrap();
        assert_eq!(
            metrics
                .observer_header_tip_height
                .with_label_values(&["signet"])
                .get(),
            7
        );
    }

    /// A reply that does not read sets nothing: half an answer on top of the
    /// previous one would be a state the observer was never in.
    #[test]
    fn test_a_reply_that_does_not_read_sets_nothing() {
        let metrics = Metrics::new().unwrap();
        for reply in [
            &br#"{"error":"address manager unavailable"}"#[..],
            br#"{"connected":8,"dialing":3,"good":42,"unknown":1,"was_good":5}"#,
            br#"{"connected":"8","dialing":3,"good":42,"unknown":1,"was_good":5,"bad":0}"#,
            b"not json",
            b"",
        ] {
            assert!(apply_addresses_info("signet", reply, &metrics).is_err());
        }
        for reply in [
            &br#"{"error":"unknown method: headertree.tips"}"#[..],
            br#"[]"#,
            br#"[{"height":9,"status":"headers-only"}]"#,
            br#"[{"status":"active"}]"#,
            br#"{"height":9,"status":"active"}"#,
        ] {
            assert!(apply_chain_tips("signet", reply, &metrics).is_err());
        }
        assert_eq!(exported(&metrics), [] as [&str; 0]);
    }

    /// Clearing one method's gauges for one network leaves the other method
    /// and the other network alone.
    #[test]
    fn test_clear_removes_only_what_the_method_fills() {
        let metrics = Metrics::new().unwrap();
        for network in ["signet", "mainnet"] {
            apply_addresses_info(network, INFO, &metrics).unwrap();
            apply_chain_tips(network, TIPS, &metrics).unwrap();
        }
        clear("signet", ADDRESSES_INFO, &metrics);
        let left = exported(&metrics);
        assert_eq!(left.len(), 6 + 2 + 2, "{left:#?}");
        assert!(
            left.iter()
                .filter(|s| s.contains("network=signet"))
                .all(|s| s.contains("chain_tips") || s.contains("header_tip_height")),
            "{left:#?}"
        );

        clear("signet", HEADERTREE_TIPS, &metrics);
        // Clearing what is already gone is not an error.
        clear("signet", HEADERTREE_TIPS, &metrics);
        let left = exported(&metrics);
        assert_eq!(left.len(), 6 + 2, "{left:#?}");
        assert!(left.iter().all(|s| s.contains("network=mainnet")));
    }
}
