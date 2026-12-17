// SPDX-License-Identifier: GPL-2.0-only
use super::*;

#[test]
fn stream_queries_require_exactly_two_fields() {
    assert_eq!(split(" m\t task ").unwrap(), ("m", "task"));
    for line in ["", "m", "m task extra"] {
        assert!(split(line).is_err());
    }
}

#[test]
fn statistics_use_sample_deviation_and_handle_empty_sets() {
    let mut stats = Stats::default();
    assert_eq!(stats.snapshot()["requests"]["stdev"], 0.0);
    stats.record(2.0);
    assert_eq!(stats.snapshot()["requests"]["stdev"], 0.0);
    stats.record(4.0);
    stats.record(6.0);
    assert_eq!(
        stats.snapshot()["requests"],
        json!({"num":3,"total_time":12.0,"average":4.0,"max_time":6.0,"stdev":2.0})
    );
}
