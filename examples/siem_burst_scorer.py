"""Enterprise SIEM telemetry log burst anomaly scorer (auto-synthesized from type annotations)."""

# EVOLVE-BLOCK-START
def count_anomalous_windows(latencies_ms: list[int], threshold_sum: int) -> int:
    n = len(latencies_ms)
    if n < 16 or threshold_sum <= 0:
        return 0
    flagged = 0
    for i in range(n - 15):
        window_total = 0
        for j in range(i, i + 16):
            window_total += latencies_ms[j]
        if window_total >= threshold_sum:
            flagged += 1
    return flagged
# EVOLVE-BLOCK-END
