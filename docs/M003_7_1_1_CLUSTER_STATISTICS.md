# TRACEGUARD — M003.7.1.1 Cluster Uncertainty Estimation Report (S1)

**Implementation:** [`compute_cluster_bootstrap_uncertainty()`](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/remediation_v1_6_1.py)  
**Output Artifact:** [cluster_uncertainty_v1_6_1_1.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/cluster_uncertainty_v1_6_1_1.json)

---

## 1. Defect Removed: Rounded Fractional Binomial Wilson Intervals

M003.7.1 `_cluster_rate_summary()` computed `approx_num = round(sum(vals))` across fractional per-cluster scores $s_c \in [0, 1]$ and plugged `(approx_num, C)` into `compute_wilson_ci()`, mislabeling the output as a "conservative cluster Wilson CI".

That approach is statistically invalid because:
1. Per-cluster accuracy and recall proportions can be fractional (e.g., `1/3`, `0.5`, `2/3`), violating binomial $\{0, 1\}$ Bernoulli trial assumptions.
2. Rounding fractional sums toward whole integers distorts intervals upward or downward—for instance, `test_quarantined` `spec_pair` structural accuracy (`19.6667 / 20`) rounded `19.6667 -> 20`, producing `[0.8389, 1.0000]` despite an observed failure.
3. Binomial Wilson bounds are not guaranteed conservative over heterogeneous continuous cluster averages.

---

## 2. Replacement Methodology: Nonparametric Cluster Bootstrap

`compute_cluster_bootstrap_uncertainty()` strictly separates **descriptive summary metrics** from **inferential uncertainty**:

- **Descriptive (`descriptive`):** `cluster_count` ($C$), `total_eligible_items`, `total_hits`, `cluster_score_sum`, `fractional_clusters_count`, `equal_weighted_cluster_mean` ($\frac{1}{C} \sum s_c$), `cluster_pooled_ratio` ($\frac{\sum h_c}{\sum n_c}$), `min_cluster_score`, `max_cluster_score`, and `cluster_score_sd`.
- **Inferential (`inferential_cluster_bootstrap`):**
  - Resampling unit: entire independent cluster (`consumer_source_sha256`, `consumer_repo_id`, or `spec_pair`), preserving within-cluster correlation intact across every draw (`n_resamples = 2000`, `seed = 20261217`, Type-7 empirical percentile quantiles at `0.025` and `0.975`).
  - Explicit non-applicable & inconclusive states:
    - $C = 0 \rightarrow$ `UNDEFINED_ZERO_CLUSTERS` (`ci_low = ci_high = None`, `inconclusive = True`).
    - $C = 1 \rightarrow$ `INCONCLUSIVE_SINGLE_CLUSTER_C_EQ_1` (`ci_low = ci_high = None`, `inconclusive = True`).
    - $2 \le C < 30 \rightarrow$ `INCONCLUSIVE_SMALL_CLUSTER_COUNT_LT_30` (`inconclusive = True`; small-cluster coverage unreliable).
    - Zero empirical variance across all clusters ($C \ge 30$, e.g., 100% score `1.0`) $\rightarrow$ `DEGENERATE_ZERO_BETWEEN_CLUSTER_VARIANCE` (`inconclusive = True`; zero-width bootstrap interval is a boundary artifact, not proof of zero tail risk).
  - Never labeled a guaranteed conservative interval.

---

## 3. Observed Cluster Bootstrap Results (`v1.6.1.1`) vs Legacy Rounded Wilson (`v1.6.1`)

| Scope & Dimension | Metric | Clusters ($C$, Frac) | Equal-Wtd Mean | Pooled Ratio | Legacy Rounded Wilson (`v1.6.1`) | Cluster Bootstrap 95% CI (`v1.6.1.1`) | Status / Inconclusive |
|---|---|---|---|---|---|---|---|
| `all` / `consumer_source_sha256` | Structural Accuracy | 93 (0) | `0.9570` | `0.9574` | `0.8946–0.9831` | `0.9140–0.9892` | `CLUSTER_PERCENTILE_BOOTSTRAP_95` (`False`) |
| `all` / `consumer_source_sha256` | Brk-Only Impact Recall | 56 (0) | `0.8214` | `0.8246` | `0.7016–0.9000` | `0.7143–0.9107` | `CLUSTER_PERCENTILE_BOOTSTRAP_95` (`False`) |
| `all` / `consumer_source_sha256` | Evidence Precision | 93 (0) | `1.0000` | `1.0000` | `0.9603–1.0000` | `1.0000–1.0000` | `DEGENERATE_ZERO_BETWEEN_CLUSTER_VARIANCE` (`True`) |
| `all` / `spec_pair` | Structural Accuracy | 67 (1) | `0.9502` | `0.9574` | `0.8764–0.9847` | `0.8955–0.9950` | `CLUSTER_PERCENTILE_BOOTSTRAP_95` (`False`) |
| `all` / `spec_pair` | Brk-Only Impact Recall | 45 (2) | `0.8259` | `0.8246` | `0.6867–0.9071` | `0.7148–0.9259` | `CLUSTER_PERCENTILE_BOOTSTRAP_95` (`False`) |
| `all` / `spec_pair` | Evidence Precision | 67 (0) | `1.0000` | `1.0000` | `0.9458–1.0000` | `1.0000–1.0000` | `DEGENERATE_ZERO_BETWEEN_CLUSTER_VARIANCE` (`True`) |
| `test` / `consumer_source_sha256` | Structural Accuracy | 31 (0) | `0.9677` | `0.9688` | `0.8381–0.9943` | `0.9032–1.0000` | `CLUSTER_PERCENTILE_BOOTSTRAP_95` (`False`) |
| `test` / `consumer_source_sha256` | Brk-Only Impact Recall | 18 (0) | `0.8333` | `0.8421` | `0.6078–0.9416` | `0.6667–1.0000` | `INCONCLUSIVE_SMALL_CLUSTER_COUNT_LT_30` (`True`) |
| `test` / `consumer_source_sha256` | Evidence Precision | 31 (0) | `1.0000` | `1.0000` | `0.8897–1.0000` | `1.0000–1.0000` | `DEGENERATE_ZERO_BETWEEN_CLUSTER_VARIANCE` (`True`) |
| `test` / `spec_pair` | Structural Accuracy | 20 (1) | `0.9833` | `0.9688` | `0.8389–1.0000` | `0.9500–1.0000` | `INCONCLUSIVE_SMALL_CLUSTER_COUNT_LT_30` (`True`) |
| `test` / `spec_pair` | Brk-Only Impact Recall | 13 (1) | `0.8846` | `0.8421` | `0.6669–0.9863` | `0.6923–1.0000` | `INCONCLUSIVE_SMALL_CLUSTER_COUNT_LT_30` (`True`) |
| `test` / `spec_pair` | Evidence Precision | 20 (0) | `1.0000` | `1.0000` | `0.8389–1.0000` | `1.0000–1.0000` | `INCONCLUSIVE_SMALL_CLUSTER_COUNT_LT_30` (`True`) |

*(For `consumer_repo_id`, values match `consumer_source_sha256` identically because `imtaqin/cfmobile` is the sole duplicate consumer-repo and source-blob cluster.)*
