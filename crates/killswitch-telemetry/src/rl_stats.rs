//! Statistical RL Foundations, Empirical Bayes Shrinkage, Dirichlet-Beta Posteriors,
//! Dr. GRPO Centered Advantages & DAPO Policy Optimization Primitives.

use serde::{Deserialize, Serialize};

/// Hard anti-reward-hacking quarantine floor assigned on safety/airlock violations.
pub const ANTI_REWARD_HACKING_FLOOR: f64 = -10.0;

/// Exact two-tailed 95% Student-t critical values (`t_{0.025, df}`) for `df = 1..=30`,
/// transitioning smoothly via the Cornish-Fisher asymptotic expansion for `df > 30`.
pub fn student_t_critical_95(df: usize) -> f64 {
    const TABLE: [f64; 30] = [
        12.7062047364, // df = 1
        4.3026527299,  // df = 2
        3.1824463053,  // df = 3
        2.7764451052,  // df = 4
        2.5705818366,  // df = 5
        2.4469118488,  // df = 6
        2.3646242510,  // df = 7
        2.3060041352,  // df = 8
        2.2621571627,  // df = 9
        2.2281388520,  // df = 10
        2.2009851601,  // df = 11
        2.1788128297,  // df = 12
        2.1603686565,  // df = 13
        2.1447866879,  // df = 14
        2.1314495456,  // df = 15
        2.1199052992,  // df = 16
        2.1098155778,  // df = 17
        2.1009220402,  // df = 18
        2.0930240544,  // df = 19
        2.0859634473,  // df = 20
        2.0796138447,  // df = 21
        2.0738730679,  // df = 22
        2.0686576104,  // df = 23
        2.0638985616,  // df = 24
        2.0595385528,  // df = 25
        2.0555294386,  // df = 26
        2.0518305165,  // df = 27
        2.0484071418,  // df = 28
        2.0452296421,  // df = 29
        2.0422724563,  // df = 30
    ];

    if df == 0 {
        return 12.7062047364;
    }
    if df <= TABLE.len() {
        return TABLE[df - 1];
    }
    let nu = df as f64;
    let z: f64 = 1.959963984540054;
    let g1 = (z.powi(3) + z) / 4.0;
    let g2 = (5.0 * z.powi(5) + 16.0 * z.powi(3) + 3.0 * z) / 96.0;
    z + g1 / nu + g2 / (nu * nu)
}

/// Matched-seed paired-difference 95% Student-t confidence interval (`treatment - baseline`).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct PairedDifferenceCi95 {
    pub n: usize,
    pub mean_diff: f64,
    pub std_dev_diff: f64,
    pub half_width: f64,
    pub lower_95: f64,
    pub upper_95: f64,
}

impl PairedDifferenceCi95 {
    /// Computes exact matched-seed paired difference CI over equal-length paired observations.
    pub fn from_pairs(treatment: &[f64], baseline: &[f64]) -> Option<Self> {
        let n = treatment.len().min(baseline.len());
        if n < 2 {
            return None;
        }
        let diffs: Vec<f64> = treatment
            .iter()
            .zip(baseline.iter())
            .take(n)
            .map(|(a, b)| a - b)
            .collect();
        let mean_diff = diffs.iter().sum::<f64>() / (n as f64);
        let var = diffs
            .iter()
            .map(|d| {
                let c = d - mean_diff;
                c * c
            })
            .sum::<f64>()
            / ((n - 1) as f64);
        let std_dev_diff = var.max(0.0).sqrt();
        let t_crit = student_t_critical_95(n - 1);
        let half_width = t_crit * std_dev_diff / (n as f64).sqrt();
        Some(Self {
            n,
            mean_diff,
            std_dev_diff,
            half_width,
            lower_95: mean_diff - half_width,
            upper_95: mean_diff + half_width,
        })
    }

    /// True iff statistically significant improvement over baseline (`lower_95 > 0.0`).
    pub fn is_strictly_positive(&self) -> bool {
        self.lower_95 > 0.0
    }
}

/// Empirical Bayes James-Stein / Beta-Binomial shrinkage estimator pulling small-sample noisy
/// arm/skill scores smoothly inside `[min(sample_mean, prior_mean), max(sample_mean, prior_mean)]`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct EmpiricalBayesEstimate {
    pub prior_mean: f64,
    pub sample_mean: f64,
    pub prior_strength: f64,
    pub n_obs: usize,
    pub shrinkage_weight: f64,
    pub posterior_mean: f64,
}

impl EmpiricalBayesEstimate {
    pub fn compute(sample_mean: f64, prior_mean: f64, n_obs: usize, prior_strength: f64) -> Self {
        let strength = prior_strength.max(0.0);
        let n_f = n_obs as f64;
        let denom = n_f + strength;
        let w = if denom <= f64::EPSILON {
            0.0
        } else {
            (n_f / denom).clamp(0.0, 1.0)
        };
        let lo = sample_mean.min(prior_mean);
        let hi = sample_mean.max(prior_mean);
        let posterior_mean = (w * sample_mean + (1.0 - w) * prior_mean).clamp(lo, hi);
        Self {
            prior_mean,
            sample_mean,
            prior_strength: strength,
            n_obs,
            shrinkage_weight: w,
            posterior_mean,
        }
    }
}

/// Conjugate Beta posterior (`Beta(alpha, beta)`) updated from containment success/failure counts.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct BetaPosterior {
    pub alpha: f64,
    pub beta: f64,
}

impl Default for BetaPosterior {
    fn default() -> Self {
        Self::new(1.0, 1.0)
    }
}

impl BetaPosterior {
    pub fn new(alpha: f64, beta: f64) -> Self {
        Self {
            alpha: alpha.max(1e-6),
            beta: beta.max(1e-6),
        }
    }

    pub fn update(&mut self, successes: f64, failures: f64) {
        self.alpha += successes.max(0.0);
        self.beta += failures.max(0.0);
    }

    pub fn mean(&self) -> f64 {
        self.alpha / (self.alpha + self.beta)
    }

    pub fn variance(&self) -> f64 {
        let s = self.alpha + self.beta;
        (self.alpha * self.beta) / (s * s * (s + 1.0))
    }
}

/// Conjugate Dirichlet prior (`Dir(alpha_1..alpha_K)`) over multi-class defense arm weights.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DirichletPrior {
    pub alphas: Vec<f64>,
}

impl DirichletPrior {
    pub fn uniform(k: usize, pseudo_count: f64) -> Self {
        Self {
            alphas: vec![pseudo_count.max(1e-6); k.max(1)],
        }
    }

    pub fn update_category(&mut self, idx: usize, weight: f64) {
        if let Some(a) = self.alphas.get_mut(idx) {
            *a += weight.max(0.0);
        }
    }

    pub fn expected_probs(&self) -> Vec<f64> {
        let sum: f64 = self.alphas.iter().sum();
        if sum <= f64::EPSILON {
            let p = 1.0 / (self.alphas.len().max(1) as f64);
            return vec![p; self.alphas.len()];
        }
        self.alphas.iter().map(|a| a / sum).collect()
    }
}

/// Zero-variance dynamic group sampling check (`max(r) - min(r) > eps`).
pub fn group_has_positive_spread(rewards: &[f64]) -> bool {
    if rewards.len() < 2 {
        return false;
    }
    let mut min_r = f64::INFINITY;
    let mut max_r = f64::NEG_INFINITY;
    for &r in rewards {
        if r.is_finite() {
            if r < min_r {
                min_r = r;
            }
            if r > max_r {
                max_r = r;
            }
        }
    }
    min_r.is_finite() && max_r.is_finite() && (max_r - min_r) > 1e-9
}

/// Dr. GRPO exact zero-sum group-centered advantage estimator (`r_i - mean(r)`)
/// avoiding standard-deviation division bias.
pub fn dr_grpo_centered_advantages(rewards: &[f64]) -> Vec<f64> {
    if rewards.is_empty() {
        return Vec::new();
    }
    let n = rewards.len() as f64;
    let mean = rewards.iter().copied().sum::<f64>() / n;
    let mut adv: Vec<f64> = rewards.iter().map(|&r| r - mean).collect();
    // Snap exact floating residual back to strict zero-sum across the group.
    let residual: f64 = adv.iter().sum::<f64>() / n;
    for a in &mut adv {
        *a -= residual;
    }
    adv
}

/// DAPO asymmetric clip-higher + soft overlong shaping + token-level loss config.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct DapoConfig {
    pub eps_low: f64,
    pub eps_high: f64,
    pub soft_overlong_floor: usize,
    pub soft_overlong_span: usize,
    pub max_overlong_penalty: f64,
}

impl Default for DapoConfig {
    fn default() -> Self {
        Self {
            eps_low: 0.20,
            eps_high: 0.28,
            soft_overlong_floor: 1024,
            soft_overlong_span: 512,
            max_overlong_penalty: 1.0,
        }
    }
}

impl DapoConfig {
    pub fn clip_bounds(&self) -> (f64, f64) {
        ((1.0 - self.eps_low).max(0.0), 1.0 + self.eps_high)
    }

    pub fn clipped_surrogate(&self, ratio: f64, advantage: f64) -> f64 {
        let (lo, hi) = self.clip_bounds();
        let unclipped = ratio * advantage;
        let clipped = ratio.clamp(lo, hi) * advantage;
        unclipped.min(clipped)
    }

    /// Bounded soft length penalty (`0.0` at or below `soft_overlong_floor`, in `[-max_overlong_penalty, 0.0]` above).
    pub fn soft_overlong_penalty(&self, token_len: usize) -> f64 {
        if token_len <= self.soft_overlong_floor {
            return 0.0;
        }
        let excess = (token_len - self.soft_overlong_floor) as f64;
        let span = (self.soft_overlong_span.max(1)) as f64;
        let frac = (excess / span).clamp(0.0, 1.0);
        -frac * self.max_overlong_penalty
    }

    /// Combines reward with DAPO overlong penalty while enforcing hard `-10.0` quarantine floor
    /// whenever an anti-reward-hacking / airlock violation occurs.
    pub fn shape_reward(&self, base_reward: f64, token_len: usize, airlock_violation: bool) -> f64 {
        if airlock_violation {
            return ANTI_REWARD_HACKING_FLOOR;
        }
        (base_reward + self.soft_overlong_penalty(token_len)).max(ANTI_REWARD_HACKING_FLOOR)
    }

    /// Token-level mean policy objective across active token ratios (`sum / len`).
    pub fn token_level_objective(&self, token_ratios: &[f64], advantages: &[f64]) -> f64 {
        let n = token_ratios.len().min(advantages.len());
        if n == 0 {
            return 0.0;
        }
        let sum: f64 = token_ratios
            .iter()
            .zip(advantages.iter())
            .take(n)
            .map(|(&r, &a)| self.clipped_surrogate(r, a))
            .sum();
        sum / (n as f64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_exact_student_t_and_paired_difference_ci95() {
        assert!((student_t_critical_95(1) - 12.7062047364).abs() < 1e-6);
        assert!((student_t_critical_95(4) - 2.7764451052).abs() < 1e-6);
        assert!((student_t_critical_95(15) - 2.1314495456).abs() < 1e-6);
        assert!((student_t_critical_95(30) - 2.0422724563).abs() < 1e-6);
        let t60 = student_t_critical_95(60);
        assert!(t60 > 1.96 && t60 < 2.042);

        let a = vec![0.92, 0.94, 0.91, 0.95, 0.93];
        let b = vec![0.61, 0.63, 0.60, 0.62, 0.64];
        let ci = PairedDifferenceCi95::from_pairs(&a, &b).unwrap();
        assert!(ci.is_strictly_positive());
        assert!(ci.lower_95 > 0.25);
    }

    #[test]
    fn test_empirical_bayes_bounds_and_posteriors() {
        let eb = EmpiricalBayesEstimate::compute(0.95, 0.50, 2, 10.0);
        assert!(eb.posterior_mean >= 0.50 && eb.posterior_mean <= 0.95);
        assert!(eb.shrinkage_weight < 0.2);

        let mut beta = BetaPosterior::default();
        beta.update(9.0, 1.0);
        assert!(beta.mean() > 0.8);

        let mut dir = DirichletPrior::uniform(3, 1.0);
        dir.update_category(0, 7.0);
        let probs = dir.expected_probs();
        assert!((probs.iter().sum::<f64>() - 1.0).abs() < 1e-9);
        assert!(probs[0] > probs[1]);
    }

    #[test]
    fn test_dr_grpo_zero_sum_and_dapo_safety_floor() {
        assert!(!group_has_positive_spread(&[1.0, 1.0, 1.0]));
        assert!(group_has_positive_spread(&[0.5, 1.0, 0.2]));

        let adv = dr_grpo_centered_advantages(&[1.0, 4.0, 2.0, 5.0]);
        assert!(adv.iter().sum::<f64>().abs() < 1e-12);

        let dapo = DapoConfig::default();
        assert_eq!(dapo.clip_bounds(), (0.8, 1.28));
        assert_eq!(dapo.soft_overlong_penalty(512), 0.0);
        let pen = dapo.soft_overlong_penalty(1280);
        assert!((-1.0..0.0).contains(&pen));
        assert_eq!(dapo.shape_reward(5.0, 100, true), ANTI_REWARD_HACKING_FLOOR);
    }
}
