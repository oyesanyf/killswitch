//! Clean-Room Harness² Dual-Budget Ledger (`R = 4k` Rollouts, `P = 3k` Proposer Steps).
//!
//! Enforces atomic check-before-dispatch reservations with RAII rollback guards
//! across parallel (`agg`) and sequential (`seq`) exploration schedules, bounding
//! rollout executions, proposer invocations, wall-clock budget, tokens, and micro-USD cost.

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::Instant;

/// Lifecycle state for an isolated Harness² execution or stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskStatus {
    Pending,
    Running,
    Succeeded,
    BudgetExhausted,
    Failed,
}

/// Reason a budget reservation failed closed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BudgetExhaustedReason {
    RolloutsExhausted {
        used: u32,
        reserved: u32,
        limit: u32,
    },
    ProposerStepsExhausted {
        used: u32,
        reserved: u32,
        limit: u32,
    },
    WallClockExhausted {
        elapsed_ms: u64,
        limit_ms: u64,
    },
    TokensExhausted {
        used: u64,
        limit: u64,
    },
    CostExhausted {
        used_micro_usd: u64,
        limit_micro_usd: u64,
    },
}

impl std::fmt::Display for BudgetExhaustedReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RolloutsExhausted {
                used,
                reserved,
                limit,
            } => {
                write!(
                    f,
                    "rollout_budget_exhausted ({}+{} >= {})",
                    used, reserved, limit
                )
            }
            Self::ProposerStepsExhausted {
                used,
                reserved,
                limit,
            } => {
                write!(
                    f,
                    "proposer_budget_exhausted ({}+{} >= {})",
                    used, reserved, limit
                )
            }
            Self::WallClockExhausted {
                elapsed_ms,
                limit_ms,
            } => {
                write!(
                    f,
                    "wall_clock_exhausted ({}ms >= {}ms)",
                    elapsed_ms, limit_ms
                )
            }
            Self::TokensExhausted { used, limit } => {
                write!(f, "token_budget_exhausted ({} >= {})", used, limit)
            }
            Self::CostExhausted {
                used_micro_usd,
                limit_micro_usd,
            } => write!(
                f,
                "cost_budget_exhausted ({}uUSD >= {}uUSD)",
                used_micro_usd, limit_micro_usd
            ),
        }
    }
}

/// Configurable Harness² budget envelope (`R = 4*k`, `P = 3*k`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarnessBudgetSpec {
    pub k: u32,
    pub rollout_limit: u32,
    pub proposer_limit: u32,
    pub max_wall_ms: u64,
    pub max_stage_generation_ms: u64,
    pub max_tokens: u64,
    pub max_cost_micro_usd: u64,
}

impl HarnessBudgetSpec {
    /// Canonical Harness² scaling: `R = 4*k` rollouts, `P = 3*k` proposer steps.
    pub fn for_k(k: u32) -> Self {
        let k_clamped = k.max(1);
        Self {
            k: k_clamped,
            rollout_limit: 4 * k_clamped,
            proposer_limit: 3 * k_clamped,
            max_wall_ms: 120_000,
            max_stage_generation_ms: 25_000,
            max_tokens: 128_000,
            max_cost_micro_usd: 500_000,
        }
    }
}

/// Immutable snapshot of current ledger utilization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetSnapshot {
    pub k: u32,
    pub rollouts_used: u32,
    pub rollouts_reserved: u32,
    pub rollout_limit: u32,
    pub proposers_used: u32,
    pub proposers_reserved: u32,
    pub proposer_limit: u32,
    pub tokens_used: u64,
    pub max_tokens: u64,
    pub cost_micro_usd: u64,
    pub max_cost_micro_usd: u64,
    pub elapsed_ms: u64,
    pub max_wall_ms: u64,
    pub status: TaskStatus,
    pub exhausted_reason: Option<String>,
}

#[derive(Debug)]
struct LedgerInner {
    spec: HarnessBudgetSpec,
    started_at: Instant,
    rollouts_used: u32,
    rollouts_reserved: u32,
    proposers_used: u32,
    proposers_reserved: u32,
    tokens_used: u64,
    tokens_reserved: u64,
    cost_micro_usd: u64,
    cost_reserved: u64,
    status: TaskStatus,
    exhausted_reason: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReservationKind {
    Rollout,
    ProposerStep,
}

/// RAII reservation handle rolling back un-committed reservations automatically on Drop.
pub struct BudgetReservationGuard {
    inner: Arc<Mutex<LedgerInner>>,
    kind: ReservationKind,
    reserved_tokens: u64,
    reserved_cost: u64,
    committed: bool,
}

impl BudgetReservationGuard {
    /// Converts a reservation into permanently accounted usage.
    pub fn commit(mut self, actual_tokens: u64, actual_cost_micro_usd: u64) {
        let mut st = self.inner.lock();
        match self.kind {
            ReservationKind::Rollout => {
                st.rollouts_reserved = st.rollouts_reserved.saturating_sub(1);
                st.rollouts_used = st.rollouts_used.saturating_add(1);
            }
            ReservationKind::ProposerStep => {
                st.proposers_reserved = st.proposers_reserved.saturating_sub(1);
                st.proposers_used = st.proposers_used.saturating_add(1);
            }
        }
        st.tokens_reserved = st.tokens_reserved.saturating_sub(self.reserved_tokens);
        st.cost_reserved = st.cost_reserved.saturating_sub(self.reserved_cost);
        st.tokens_used = st.tokens_used.saturating_add(actual_tokens);
        st.cost_micro_usd = st.cost_micro_usd.saturating_add(actual_cost_micro_usd);
        self.committed = true;
    }

    /// Releases the reservation immediately without consuming a rollout or proposer slot.
    pub fn cancel(self) {
        drop(self);
    }
}

impl Drop for BudgetReservationGuard {
    fn drop(&mut self) {
        if !self.committed {
            let mut st = self.inner.lock();
            match self.kind {
                ReservationKind::Rollout => {
                    st.rollouts_reserved = st.rollouts_reserved.saturating_sub(1);
                }
                ReservationKind::ProposerStep => {
                    st.proposers_reserved = st.proposers_reserved.saturating_sub(1);
                }
            }
            st.tokens_reserved = st.tokens_reserved.saturating_sub(self.reserved_tokens);
            st.cost_reserved = st.cost_reserved.saturating_sub(self.reserved_cost);
        }
    }
}

/// Thread-safe Harness² budget controller shared across `agg` and `seq` execution stages.
#[derive(Clone)]
pub struct HarnessBudgetLedger {
    inner: Arc<Mutex<LedgerInner>>,
}

impl HarnessBudgetLedger {
    pub fn new(spec: HarnessBudgetSpec) -> Self {
        Self {
            inner: Arc::new(Mutex::new(LedgerInner {
                spec,
                started_at: Instant::now(),
                rollouts_used: 0,
                rollouts_reserved: 0,
                proposers_used: 0,
                proposers_reserved: 0,
                tokens_used: 0,
                tokens_reserved: 0,
                cost_micro_usd: 0,
                cost_reserved: 0,
                status: TaskStatus::Running,
                exhausted_reason: None,
            })),
        }
    }

    pub fn spec(&self) -> HarnessBudgetSpec {
        self.inner.lock().spec
    }

    pub fn remaining_wall_ms(&self) -> u64 {
        let st = self.inner.lock();
        let elapsed = st.started_at.elapsed().as_millis() as u64;
        st.spec.max_wall_ms.saturating_sub(elapsed)
    }

    /// Computes bounded generation timeout (`min(max_stage_generation_ms, remaining_wall_ms)`).
    pub fn clamped_stage_timeout_ms(&self) -> u64 {
        let st = self.inner.lock();
        let elapsed = st.started_at.elapsed().as_millis() as u64;
        let rem = st.spec.max_wall_ms.saturating_sub(elapsed);
        st.spec.max_stage_generation_ms.min(rem)
    }

    fn check_global_limits_locked(
        st: &mut LedgerInner,
        add_tokens: u64,
        add_cost: u64,
    ) -> Result<(), BudgetExhaustedReason> {
        let elapsed = st.started_at.elapsed().as_millis() as u64;
        if elapsed >= st.spec.max_wall_ms {
            let reason = BudgetExhaustedReason::WallClockExhausted {
                elapsed_ms: elapsed,
                limit_ms: st.spec.max_wall_ms,
            };
            st.status = TaskStatus::BudgetExhausted;
            st.exhausted_reason = Some(reason.to_string());
            return Err(reason);
        }
        if st.tokens_used + st.tokens_reserved + add_tokens > st.spec.max_tokens {
            let reason = BudgetExhaustedReason::TokensExhausted {
                used: st.tokens_used + st.tokens_reserved,
                limit: st.spec.max_tokens,
            };
            st.status = TaskStatus::BudgetExhausted;
            st.exhausted_reason = Some(reason.to_string());
            return Err(reason);
        }
        if st.cost_micro_usd + st.cost_reserved + add_cost > st.spec.max_cost_micro_usd {
            let reason = BudgetExhaustedReason::CostExhausted {
                used_micro_usd: st.cost_micro_usd + st.cost_reserved,
                limit_micro_usd: st.spec.max_cost_micro_usd,
            };
            st.status = TaskStatus::BudgetExhausted;
            st.exhausted_reason = Some(reason.to_string());
            return Err(reason);
        }
        Ok(())
    }

    /// Atomically reserves 1 rollout slot (`R = 4k` budget).
    pub fn try_reserve_rollout(&self) -> Result<BudgetReservationGuard, BudgetExhaustedReason> {
        let mut st = self.inner.lock();
        Self::check_global_limits_locked(&mut st, 0, 0)?;
        if st.rollouts_used + st.rollouts_reserved >= st.spec.rollout_limit {
            let reason = BudgetExhaustedReason::RolloutsExhausted {
                used: st.rollouts_used,
                reserved: st.rollouts_reserved,
                limit: st.spec.rollout_limit,
            };
            st.status = TaskStatus::BudgetExhausted;
            st.exhausted_reason = Some(reason.to_string());
            return Err(reason);
        }
        st.rollouts_reserved += 1;
        Ok(BudgetReservationGuard {
            inner: Arc::clone(&self.inner),
            kind: ReservationKind::Rollout,
            reserved_tokens: 0,
            reserved_cost: 0,
            committed: false,
        })
    }

    /// Atomically reserves 1 proposer invocation (`P = 3k` budget) plus estimated tokens/cost.
    pub fn try_reserve_proposer_step(
        &self,
        est_tokens: u64,
        est_cost_micro_usd: u64,
    ) -> Result<BudgetReservationGuard, BudgetExhaustedReason> {
        let mut st = self.inner.lock();
        Self::check_global_limits_locked(&mut st, est_tokens, est_cost_micro_usd)?;
        if st.proposers_used + st.proposers_reserved >= st.spec.proposer_limit {
            let reason = BudgetExhaustedReason::ProposerStepsExhausted {
                used: st.proposers_used,
                reserved: st.proposers_reserved,
                limit: st.spec.proposer_limit,
            };
            st.status = TaskStatus::BudgetExhausted;
            st.exhausted_reason = Some(reason.to_string());
            return Err(reason);
        }
        st.proposers_reserved += 1;
        st.tokens_reserved += est_tokens;
        st.cost_reserved += est_cost_micro_usd;
        Ok(BudgetReservationGuard {
            inner: Arc::clone(&self.inner),
            kind: ReservationKind::ProposerStep,
            reserved_tokens: est_tokens,
            reserved_cost: est_cost_micro_usd,
            committed: false,
        })
    }

    pub fn mark_finished(&self, succeeded: bool) {
        let mut st = self.inner.lock();
        if st.status != TaskStatus::BudgetExhausted {
            st.status = if succeeded {
                TaskStatus::Succeeded
            } else {
                TaskStatus::Failed
            };
        }
    }

    pub fn snapshot(&self) -> BudgetSnapshot {
        let st = self.inner.lock();
        BudgetSnapshot {
            k: st.spec.k,
            rollouts_used: st.rollouts_used,
            rollouts_reserved: st.rollouts_reserved,
            rollout_limit: st.spec.rollout_limit,
            proposers_used: st.proposers_used,
            proposers_reserved: st.proposers_reserved,
            proposer_limit: st.spec.proposer_limit,
            tokens_used: st.tokens_used,
            max_tokens: st.spec.max_tokens,
            cost_micro_usd: st.cost_micro_usd,
            max_cost_micro_usd: st.spec.max_cost_micro_usd,
            elapsed_ms: st.started_at.elapsed().as_millis() as u64,
            max_wall_ms: st.spec.max_wall_ms,
            status: st.status,
            exhausted_reason: st.exhausted_reason.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dual_budget_r4k_p3k_atomic_reservations_and_rollback() {
        let spec = HarnessBudgetSpec::for_k(2);
        assert_eq!(spec.rollout_limit, 8);
        assert_eq!(spec.proposer_limit, 6);

        let ledger = HarnessBudgetLedger::new(spec);
        let g1 = ledger.try_reserve_proposer_step(100, 10).unwrap();
        let g2 = ledger.try_reserve_proposer_step(100, 10).unwrap();
        // Cancel/drop g2 without commit -> reservation must release cleanly
        drop(g2);
        assert_eq!(ledger.snapshot().proposers_reserved, 1);
        g1.commit(120, 15);
        assert_eq!(ledger.snapshot().proposers_used, 1);
        assert_eq!(ledger.snapshot().tokens_used, 120);

        // Consume remaining 5 proposer steps -> 6 total used -> 7th must fail closed
        for _ in 0..5 {
            let g = ledger.try_reserve_proposer_step(10, 1).unwrap();
            g.commit(10, 1);
        }
        let exhausted = ledger.try_reserve_proposer_step(10, 1);
        assert!(matches!(
            exhausted,
            Err(BudgetExhaustedReason::ProposerStepsExhausted { limit: 6, .. })
        ));
        assert_eq!(ledger.snapshot().status, TaskStatus::BudgetExhausted);
    }

    #[test]
    fn test_rollout_limit_enforced_under_concurrency() {
        let ledger = HarnessBudgetLedger::new(HarnessBudgetSpec::for_k(1));
        assert_eq!(ledger.spec().rollout_limit, 4);
        let mut handles = Vec::new();
        for _ in 0..8 {
            let l = ledger.clone();
            handles.push(std::thread::spawn(move || {
                if let Ok(g) = l.try_reserve_rollout() {
                    g.commit(0, 0);
                    1usize
                } else {
                    0usize
                }
            }));
        }
        let granted: usize = handles.into_iter().map(|h| h.join().unwrap()).sum();
        assert_eq!(granted, 4);
        assert_eq!(ledger.snapshot().rollouts_used, 4);
    }
}
