//! Re-exports the canonical `killswitch-conformal` crate to prevent drift.
//!
//! Previously duplicated `crates/killswitch-conformal/src/lib.rs` (conflict C3);
//! consolidating onto the canonical crate ensures `EpistemicState` and skill-calibration
//! hooks share identical conformal finite-sample bounds and 64 KiB projection guards.

pub use killswitch_conformal::*;

#[cfg(test)]
mod parity_tests {
    use super::*;

    #[test]
    fn test_conformal_crate_reexport_parity() {
        let cal = MultiSourceCalibration::default_calibrated(4, 32);
        let mut guard = LayeredGuardrail::new(PersistDetector::new(cal, 10, 3, 2.0));
        let vec = project_text_to_feature_vector("cargo check --workspace", 32);
        assert_eq!(vec.len(), 32);
        assert!(!guard.evaluate_step(false, &vec));
        assert_eq!(bounds::compute_a_w_l(10, 3), 82);
    }
}
