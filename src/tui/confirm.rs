//! One confirmation step for every destructive key.
//!
//! The first press arms the gate and shows a prompt; a second press of the
//! same action within [`CONFIRM_WINDOW`] goes ahead. Any other armed action, or
//! the window running out, starts over. The prompt is drawn on every tab by
//! the notice bar, so a warning is never pressed through unseen.

use std::time::{Duration, Instant};

/// How long a first press stays armed.
pub const CONFIRM_WINDOW: Duration = Duration::from_secs(5);

/// What is waiting to be confirmed. Carries the target where it matters, so
/// a press on one finding never confirms another.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Confirmable {
    /// Quit while a job is running.
    Quit,
    /// Apply nftbuild's firewall rules.
    Nftbuild,
    /// Run the action of the finding at this display index.
    FindingAction(usize),
    /// Tick every scan module, remediating ones included, and scan.
    ScanAll,
}

/// The armed action, its prompt and when it was armed.
#[derive(Debug, Default)]
pub struct ConfirmGate {
    /// The action waiting for its second press, its prompt, and when it was armed.
    armed: Option<(Confirmable, String, Instant)>,
}

impl ConfirmGate {
    /// True if `what` was armed within the window (and disarms it): go ahead.
    /// Otherwise arms `what` with `prompt` and returns false.
    pub fn confirm(&mut self, what: Confirmable, prompt: impl Into<String>) -> bool {
        self.confirm_at(what, prompt, Instant::now())
    }

    /// [`ConfirmGate::confirm`] with an explicit clock, for tests.
    fn confirm_at(&mut self, what: Confirmable, prompt: impl Into<String>, now: Instant) -> bool {
        let ok = self
            .armed
            .as_ref()
            .is_some_and(|(w, _, at)| *w == what && now.duration_since(*at) <= CONFIRM_WINDOW);
        if ok {
            self.armed = None;
        } else {
            let prompt = format!(
                "{} (press again within {}s)",
                prompt.into(),
                CONFIRM_WINDOW.as_secs()
            );
            self.armed = Some((what, prompt, now));
        }
        ok
    }

    /// The prompt to show, while the gate is armed and in its window.
    pub fn prompt(&self) -> Option<&str> {
        self.armed
            .as_ref()
            .filter(|(_, _, at)| at.elapsed() <= CONFIRM_WINDOW)
            .map(|(_, p, _)| p.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn second_press_of_the_same_action_confirms() {
        let mut g = ConfirmGate::default();
        let t = Instant::now();
        assert!(!g.confirm_at(Confirmable::Nftbuild, "apply?", t));
        assert!(g.confirm_at(Confirmable::Nftbuild, "apply?", t + Duration::from_secs(1)));
        // Disarmed after use.
        assert!(!g.confirm_at(Confirmable::Nftbuild, "apply?", t + Duration::from_secs(2)));
    }

    #[test]
    fn a_different_target_or_a_late_press_starts_over() {
        let mut g = ConfirmGate::default();
        let t = Instant::now();
        assert!(!g.confirm_at(Confirmable::FindingAction(1), "x", t));
        assert!(!g.confirm_at(Confirmable::FindingAction(2), "x", t));
        assert!(!g.confirm_at(
            Confirmable::FindingAction(2),
            "x",
            t + Duration::from_secs(9)
        ));
    }
}
