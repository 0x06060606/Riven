//! A limit on what a conversation may use, swarms included.

use crate::llm::Usage;
use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Limit {
    /// New tokens: input the provider had not cached, and output.
    Tokens(u64),
    Dollars(f64),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Budget {
    pub limit: Limit,
    /// Used since it was set.
    #[serde(default)]
    pub used: Usage,
    #[serde(default)]
    warned: bool,
}

/// What counts of some usage. Cached input costs next to nothing, and is most
/// of a long conversation.
pub fn fresh(u: &Usage) -> u64 {
    u.input.saturating_sub(u.cached) + u.output
}

impl Budget {
    /// `2M`, `500k` or `$5`.
    pub fn parse(s: &str) -> Result<Budget> {
        let t = s.trim().to_lowercase();
        let number = |s: &str| s.trim().parse::<f64>().ok().filter(|n| n.is_finite() && *n > 0.0);
        let limit = if let Some(d) = t.strip_prefix('$') {
            number(d).map(Limit::Dollars)
        } else {
            let (n, by) = match t.chars().last() {
                Some('k') => (&t[..t.len() - 1], 1e3),
                Some('m') => (&t[..t.len() - 1], 1e6),
                _ => (t.as_str(), 1.0),
            };
            number(n).map(|n| n * by).filter(|n| (1e3..1e13).contains(n)).map(|n| Limit::Tokens(n as u64))
        };
        match limit {
            Some(limit) => Ok(Budget { limit, used: Usage::default(), warned: false }),
            None => bail!("`{}` is not a budget; write tokens such as 2M or 500k, or an amount such as $5", s.trim()),
        }
    }

    /// The share that is used up.
    pub fn share(&self) -> f64 {
        match self.limit {
            Limit::Tokens(n) => fresh(&self.used) as f64 / n as f64,
            Limit::Dollars(d) => self.used.cost / d,
        }
    }

    pub fn spent(&self) -> bool {
        self.share() >= 1.0
    }

    /// Count some usage. Gives something to say once, when it gets close.
    pub fn add(&mut self, u: Usage) -> Option<String> {
        self.used.add(u);
        // An amount of money means nothing where no price is reported.
        if matches!(self.limit, Limit::Dollars(_)) && self.used.cost == 0.0 && fresh(&self.used) > 200_000 && !self.warned {
            self.warned = true;
            return Some(
                "the provider does not report prices, so a budget in dollars has no effect; use tokens, such as /budget 2M"
                    .into(),
            );
        }
        if self.share() < 0.8 || self.warned {
            return None;
        }
        self.warned = true;
        Some(format!("budget: {}", self.show()))
    }

    pub fn show(&self) -> String {
        let count = |n: u64| crate::tui::text::count(n);
        match self.limit {
            Limit::Tokens(n) => {
                format!("{} of {} new tokens used ({:.0}%)", count(fresh(&self.used)), count(n), self.share() * 100.0)
            }
            Limit::Dollars(d) => format!("${:.2} of ${d:.2} used ({:.0}%)", self.used.cost, self.share() * 100.0),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_are_read_and_kept() {
        let limit = |s: &str| Budget::parse(s).map(|b| b.limit).ok();
        assert_eq!(
            (limit("2M"), limit(" 500K "), limit("1.5m")),
            (Some(Limit::Tokens(2_000_000)), Some(Limit::Tokens(500_000)), Some(Limit::Tokens(1_500_000)))
        );
        assert_eq!(
            (limit("$5"), limit("$ 0.5"), limit("250000")),
            (Some(Limit::Dollars(5.0)), Some(Limit::Dollars(0.5)), Some(Limit::Tokens(250_000)))
        );
        for bad in ["", "0", "-5M", "$", "lots", "5", "$-1", "nanM"] {
            assert!(Budget::parse(bad).is_err(), "{bad}");
        }
        let mut b = Budget::parse("10k").unwrap();
        // What was cached does not count.
        assert_eq!(b.add(Usage { input: 50_000, cached: 46_000, output: 1000, cost: 0.0 }), None);
        assert!(b.add(Usage { input: 4000, ..Default::default() }).unwrap().contains("90%"));
        assert!(b.add(Usage::default()).is_none() && !b.spent(), "said once");
        b.add(Usage { output: 1000, ..Default::default() });
        assert!(b.spent());
    }
}
