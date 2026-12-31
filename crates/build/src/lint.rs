use std::path::Path;

use simplicityhl::simplicity::CommitNode;
use simplicityhl::simplicity::dag::{DagLike, InternalSharing};
use simplicityhl::simplicity::jet::Elements;
use simplicityhl::simplicity::node::Inner;

use crate::error::BuildError;

const LBTC: &str = "returns Liquid's L-BTC asset id, which names no asset on Sequentia";
const LOCK: &str = "reads the largest relative lock of ANY input, so a spender bypasses it \
                    with an old coin of their own; require version() >= 2 and read \
                    parse_sequence(current_sequence()) instead";

/// Keep the jet identities and traversal in sync with `seqc lint`'s compiled layer.
const BANNED_JETS: &[(Elements, &str)] = &[
    (Elements::LbtcAsset, LBTC),
    (Elements::BrokenDoNotUseCheckLockDistance, LOCK),
    (Elements::BrokenDoNotUseCheckLockDuration, LOCK),
    (Elements::BrokenDoNotUseTxLockDistance, LOCK),
    (Elements::BrokenDoNotUseTxLockDuration, LOCK),
];

pub(crate) fn check_banned_jets(source: &Path, deployed: &CommitNode, built: &CommitNode) -> Result<(), BuildError> {
    let mut banned = Vec::new();
    for program in [deployed, built] {
        for node in program.post_order_iter::<InternalSharing>() {
            if let Inner::Jet(jet) = node.node.inner()
                && let Some(elements) = jet.as_any().downcast_ref::<Elements>()
                && let Some(entry) = BANNED_JETS.iter().find(|(jet, _)| jet == elements)
                && !banned.contains(entry)
            {
                banned.push(*entry);
            }
        }
    }
    if banned.is_empty() {
        return Ok(());
    }

    let findings = banned
        .iter()
        .map(|(jet, reason)| format!("compiled program uses jet `{jet}`: {reason}"))
        .collect::<Vec<_>>()
        .join("\n");
    Err(BuildError::BannedJets {
        path: source.to_path_buf(),
        findings,
    })
}
