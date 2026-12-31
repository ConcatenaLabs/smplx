use std::fmt;
use std::sync::Arc;

use elements_miniscript::bitcoin::bip32::DerivationPath;

use simplicityhl::elements::confidential::{Asset, Value};
use simplicityhl::elements::pset::Input;
use simplicityhl::elements::taproot::ControlBlock;
use simplicityhl::elements::{AssetId, LockTime, OutPoint, Script, Sequence, TxOut, TxOutSecrets, Txid};
use simplicityhl::simplicity::hashes::Hash;

use crate::program::ProgramTrait;
use crate::program::WitnessTrait;
use crate::utils::tagged_hash;

use super::UTXO;

/// Derives the 32-byte message to sign from the input's `sighash_all`.
pub type SigMessageFn = Arc<dyn Fn([u8; 32]) -> [u8; 32] + Send + Sync>;

/// Defines the 32-byte message a witness signature actually covers.
#[derive(Clone)]
pub enum SigMessage {
    /// Sign `sighash_all` itself.
    Sighash,
    /// Sign the BIP-340 tagged hash `sha256(sha256(tag) || sha256(tag) || sighash_all)`.
    Tagged(String),
    /// Sign whatever the closure derives from `sighash_all`. The signer signs it with a contract
    /// key only for a program that declares such messages
    /// (`crate::program::Program::with_custom_sig_message`).
    Custom(SigMessageFn),
}

/// Defines the type of signature required for an input.
#[derive(Debug, Clone)]
pub enum RequiredSignature {
    /// No signature is required.
    None,
    /// A standard Native ECDSA (WPKH) signature is required.
    NativeEcdsa,
    /// A generic witness payload associated with an external name.
    Witness(String),
    /// A witness payload requiring traversal through a specified path hierarchy.
    WitnessWithPath(String, Vec<String>),
    /// Like `WitnessWithPath`, but over a message derived from `sighash_all`.
    WitnessWithMessage(String, Vec<String>, SigMessage),
}

impl SigMessage {
    /// Derives the message to sign from the input's `sighash_all`.
    #[must_use]
    pub fn digest(&self, sighash: [u8; 32]) -> [u8; 32] {
        match self {
            Self::Sighash => sighash,
            Self::Tagged(tag) => tagged_hash(tag, &sighash).to_byte_array(),
            Self::Custom(derive) => derive(sighash),
        }
    }
}

impl fmt::Debug for SigMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sighash => f.write_str("Sighash"),
            Self::Tagged(tag) => f.debug_tuple("Tagged").field(tag).finish(),
            Self::Custom(_) => f.write_str("Custom(<closure>)"),
        }
    }
}

impl RequiredSignature {
    /// Creates a `WitnessWithPath` requirement using an iterator of path segments.
    pub fn witness_with_path<I>(name: &str, path: I) -> Self
    where
        I: IntoIterator,
        I::Item: AsRef<str>,
    {
        RequiredSignature::WitnessWithPath(
            name.to_string(),
            path.into_iter().map(|s| s.as_ref().to_string()).collect(),
        )
    }

    /// Creates a `WitnessWithMessage` requirement using an iterator of path segments.
    pub fn witness_with_message<I>(name: &str, path: I, message: SigMessage) -> Self
    where
        I: IntoIterator,
        I::Item: AsRef<str>,
    {
        RequiredSignature::WitnessWithMessage(
            name.to_string(),
            path.into_iter().map(|s| s.as_ref().to_string()).collect(),
            message,
        )
    }

    /// Creates a requirement for a BIP-340 tagged signature over `tag` and `sighash_all`.
    pub fn witness_tagged<I>(name: &str, path: I, tag: &str) -> Self
    where
        I: IntoIterator,
        I::Item: AsRef<str>,
    {
        Self::witness_with_message(name, path, SigMessage::Tagged(tag.to_string()))
    }
}

/// Represents partially prepared input data for Elements transactions.
#[derive(Debug, Clone)]
pub struct PartialInput {
    /// The transaction ID containing the target UTXO being spent.
    pub witness_txid: Txid,
    /// The output index of the UTXO within the transaction being spent.
    pub witness_output_index: u32,
    /// The native transaction output corresponding to the targeted UTXO.
    pub witness_utxo: TxOut,
    /// The sequence number indicating transaction replaceability or relative timelocking.
    pub sequence: Sequence,
    /// Absolute timelock criteria enforced against the input.
    pub locktime: LockTime,
    /// The explicit amount value in Satoshis for the input, if available.
    /// Note: if UTXO is explicit, `amount` and `asset` are `Some`.
    pub amount: Option<u64>,
    /// The explicit `AssetId` being spent by the input, if available.
    pub asset: Option<AssetId>,
    /// Optional blinding secrets mapping values and asset states into confidential outputs.
    /// Note: if UTXO is confidential, `secrets` are `Some`.
    pub secrets: Option<TxOutSecrets>,
    /// Derivation path of the key that can spend this input, relative to the account its kind
    /// is signed from: the wallet account `m/84h/{coin}h/0h` for a wallet (ECDSA) input, the
    /// contract account `m/8383h/{coin}h/0h` for a Simplicity program or a tapscript leaf.
    ///
    /// `None` means the signer's default path, `0/0`. A wallet whose UTXOs sit across many
    /// derivation indices must set this per input, or the signer will sign with the wrong key.
    pub derivation_path: Option<DerivationPath>,
}

/// Represents an input that runs a specific Simplicity program with an associated witness.
#[derive(Clone)]
pub struct ProgramInput {
    /// The compiled program interface associated with the input.
    pub program: Box<dyn ProgramTrait>,
    /// The witness values required to satisfy the program.
    pub witness: Box<dyn WitnessTrait>,
}

/// One item of a tapscript leaf's witness.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TapscriptWitness {
    /// Bytes pushed as they are.
    Bytes(Vec<u8>),
    /// A BIP 341 signature (`SIGHASH_DEFAULT`, 64 bytes) by the contract key at the input's
    /// derivation path over the transaction, committing to this leaf.
    Signature,
}

/// Represents an input spent through a tapscript leaf of a taproot tree.
///
/// Build one with [`crate::taptree::ContractTree::tapscript_input`].
#[derive(Clone, Debug)]
pub struct TapscriptInput {
    /// The leaf script.
    pub script: Script,
    /// The control block that reveals the leaf.
    pub control_block: ControlBlock,
    /// The items the script consumes, the bottom of the stack first.
    pub witness: Vec<TapscriptWitness>,
}

/// Decimal places in a Sequentia issuance, from 0 to 18 inclusive. Defaults to 8.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Denomination(u8);

/// The requested denomination exceeds Sequentia's maximum asset precision.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("Issuance denomination {0} is outside the range 0..={MAX_ASSET_PRECISION}")]
pub struct InvalidDenomination(pub u8);

// MAX_ASSET_PRECISION in Sequentia's src/assetsdir.h.
const MAX_ASSET_PRECISION: u8 = 18;

impl Default for Denomination {
    fn default() -> Self {
        Self(8)
    }
}

impl TryFrom<u8> for Denomination {
    type Error = InvalidDenomination;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        if value > MAX_ASSET_PRECISION {
            return Err(InvalidDenomination(value));
        }
        Ok(Self(value))
    }
}

impl From<Denomination> for u8 {
    fn from(value: Denomination) -> Self {
        value.0
    }
}

/// Represents an input designated for asset issuance or reissuance.
#[derive(Clone, Debug)]
pub enum IssuanceInput {
    /// Represents a completely new asset issuance.
    Issuance {
        /// The initial issuance amount for the asset.
        issuance_amount: u64,
        /// The initial issuance amount for the inflation key.
        inflation_amount: u64,
        /// The contract hash or entropy used to derive the generated `AssetId`.
        asset_entropy: [u8; 32],
        /// The number of decimal places in the asset's display unit.
        denomination: Denomination,
    },
    /// Represents a reissuance of an existing asset.
    Reissuance {
        /// The amount of the generated asset to issue.
        issuance_amount: u64,
        /// The original asset's entropy used to tie this reissuance back to the parent issuance.
        asset_entropy: [u8; 32],
        /// The denomination byte on this reissuance. The original issuance sets the asset's precision.
        denomination: Denomination,
    },
}

impl PartialInput {
    /// Creates a new `PartialInput` from an existing `UTXO`.
    /// Extracts explicit value and asset amounts if available.
    #[must_use]
    pub fn new(utxo: UTXO) -> Self {
        let amount = match utxo.txout.value {
            Value::Explicit(value) => Some(value),
            _ => None,
        };
        let asset = match utxo.txout.asset {
            Asset::Explicit(asset) => Some(asset),
            _ => None,
        };

        Self {
            witness_txid: utxo.outpoint.txid,
            witness_output_index: utxo.outpoint.vout,
            witness_utxo: utxo.txout,
            sequence: Sequence::default(),
            locktime: LockTime::ZERO,
            amount,
            asset,
            secrets: utxo.secrets,
            derivation_path: None,
        }
    }

    /// Sets the derivation path, relative to the account path, of the key that spends this input.
    ///
    /// Relative means it is appended to `m/84h/{coin}h/0h`.
    /// Should be in the form of "m/n".
    #[must_use]
    pub fn with_derivation_path(mut self, derivation_path: DerivationPath) -> Self {
        self.derivation_path = Some(derivation_path);

        self
    }

    /// Sets a specific `Sequence` for the input.
    #[must_use]
    pub fn with_sequence(mut self, sequence: Sequence) -> Self {
        self.sequence = sequence;

        self
    }

    /// Sets a specific `LockTime` for the input.
    #[must_use]
    pub fn with_locktime(mut self, locktime: LockTime) -> Self {
        self.locktime = locktime;

        self
    }

    /// Returns the `OutPoint` corresponding to this input.
    #[must_use]
    pub fn outpoint(&self) -> OutPoint {
        OutPoint {
            txid: self.witness_txid,
            vout: self.witness_output_index,
        }
    }

    /// Converts this `PartialInput` into a fully formed PSET `Input`.
    #[must_use]
    pub fn to_input(&self) -> Input {
        let time_locktime = match self.locktime {
            LockTime::Seconds(value) => Some(value),
            LockTime::Blocks(_) => None,
        };
        let height_locktime = match self.locktime {
            LockTime::Blocks(value) if value.to_consensus_u32() > 0 => Some(value),
            LockTime::Blocks(_) | LockTime::Seconds(_) => None,
        };

        Input {
            previous_txid: self.witness_txid,
            previous_output_index: self.witness_output_index,
            witness_utxo: Some(self.witness_utxo.clone()),
            sequence: Some(self.sequence),
            required_time_locktime: time_locktime,
            required_height_locktime: height_locktime,
            amount: self.amount,
            asset: self.asset,
            ..Default::default()
        }
    }
}

impl ProgramInput {
    /// Creates a new `ProgramInput` from a `ProgramTrait` and its associated `WitnessTrait`.
    #[must_use]
    pub fn new(program: Box<dyn ProgramTrait>, witness: Box<dyn WitnessTrait>) -> Self {
        Self { program, witness }
    }
}

impl IssuanceInput {
    /// Creates a new `IssuanceInput` for creating a new asset issuance.
    #[must_use]
    pub fn new_issuance(issuance_amount: u64, inflation_amount: u64, asset_entropy: [u8; 32]) -> Self {
        Self::Issuance {
            issuance_amount,
            inflation_amount,
            asset_entropy,
            denomination: Denomination::default(),
        }
    }

    /// Creates a new `IssuanceInput` for reissuing an existing asset.
    #[must_use]
    pub fn new_reissuance(issuance_amount: u64, asset_entropy: [u8; 32]) -> Self {
        Self::Reissuance {
            issuance_amount,
            asset_entropy,
            denomination: Denomination::default(),
        }
    }

    /// Sets the issuance's decimal places (default 8). Amounts stay in atoms.
    ///
    /// # Errors
    /// Returns [`InvalidDenomination`] for values outside `0..=18`.
    pub fn with_denomination(mut self, value: u8) -> Result<Self, InvalidDenomination> {
        match &mut self {
            Self::Issuance { denomination, .. } | Self::Reissuance { denomination, .. } => {
                *denomination = value.try_into()?;
            }
        }
        Ok(self)
    }

    /// Converts this `IssuanceInput` into a partial PSET `Input` configured for issuance or reissuance.
    #[must_use]
    pub fn to_input(&self) -> Input {
        let mut input = Input::default();
        self.apply_to(&mut input);
        input
    }

    pub(super) fn apply_to(&self, input: &mut Input) {
        let (issuance_amount, asset_entropy, inflation_amount, denomination) = match *self {
            Self::Issuance {
                issuance_amount,
                inflation_amount,
                asset_entropy,
                denomination,
            } => (
                issuance_amount,
                asset_entropy,
                (inflation_amount > 0).then_some(inflation_amount),
                denomination,
            ),
            Self::Reissuance {
                issuance_amount,
                asset_entropy,
                denomination,
            } => (issuance_amount, asset_entropy, None, denomination),
        };

        input.issuance_value_amount = Some(issuance_amount);
        input.issuance_asset_entropy = Some(asset_entropy);
        input.issuance_inflation_keys = inflation_amount;
        input.blinded_issuance = Some(0x00);
        input.set_issuance_denomination(denomination.into());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SIGHASH: [u8; 32] = [0x11; 32];

    #[test]
    fn issuance_denominations_follow_the_node_range() {
        for input in [
            IssuanceInput::new_issuance(100, 1, [1; 32]),
            IssuanceInput::new_reissuance(100, [1; 32]),
        ] {
            assert_eq!(input.to_input().issuance_denomination(), 8);
            for value in [0, 2, 8, 9, 18] {
                let chosen = input.clone().with_denomination(value).unwrap();
                assert_eq!(chosen.to_input().issuance_denomination(), value);
            }
            for value in [19, u8::MAX] {
                assert_eq!(
                    input.clone().with_denomination(value).unwrap_err(),
                    InvalidDenomination(value)
                );
            }
        }
    }

    #[test]
    fn sighash_message_is_the_sighash() {
        assert_eq!(SigMessage::Sighash.digest(SIGHASH), SIGHASH);
    }

    #[test]
    fn tagged_message_is_the_tagged_hash() {
        assert_eq!(
            SigMessage::Tagged("SimplexTag".to_string()).digest(SIGHASH),
            tagged_hash("SimplexTag", &SIGHASH).to_byte_array()
        );
    }

    #[test]
    fn custom_message_receives_the_sighash() {
        let message = SigMessage::Custom(Arc::new(|sighash: [u8; 32]| {
            let mut digest = sighash;
            digest[0] ^= 0xff;

            digest
        }));

        let mut expected = SIGHASH;
        expected[0] ^= 0xff;

        assert_eq!(message.digest(SIGHASH), expected);
    }

    #[test]
    fn tagged_constructor_builds_a_tagged_message() {
        let required = RequiredSignature::witness_tagged("SIGNATURE", ["Left", "1"], "SimplexTag");

        let RequiredSignature::WitnessWithMessage(name, path, message) = required else {
            panic!("expected a WitnessWithMessage requirement");
        };

        assert_eq!(name, "SIGNATURE");
        assert_eq!(path, ["Left", "1"]);
        assert_eq!(
            message.digest(SIGHASH),
            tagged_hash("SimplexTag", &SIGHASH).to_byte_array()
        );
    }
}
