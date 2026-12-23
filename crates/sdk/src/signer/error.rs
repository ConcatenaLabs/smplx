use crate::program::ProgramError;
use crate::provider::ProviderError;
use crate::transaction::FeeDeltaOverflow;

/// Core error types for the Signer component.
#[derive(Debug, thiserror::Error)]
pub enum SignerError {
    /// Errors originating from Simplicity program evaluation and state.
    #[error(transparent)]
    Program(#[from] ProgramError),

    /// Error indicating that a Simplicity program failed to satisfy, prune or execute.
    #[error(
        "Covenant input {index} did not execute (transaction locktime {locktime}, input sequence {sequence}): {source}"
    )]
    CovenantExecution {
        /// The index of the input whose program failed.
        index: usize,
        /// The locktime the transaction being satisfied carries.
        locktime: u32,
        /// The sequence of the failing input.
        sequence: u32,
        /// The underlying program failure.
        source: ProgramError,
    },

    /// Errors originating from provider network interactions.
    #[error(transparent)]
    Provider(#[from] ProviderError),

    /// Error indicating a provider-backed operation was requested on a signer built without one.
    #[cfg(feature = "provider")]
    #[error("This signer was constructed without a provider")]
    ProviderUnavailable,

    /// Errors encountered when attempting to inject or wrap witness fields.
    #[error(transparent)]
    WtnsInjectError(#[from] WtnsWrappingError),

    /// Error indicating an incorrectly formatted mnemonic phrase.
    #[error("Failed to parse a mnemonic: {0}")]
    Mnemonic(String),

    /// Error thrown when PSET transaction extraction fails.
    #[error("Failed to extract tx from pst: {0}")]
    TxExtraction(#[from] simplicityhl::elements::pset::Error),

    /// Error indicating failure to unblind a confidential transaction output.
    #[error("Failed to unblind txout: {0}")]
    Unblind(#[from] simplicityhl::elements::UnblindError),

    /// Error thrown when PSET blinding fails.
    #[error("Failed to blind a PST: {0}")]
    PsetBlind(#[from] simplicityhl::elements::pset::PsetBlindError),

    /// Error indicating failure to construct sighash for input spending.
    #[error("Failed to construct a message for the input spending: {0}")]
    SighashConstruction(#[from] elements_miniscript::psbt::SighashError),

    /// Error indicating the transaction is not balanced.
    #[error("Transaction is not balanced or malformed")]
    Unbalanced(),

    /// Error indicating the fee asset's inputs and outputs differ by more than one amount holds.
    /// Boxed to keep this error small: the difference is a 128-bit integer.
    #[error(transparent)]
    FeeDeltaOverflow(Box<FeeDeltaOverflow>),

    /// Error indicating the transaction inputs cover an amount that is lower than the dust limit.
    #[error("Fee amount is too low: {0}")]
    DustAmount(i64),

    /// Error indicating the defined fee amount cannot cover the calculated transaction costs.
    #[error("Not enough fee amount {0} to cover transaction costs: {1}")]
    NotEnoughFeeAmount(i64, u64),

    /// Error indicating that the available UTXO funds are not enough to cover total costs.
    #[error("Not enough funds on account to cover transaction costs: {0}")]
    NotEnoughFunds(u64),

    /// Error indicating a confidential input was left with no blinded output to balance against.
    ///
    /// Raised when the caller pins an explicit change target while spending confidential inputs,
    /// which the node would reject as `bad-txns-in-ne-out`.
    #[error("A confidential input needs at least one blinded output, but the change target is explicit")]
    ConfidentialInputWithoutBlindedOutput,

    /// Error indicating that nothing names the asset a transaction's fee is paid in.
    ///
    /// Raised on a network with no fixed fee asset when the signer has no fee asset set and the
    /// transaction moves no asset, or more than one, leaving out reissuance tokens and the assets
    /// it creates, which are never chosen. The message lists the assets it moves.
    #[error("Nothing names the fee asset: set one with `with_fee_asset` (the transaction moves: [{0}])")]
    FeeAssetUnset(String),

    /// Error indicating a send named no asset on a network where no asset is a default.
    #[error("This network has no default asset: name the asset to send with `send_asset`")]
    AssetUnnamed,

    /// Error indicating that the network does not accept fees in this asset, or that no
    /// exchange rate for it is known.
    #[error("Fees cannot be paid in asset {0}: the network does not accept it, or no exchange rate for it is known")]
    FeeAssetNotAccepted(simplicityhl::elements::AssetId),

    /// Error indicating that the provider reads no fee exchange rates and none was set.
    #[error(
        "No exchange rate for fees in asset {0}: this provider reads none (an Esplora indexer has no rate table). \
         Read rates over a Sequentia node's RPC with `RpcProvider`, or set one with `with_fee_exchange_rate`"
    )]
    NoFeeExchangeRateSource(simplicityhl::elements::AssetId),

    /// Error indicating that an exchange rate set with `with_fee_exchange_rate` is older than its
    /// lifetime, and is refused rather than trusted.
    #[error(
        "The exchange rate set for fees in asset {asset} is {age_secs} s old, past its lifetime of {lifetime_secs} s; \
         set it again or read it from the node"
    )]
    FeeExchangeRateExpired {
        /// The fee asset.
        asset: simplicityhl::elements::AssetId,
        /// How long ago the rate was set, in seconds.
        age_secs: u64,
        /// How long it was valid for, in seconds.
        lifetime_secs: u64,
    },

    /// Error indicating a signature by a contract key over a message derived by a closure, for a
    /// program that does not declare such signatures.
    #[error(
        "Input {0} asks for a signature over a custom message, which its program does not declare \
         (`Program::with_custom_sig_message`): a contract key signs the transaction's own signature hash, \
         or a tagged hash of it, unless the program says otherwise"
    )]
    CustomSigMessageUndeclared(usize),

    /// Error indicating an invalid upstream `secp256k1` secret key.
    #[error("Invalid secret key")]
    InvalidSecretKey(#[from] simplicityhl::elements::secp256k1_zkp::UpstreamError),

    /// Error thrown when HD wallet private key derivation fails.
    #[error("Failed to derive a private key: {0}")]
    PrivateKeyDerivation(#[from] elements_miniscript::bitcoin::bip32::Error),

    /// Error thrown when constructing a derivation path string fails.
    #[error("Failed to construct a derivation path: {0}")]
    DerivationPath(String),

    /// Error indicating failure to construct a valid WPKH (Witness Public Key Hash) descriptor.
    #[error("Failed to construct a wpkh descriptor: {0}")]
    WpkhDescriptor(String),

    /// Error indicating failure to construct a valid SLIP77 blinding key descriptor.
    #[error("Failed to construct a slip77 descriptor: {0}")]
    Slip77Descriptor(String),

    /// Error thrown if there's a problem during descriptor conversion.
    #[error("Failed to convert a descriptor: {0}")]
    DescriptorConversion(#[from] elements_miniscript::descriptor::ConversionError),

    /// Error thrown when WPKH address creation fails.
    #[error("Failed to construct a wpkh address: {0}")]
    WpkhAddressConstruction(#[from] elements_miniscript::Error),

    /// Error indicating a Simplicity program costs more than its spend can be given.
    #[error("Covenant input {index} cannot be given its budget: {source}")]
    Budget {
        /// The index of the input whose program costs too much.
        index: usize,
        /// What it costs, and what it could be given.
        source: crate::program::BudgetError,
    },

    /// Error indicating a signed transaction weighs more than its draft, so its fee is short.
    #[error("The signed transaction weighs {signed} WU, more than the {estimated} WU its fee was set for")]
    WeightAboveEstimate {
        /// The weight the fee was set for.
        estimated: usize,
        /// The weight of the signed transaction.
        signed: usize,
    },

    /// Error indicating a program's size kept changing with its padding, so no annex settled.
    #[error("The padding of a covenant input did not settle: its program changed with its annex")]
    PaddingUnsettled,

    /// Error indicating an input of the transaction lacks the output it spends, which a
    /// taproot signature commits to.
    #[error("Input {0} does not carry the output it spends")]
    MissingSpentOutput(usize),

    /// Error thrown when a taproot signature hash cannot be computed.
    #[error("Failed to compute a taproot signature hash: {0}")]
    TaprootSighash(#[from] simplicityhl::elements::sighash::Error),

    /// Error indicating an expected witness field could not be found.
    #[error("Missing such witness field: {0}")]
    WtnsFieldNotFound(String),
}

impl From<FeeDeltaOverflow> for SignerError {
    fn from(overflow: FeeDeltaOverflow) -> Self {
        Self::FeeDeltaOverflow(Box::new(overflow))
    }
}

/// Errors originating from manipulating witness paths and injecting values.
#[derive(Debug, thiserror::Error)]
pub enum WtnsWrappingError {
    /// Error indicating a failure while parsing the provided witness path string.
    #[error("Failed to parse path")]
    ParsingError,

    /// Error pointing to the use of a path type that is currently not supported.
    #[error("Unsupported path type: {0}")]
    UnsupportedPathType(String),

    /// Error thrown during path traversal when an index exceeds the inner array lengths.
    #[error("Path index out of bounds: len is {0}, got {1}")]
    IdxOutOfBounds(usize, usize),

    /// Error indicating that the runtime type at the path root expected one type but encountered another.
    #[error("Root type mismatch: expected {0}, got {1}")]
    RootTypeMismatch(String, String),

    /// Error indicating that a path traversal attempted to reach an undefined or mismatched Either branch.
    #[error("Path reached undefined branch of Either")]
    EitherBranchMismatch,
}
