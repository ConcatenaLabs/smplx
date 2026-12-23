use std::sync::{Arc, OnceLock};

use bitcoin_hashes::Hash;
use dyn_clone::DynClone;

use simplicityhl::ast::ElementsJetHinter;
use simplicityhl::elements::pset::PartiallySignedTransaction;
use simplicityhl::elements::{Address, Script, Transaction, TxOut, taproot};
use simplicityhl::simplicity::bitcoin::{XOnlyPublicKey, secp256k1};
use simplicityhl::simplicity::jet::elements::{ElementsEnv, ElementsUtxo};
use simplicityhl::simplicity::{BitMachine, Cost, RedeemNode, Value, leaf_version};
use simplicityhl::{Arguments, Parameters, WitnessTypes, WitnessValues};
use simplicityhl::{CompiledProgram, UnstableFeatures};

use crate::global::GlobalConfig;
use crate::program::logger::ProgramLogger;

use super::arguments::ArgumentsTrait;
use super::budget::ANNEX_TAG;
use super::error::ProgramError;

use crate::provider::SimplicityNetwork;
use crate::utils::{hash_script, tap_data_hash, tr_unspendable_key};

/// Executes `simplicity` programs at runtime.
///
/// This trait defines a core behavior related to testing and execution.
pub trait ProgramTrait: DynClone {
    /// Retrieves the types of arguments required by a `simplicity` program.
    ///
    /// # Errors
    /// Returns a `ProgramError` if parsing or generating ABI metadata fails.
    fn get_argument_types(&self) -> Result<Parameters, ProgramError>;

    /// Retrieves the witness types required by a `simplicity` program.
    ///
    /// # Errors
    /// Returns a `ProgramError` if parsing or generating ABI metadata fails.
    fn get_witness_types(&self) -> Result<WitnessTypes, ProgramError>;

    /// Constructs the Elements environment for a specified input index, PST, and network for further program execution.
    ///
    /// # Errors
    /// Returns a `ProgramError` if the input index is out of bounds, if any input of the PST lacks
    /// the output it spends (`witness_utxo`), or if the script pubkey of the UTXO mismatches the
    /// expected program script.
    fn get_env(
        &self,
        pst: &PartiallySignedTransaction,
        input_index: usize,
        network: &SimplicityNetwork,
    ) -> Result<ElementsEnv<Arc<Transaction>>, ProgramError>;

    /// Executes a Simplicity program for the given input index of a partially signed transaction.
    ///
    /// This function evaluates a Simplicity script associated with a specific transaction input
    /// in a given network, producing the result of the computation along with the redeem node
    /// used during execution.
    ///
    /// # Errors
    /// Returns a `ProgramError` if loading the program, satisfying the witness, retrieving the environment, or executing the `BitMachine` fails.
    fn execute(
        &self,
        pst: &PartiallySignedTransaction,
        witness: &WitnessValues,
        input_index: usize,
        network: &SimplicityNetwork,
    ) -> Result<(Arc<RedeemNode>, Value), ProgramError>;

    /// Executes the program against the transaction and returns its witness stack (program
    /// witness, pruned program, commitment root, control block) with the pruned program's cost
    /// bound. An annex, when the spend needs one, goes after the stack.
    ///
    /// # Errors
    /// Returns a `ProgramError` if program execution or constructing the control block fails.
    fn finalize_spend(
        &self,
        pst: &PartiallySignedTransaction,
        witness: &WitnessValues,
        input_index: usize,
        network: &SimplicityNetwork,
    ) -> Result<FinalizedSpend, ProgramError>;

    /// Whether the program declares that it checks signatures over a message other than the
    /// transaction's signature hash or a tagged hash of it. The signer signs a
    /// [`crate::transaction::SigMessage::Custom`] message with a contract key only for a program
    /// that does. No program does unless its author says so.
    fn declares_custom_sig_message(&self) -> bool {
        false
    }

    /// Finalizes and returns `pruned_witness` as output after executing the program on certain parameters.
    ///
    /// # Errors
    /// Returns a `ProgramError` if program execution or constructing the control block fails.
    fn finalize(
        &self,
        pst: &PartiallySignedTransaction,
        witness: &WitnessValues,
        input_index: usize,
        network: &SimplicityNetwork,
    ) -> Result<Vec<Vec<u8>>, ProgramError> {
        Ok(self.finalize_spend(pst, witness, input_index, network)?.stack)
    }
}

/// A Simplicity spend's witness stack and the cost bound of the program it reveals.
#[derive(Debug, Clone)]
pub struct FinalizedSpend {
    /// Program witness, pruned program, commitment root, control block.
    pub stack: Vec<Vec<u8>>,
    /// The pruned program's static cost bound.
    pub cost: Cost,
}

/// Represents a program structure containing its public key, compiled program, and associated storage.
/// A compiled program acts as a cache, instantiated during "loading".
///
/// Abstraction giving the power to execute Simplicity contracts without specifying any additional parameters.
#[derive(Clone)]
pub struct Program {
    source: Arc<str>,
    arguments: Arguments,
    pub_key: XOnlyPublicKey,
    storage: Vec<Vec<u8>>,
    include_debug_symbols: Option<bool>,
    compiled: Arc<OnceLock<CompiledProgram>>,
    // The tree this program is a leaf of, when it is one of several (see `crate::taptree`).
    placement: Option<Arc<taproot::TaprootSpendInfo>>,
    // Whether the program checks signatures over a message a closure derives.
    custom_sig_message: bool,
}

dyn_clone::clone_trait_object!(ProgramTrait);

impl ProgramTrait for Program {
    fn get_argument_types(&self) -> Result<Parameters, ProgramError> {
        self.get_argument_types()
    }

    fn get_witness_types(&self) -> Result<WitnessTypes, ProgramError> {
        self.get_witness_types()
    }

    fn declares_custom_sig_message(&self) -> bool {
        self.custom_sig_message
    }

    fn get_env(
        &self,
        pst: &PartiallySignedTransaction,
        input_index: usize,
        network: &SimplicityNetwork,
    ) -> Result<ElementsEnv<Arc<Transaction>>, ProgramError> {
        let genesis_hash = network.genesis_block_hash();
        let cmr = self.load()?.commit().cmr();

        // A PSET counts its inputs in its global map and holds them in a list, and the two can
        // be set apart in memory. Everything below indexes by the count, so a PSET whose count
        // and list disagree is refused before anything is indexed.
        pst.sanity_check()?;

        if input_index >= pst.n_inputs() {
            return Err(ProgramError::UtxoIndexOutOfBounds {
                input_index,
                utxo_count: pst.n_inputs(),
            });
        }

        // The environment holds one spent output per input, at that input's index. An input
        // that lacks its own is refused rather than skipped: skipping it would move every later
        // output down one place, and the program would run against another input's coin.
        let utxos = pst
            .inputs()
            .iter()
            .enumerate()
            .map(|(index, input)| {
                input
                    .witness_utxo
                    .clone()
                    .ok_or(ProgramError::MissingSpentOutput(index))
            })
            .collect::<Result<Vec<TxOut>, _>>()?;

        let target_utxo = &utxos[input_index];
        let script_pubkey = self.get_tr_address(network).script_pubkey();

        if target_utxo.script_pubkey != script_pubkey {
            return Err(ProgramError::ScriptPubkeyMismatch {
                expected_hash: script_pubkey.script_hash().to_string(),
                actual_hash: target_utxo.script_pubkey.script_hash().to_string(),
            });
        }

        // The annexes a full signature hash commits to, read as the node reads them.
        let tx = bip341_annexes(pst.extract_tx()?, input_index);
        let annex = tx.input[input_index]
            .witness
            .script_witness
            .last()
            .filter(|item| item.first() == Some(&ANNEX_TAG))
            .map(|item| item[1..].to_vec());

        Ok(ElementsEnv::new(
            Arc::new(tx),
            utxos
                .iter()
                .map(|utxo| ElementsUtxo {
                    script_pubkey: utxo.script_pubkey.clone(),
                    asset: utxo.asset,
                    value: utxo.value,
                })
                .collect(),
            u32::try_from(input_index)?,
            cmr,
            self.control_block()?,
            annex,
            genesis_hash,
        ))
    }

    fn execute(
        &self,
        pst: &PartiallySignedTransaction,
        witness: &WitnessValues,
        input_index: usize,
        network: &SimplicityNetwork,
    ) -> Result<(Arc<RedeemNode>, Value), ProgramError> {
        let satisfied = self
            .load()?
            .satisfy(witness.clone())
            .map_err(ProgramError::WitnessSatisfaction)?;

        // execute() is called multiple times during fee estimation; output is buffered
        // so only the final successful execution's logs are emitted to stderr.
        let mut tracker =
            ProgramLogger::make_tracker(input_index, satisfied.debug_symbols(), GlobalConfig::get_log_level());

        let env = self.get_env(pst, input_index, network)?;

        let pruned = satisfied.redeem().prune_with_tracker(&env, &mut tracker)?;

        if GlobalConfig::is_max_verbose() {
            ProgramLogger::buffer_cost_log(input_index, &pruned);
        }

        let mut mac = BitMachine::for_program(&pruned)?;

        let result = mac.exec(&pruned, &env)?;

        Ok((pruned, result))
    }

    fn finalize_spend(
        &self,
        pst: &PartiallySignedTransaction,
        witness: &WitnessValues,
        input_index: usize,
        network: &SimplicityNetwork,
    ) -> Result<FinalizedSpend, ProgramError> {
        let pruned = self.execute(pst, witness, input_index, network)?.0;

        let (simplicity_program_bytes, simplicity_witness_bytes) = pruned.to_vec_with_witness();
        let cmr = pruned.cmr();

        Ok(FinalizedSpend {
            stack: vec![
                simplicity_witness_bytes,
                simplicity_program_bytes,
                cmr.as_ref().to_vec(),
                self.control_block()?.serialize(),
            ],
            cost: pruned.bounds().cost,
        })
    }
}

/// The transaction a signature hash is computed over, with each input's annex placed as BIP 341
/// and the node read it: the last item of a witness stack of two or more items, when it starts
/// with `0x50`. A stack of one item has no annex, whatever its first byte, so it is emptied here:
/// a key-path signature that happens to start with `0x50` is not an annex, and the Simplicity
/// library, which reads any last item that starts with `0x50` as one, must not see it as one.
///
/// The input being signed may hold its annex alone, as a placeholder put there before its own
/// witness exists: a Simplicity spend always has four items before its annex, so a single item
/// there can only be that annex, and it is kept, after an empty item. Every other input's annex
/// counts only in a stack of two or more items; the signer gives an input that is not yet signed
/// the stack `[placeholder, annex]`.
#[must_use]
pub fn bip341_annexes(mut tx: Transaction, input_index: usize) -> Transaction {
    for (index, input) in tx.input.iter_mut().enumerate() {
        let stack = &mut input.witness.script_witness;

        if stack.len() < 2 {
            let own_annex = index == input_index && stack.len() == 1 && stack[0].first() == Some(&ANNEX_TAG);

            if own_annex {
                stack.insert(0, Vec::new());
            } else {
                stack.clear();
            }
        }
    }

    tx
}

impl Program {
    /// The width of a storage slot.
    pub const STORAGE_SLOT_BYTES: usize = 32;

    /// Creates a new instance of the struct with the provided source string and arguments.
    #[must_use]
    pub fn new(source: impl Into<Arc<str>>, arguments: &dyn ArgumentsTrait) -> Self {
        Self {
            source: source.into(),
            pub_key: tr_unspendable_key(),
            arguments: arguments.build_arguments(),
            storage: Vec::new(),
            include_debug_symbols: None,
            compiled: Arc::new(OnceLock::new()),
            placement: None,
            custom_sig_message: false,
        }
    }

    /// Declares that this program checks signatures over a message other than the transaction's
    /// signature hash or a tagged hash of it, so the signer may sign a
    /// [`crate::transaction::SigMessage::Custom`] message for it with a contract key. A program's
    /// author declares it, beside the program, after checking what that message binds: the chain,
    /// the coin's asset and amount, the outputs.
    #[must_use]
    pub fn with_custom_sig_message(mut self) -> Self {
        self.custom_sig_message = true;

        self
    }

    /// Places this program at a leaf of a larger tree: its address becomes the tree's output and
    /// its control block reveals its leaf there. `crate::taptree::ContractTree::program` calls it.
    #[must_use]
    pub(crate) fn placed_in(mut self, tree: Arc<taproot::TaprootSpendInfo>) -> Self {
        self.placement = Some(tree);

        self
    }

    /// Sets the `pub_key` field of the struct to the provided `XOnlyPublicKey` value and returns the updated builder instance.
    /// This is used to set the taproot public key for the program.
    #[must_use]
    pub fn with_taproot_pubkey(mut self, pub_key: XOnlyPublicKey) -> Self {
        self.pub_key = pub_key;

        self
    }

    /// Builds this program in the mode the protocol declares.
    #[must_use]
    pub fn with_debug_symbols(mut self, include: bool) -> Self {
        self.include_debug_symbols = Some(include);
        // This changes the output CMR, so we need to update the cache
        self.compiled = Arc::new(OnceLock::new());

        self
    }

    /// Sets storage capacity for further usage.
    #[must_use]
    pub fn with_storage_capacity(mut self, capacity: usize) -> Self {
        self.storage = vec![vec![0u8; 32]; capacity];

        self
    }

    /// Sets a 32-byte value at the specified index in the storage.
    ///
    /// # Panics
    /// Panics if the `index` is out of bounds for the initialized storage, or if the value is not
    /// `STORAGE_SLOT_BYTES` wide.
    pub fn set_storage_at(&mut self, index: usize, new_value: impl Into<Vec<u8>>) {
        let value = new_value.into();

        assert!(
            value.len() == Self::STORAGE_SLOT_BYTES,
            "A storage slot is {} bytes, and this one is {}",
            Self::STORAGE_SLOT_BYTES,
            value.len()
        );

        let slot = self.storage.get_mut(index).expect("Index out of bounds");

        *slot = value;
    }

    /// Returns the number of storage chunks for a program.
    #[must_use]
    pub fn get_storage_len(&self) -> usize {
        self.storage.len()
    }

    /// Returns storage as a whole array of 32-byte chunks.
    #[must_use]
    pub fn get_storage(&self) -> &[Vec<u8>] {
        &self.storage
    }

    /// Returns storage value at a certain index.
    ///
    /// # Panics
    /// Panics if the `index` is out of bounds for the initiated storage.
    #[must_use]
    pub fn get_storage_at(&self, index: usize) -> Vec<u8> {
        self.storage[index].clone()
    }

    /// Returns a taproot address for a defined `SimplicityNetwork`.
    ///
    /// # Panics
    /// Panics if generating the taproot spending information fails.
    #[must_use]
    pub fn get_tr_address(&self, network: &SimplicityNetwork) -> Address {
        let spend_info = self.taproot_spending_info().unwrap();

        Address::p2tr(
            secp256k1::SECP256K1,
            spend_info.internal_key(),
            spend_info.merkle_root(),
            None,
            network.address_params(),
        )
    }

    /// Retrieves the `ScriptPubKey` associated with the Simplicity address for the specified network.
    #[must_use]
    pub fn get_script_pubkey(&self, network: &SimplicityNetwork) -> Script {
        self.get_tr_address(network).script_pubkey()
    }

    /// Retrieves the 32-byte `ScriptPubKey` hash associated with the Simplicity address for the specified network.
    #[must_use]
    pub fn get_script_hash(&self, network: &SimplicityNetwork) -> [u8; 32] {
        hash_script(&self.get_script_pubkey(network))
    }

    /// Compiles the program and returns its Commitment Merkle Root.
    ///
    /// # Panics
    /// Panics if the `SimplicityHL` compilation fails.
    #[must_use]
    pub fn get_cmr(&self) -> [u8; 32] {
        self.try_cmr().unwrap()
    }

    /// Compiles the program and returns its Commitment Merkle Root.
    ///
    /// # Errors
    /// Returns a `ProgramError` if compilation fails.
    pub fn try_cmr(&self) -> Result<[u8; 32], ProgramError> {
        Ok(self.load()?.commit().cmr().to_byte_array())
    }

    /// Returns the 32-byte tapleaf hash of the program's Simplicity script.
    ///
    /// # Panics
    /// Panics if the `SimplicityHL` compilation fails.
    #[must_use]
    pub fn get_tapleaf_hash(&self) -> [u8; 32] {
        let (script, version) = self.script_version().unwrap();

        taproot::TapLeafHash::from_script(&script, version).to_byte_array()
    }

    /// Retrieves program ABI metadata for argument types.
    ///
    /// # Errors
    /// Returns a `ProgramError` if compilation fails or generating ABI metadata fails.
    pub fn get_argument_types(&self) -> Result<Parameters, ProgramError> {
        let abi_meta = self
            .load()?
            .generate_abi_meta()
            .map_err(ProgramError::ProgramGenAbiMeta)?;

        Ok(abi_meta.param_types)
    }

    /// Retrieves the witness types from the compiled program's ABI metadata.
    ///
    /// # Errors
    /// Returns a `ProgramError` if compilation fails or generating ABI metadata fails.
    pub fn get_witness_types(&self) -> Result<WitnessTypes, ProgramError> {
        let abi_meta = self
            .load()?
            .generate_abi_meta()
            .map_err(ProgramError::ProgramGenAbiMeta)?;

        Ok(abi_meta.witness_types)
    }

    fn load(&self) -> Result<&CompiledProgram, ProgramError> {
        // Check cache first
        if let Some(compiled) = self.compiled.get() {
            return Ok(compiled);
        }

        let compiled = CompiledProgram::new_with_unstable(
            Arc::clone(&self.source),
            &UnstableFeatures::all(),
            self.arguments.clone(),
            self.include_debug_symbols
                .unwrap_or_else(GlobalConfig::get_include_debug_symbols),
            Box::new(ElementsJetHinter),
        )
        .map_err(ProgramError::Compilation)?;

        // Update the cache
        Ok(self.compiled.get_or_init(|| compiled))
    }

    fn script_version(&self) -> Result<(Script, taproot::LeafVersion), ProgramError> {
        let cmr = self.load()?.commit().cmr();
        let script = Script::from(cmr.as_ref().to_vec());

        Ok((script, leaf_version()))
    }

    /// Depths of a left-folded tap tree, in the order `TaprootBuilder` wants them.
    ///
    /// The tree is `tapbranch(tapbranch(tapbranch(cmr, e1), e2), e3)`: the program's own leaf
    /// and the first extra leaf sit deepest, and each further leaf is one level shallower.
    fn taproot_leaf_depths(total_leaves: usize) -> Vec<usize> {
        assert!(total_leaves > 0, "Taproot tree must contain at least one leaf");

        let extra = total_leaves - 1;
        let mut depths = Vec::with_capacity(total_leaves);

        depths.push(extra);
        depths.extend((1..=extra).rev());

        depths
    }

    fn taproot_spending_info(&self) -> Result<taproot::TaprootSpendInfo, ProgramError> {
        if let Some(tree) = &self.placement {
            return Ok(tree.as_ref().clone());
        }

        let mut builder = taproot::TaprootBuilder::new();
        let (script, version) = self.script_version()?;
        let depths = Self::taproot_leaf_depths(1 + self.get_storage_len());

        builder = builder
            .add_leaf_with_ver(depths[0], script, version)
            .expect("tap tree should be valid");

        for (slot, depth) in self.get_storage().iter().zip(depths.into_iter().skip(1)) {
            builder = builder
                .add_hidden(depth, tap_data_hash(slot))
                .expect("tap tree should be valid");
        }

        Ok(builder
            .finalize(secp256k1::SECP256K1, self.pub_key)
            .expect("tap tree should be valid"))
    }

    fn control_block(&self) -> Result<taproot::ControlBlock, ProgramError> {
        let info = self.taproot_spending_info()?;
        let script_ver = self.script_version()?;

        info.control_block(&script_ver).ok_or(ProgramError::NotInTree)
    }
}

#[cfg(test)]
mod tests {
    use simplicityhl::{
        Arguments,
        elements::{AssetId, confidential, pset::Input},
    };

    use super::*;

    // simplicityhl/examples/cat.simf
    const DUMMY_PROGRAM: &str = r"
        fn main() {
            let ab: u16 = <(u8, u8)>::into((0x10, 0x01));
            let c: u16 = 0x1001;
            assert!(jet::eq_16(ab, c));
            let ab: u8 = <(u4, u4)>::into((0b1011, 0b1101));
            let c: u8 = 0b10111101;
            assert!(jet::eq_8(ab, c));
        }
    ";

    fn stateful(slots: usize) -> Program {
        Program::new(Arc::<str>::from(DUMMY_PROGRAM), &EmptyArguments).with_storage_capacity(slots)
    }

    #[test]
    fn storage_slot_takes_a_full_width_value() {
        let mut program = stateful(1);

        program.set_storage_at(0, vec![0x11; Program::STORAGE_SLOT_BYTES]);

        assert_eq!(program.get_storage_at(0), vec![0x11; Program::STORAGE_SLOT_BYTES]);
    }

    #[test]
    #[should_panic(expected = "A storage slot is 32 bytes, and this one is 1")]
    fn storage_slot_refuses_a_short_value() {
        stateful(1).set_storage_at(0, vec![0x11]);
    }

    #[test]
    #[should_panic(expected = "A storage slot is 32 bytes, and this one is 33")]
    fn storage_slot_refuses_a_long_one() {
        stateful(1).set_storage_at(0, vec![0x11; 33]);
    }

    #[test]
    fn changing_a_slot_changes_the_address_but_not_the_program() {
        let mut one = stateful(1);
        let mut other = stateful(1);

        one.set_storage_at(0, vec![0x00; Program::STORAGE_SLOT_BYTES]);
        other.set_storage_at(0, vec![0x01; Program::STORAGE_SLOT_BYTES]);

        let network = SimplicityNetwork::LiquidTestnet;

        assert_ne!(one.get_tr_address(&network), other.get_tr_address(&network));
        assert_eq!(one.get_cmr(), other.get_cmr());
        assert_eq!(one.get_tapleaf_hash(), other.get_tapleaf_hash());
    }

    #[derive(Clone)]
    struct EmptyArguments;

    impl ArgumentsTrait for EmptyArguments {
        fn build_arguments(&self) -> Arguments {
            Arguments::default()
        }
    }

    fn dummy_asset_id(byte: u8) -> AssetId {
        AssetId::from_slice(&[byte; 32]).unwrap()
    }

    fn dummy_program() -> Program {
        Program::new(DUMMY_PROGRAM, &EmptyArguments)
    }

    fn dummy_network() -> SimplicityNetwork {
        SimplicityNetwork::default_regtest()
    }

    fn make_pst_with_script(script: Script) -> PartiallySignedTransaction {
        let txout = TxOut {
            asset: confidential::Asset::Explicit(dummy_asset_id(0xAA)),
            value: confidential::Value::Explicit(1000),
            script_pubkey: script,
            ..Default::default()
        };
        let input = Input {
            witness_utxo: Some(txout),
            ..Default::default()
        };

        let mut pst = PartiallySignedTransaction::new_v2();

        pst.add_input(input);

        pst
    }

    #[test]
    fn compiles_once_and_keeps_it() {
        let program = dummy_program();

        let first = program.load().expect("the dummy program compiles");
        let second = program.load().expect("the dummy program compiles");

        assert!(std::ptr::eq(first, second), "the program was compiled twice");
    }

    #[test]
    fn changed_build_mode_is_not_served_the_old_compilation() {
        let plain = dummy_program();
        let plain_cmr = plain.get_cmr();

        let debug = dummy_program().with_debug_symbols(true);
        let debug_cmr = debug.get_cmr();

        assert_ne!(plain_cmr, debug_cmr, "the build mode did not reach the compiler");
    }

    #[test]
    fn test_get_env_idx() {
        let program = dummy_program();
        let network = dummy_network();

        let correct_script = program.get_script_pubkey(&network);
        let wrong_script = Script::new();

        let mut pst = make_pst_with_script(wrong_script);

        let correct_txout = TxOut {
            asset: confidential::Asset::Explicit(dummy_asset_id(0xAA)),
            value: confidential::Value::Explicit(1000),
            script_pubkey: correct_script,
            ..Default::default()
        };

        pst.add_input(Input {
            witness_utxo: Some(correct_txout),
            ..Default::default()
        });

        // take a script with a wrong pubkey
        assert!(matches!(
            program.get_env(&pst, 0, &network).unwrap_err(),
            ProgramError::ScriptPubkeyMismatch { .. }
        ));

        assert!(program.get_env(&pst, 1, &network).is_ok());

        // an index past the last input
        assert!(matches!(
            program.get_env(&pst, 2, &network).unwrap_err(),
            ProgramError::UtxoIndexOutOfBounds {
                input_index: 2,
                utxo_count: 2
            }
        ));
    }

    /// An input without its spent output used to be skipped, so the outputs after it moved down
    /// one place: the program at input 0 was checked against input 1's coin, and the environment
    /// was built with fewer spent outputs than the transaction has inputs.
    #[test]
    fn an_input_without_its_spent_output_is_refused() {
        let program = dummy_program();
        let network = dummy_network();

        let mut pst = PartiallySignedTransaction::new_v2();

        pst.add_input(Input::default());
        pst.add_input(Input {
            witness_utxo: Some(TxOut {
                asset: confidential::Asset::Explicit(dummy_asset_id(0xAA)),
                value: confidential::Value::Explicit(1000),
                script_pubkey: program.get_script_pubkey(&network),
                ..Default::default()
            }),
            ..Default::default()
        });

        // Input 0 has no coin of its own, and is not given input 1's.
        assert!(matches!(
            program.get_env(&pst, 0, &network).unwrap_err(),
            ProgramError::MissingSpentOutput(0)
        ));
        // Input 1 has its coin, but its environment needs every input's.
        assert!(matches!(
            program.get_env(&pst, 1, &network).unwrap_err(),
            ProgramError::MissingSpentOutput(0)
        ));

        // The gap may be anywhere: here it follows the program's input.
        pst.inputs_mut().swap(0, 1);

        assert!(matches!(
            program.get_env(&pst, 0, &network).unwrap_err(),
            ProgramError::MissingSpentOutput(1)
        ));

        // With every spent output in place the environment is built.
        pst.inputs_mut()[1].witness_utxo = Some(TxOut {
            asset: confidential::Asset::Explicit(dummy_asset_id(0xAA)),
            value: confidential::Value::Explicit(1000),
            ..Default::default()
        });

        assert!(program.get_env(&pst, 0, &network).is_ok());
    }

    /// A PSET's global map counts its inputs, and its list holds them. With a count above the
    /// list's length, an index the count allowed ran past the spent outputs and panicked.
    #[test]
    fn a_pset_whose_input_count_is_not_its_inputs_is_refused() {
        use simplicityhl::elements::pset::Error as PsetError;

        let program = dummy_program();
        let network = dummy_network();
        let script = program.get_script_pubkey(&network);

        let one_input = make_pst_with_script(script.clone());
        let mut two_inputs = make_pst_with_script(script.clone());
        two_inputs.add_input(Input::default());

        assert!(program.get_env(&one_input, 0, &network).is_ok());

        // One input, counted as two: index 1 is within the count and past the list.
        let mut overcounted = one_input.clone();
        overcounted.global = two_inputs.global;
        assert_eq!((overcounted.n_inputs(), overcounted.inputs().len()), (2, 1));

        for input_index in 0..3 {
            assert!(
                matches!(
                    program.get_env(&overcounted, input_index, &network),
                    Err(ProgramError::TxExtraction(PsetError::InputCountMismatch))
                ),
                "input {input_index}"
            );
        }

        // Two inputs, counted as one, and counted as none.
        for global in [one_input.global.clone(), PartiallySignedTransaction::new_v2().global] {
            let mut undercounted = make_pst_with_script(script.clone());
            undercounted.add_input(Input {
                witness_utxo: Some(TxOut::default()),
                ..Default::default()
            });
            undercounted.global = global;
            assert!(undercounted.n_inputs() < undercounted.inputs().len());

            for input_index in 0..3 {
                assert!(
                    matches!(
                        program.get_env(&undercounted, input_index, &network),
                        Err(ProgramError::TxExtraction(PsetError::InputCountMismatch))
                    ),
                    "input {input_index}"
                );
            }
        }

        // The same holds of the outputs, which the transaction is extracted from.
        let mut outputs_overcounted = one_input.clone();
        let mut with_output = PartiallySignedTransaction::new_v2();
        with_output.add_input(Input::default());
        with_output.add_output(simplicityhl::elements::pset::Output::default());
        outputs_overcounted.global = with_output.global;

        assert!(matches!(
            program.get_env(&outputs_overcounted, 0, &network),
            Err(ProgramError::TxExtraction(PsetError::OutputCountMismatch))
        ));
    }

    /// R3 finding 3: the Simplicity library reads any last witness item that starts with `0x50`
    /// as an annex, and the node only one in a stack of two or more items. A key-path signature
    /// that starts with `0x50` on another input made the signature hash differ from the node's.
    #[test]
    fn the_signature_hash_reads_annexes_as_bip341_does() {
        let program = dummy_program();
        let network = dummy_network();
        let mut pst = make_pst_with_script(program.get_script_pubkey(&network));

        pst.add_input(Input {
            witness_utxo: Some(TxOut {
                asset: confidential::Asset::Explicit(dummy_asset_id(0xAA)),
                value: confidential::Value::Explicit(1000),
                script_pubkey: Script::new(),
                ..Default::default()
            }),
            ..Default::default()
        });

        let sighash = |witnesses: [Option<Vec<Vec<u8>>>; 2]| {
            let mut pst = pst.clone();
            for (input, witness) in pst.inputs_mut().iter_mut().zip(witnesses) {
                input.final_script_witness = witness;
            }
            program.get_env(&pst, 0, &network).unwrap().c_tx_env().sighash_all()
        };
        let annex = vec![ANNEX_TAG, 9, 9];
        let bare = sighash([None, None]);

        // Another input's one-item stack is no annex, whatever its first byte.
        assert_eq!(sighash([None, Some(vec![[ANNEX_TAG; 64].to_vec()])]), bare);
        // In a stack of two items it is one, and the hash commits to it.
        let placed = sighash([None, Some(vec![Vec::new(), annex.clone()])]);
        assert_ne!(placed, bare);
        assert_eq!(sighash([None, Some(vec![vec![1; 64], annex.clone()])]), placed);

        // The input being signed may hold its annex alone, after a placeholder, or after its
        // witness: the same hash each time.
        let own = sighash([Some(vec![Vec::new(), annex.clone()]), None]);
        assert_ne!(own, bare);
        assert_eq!(sighash([Some(vec![annex.clone()]), None]), own);
        assert_eq!(
            sighash([Some(vec![vec![1], vec![2], vec![3], vec![4], annex.clone()]), None]),
            own
        );
        // A one-item stack on the input being signed that is not an annex counts for nothing.
        assert_eq!(sighash([Some(vec![vec![0x45; 64]]), None]), bare);
    }

    #[test]
    fn left_folded_depths() {
        assert_eq!(Program::taproot_leaf_depths(1), vec![0]);
        assert_eq!(Program::taproot_leaf_depths(2), vec![1, 1]);
        assert_eq!(Program::taproot_leaf_depths(3), vec![2, 2, 1]);
        assert_eq!(Program::taproot_leaf_depths(4), vec![3, 3, 2, 1]);
        assert_eq!(Program::taproot_leaf_depths(5), vec![4, 4, 3, 2, 1]);
    }

    // The measured boundary: a balanced tree agrees with a left fold up to three leaves and
    // diverges from four. Four leaves balanced is [2, 2, 2, 2]; left-folded it is not.
    #[test]
    fn diverges_from_a_balanced_tree_at_four_leaves() {
        assert_eq!(Program::taproot_leaf_depths(3), vec![2, 2, 1]);
        assert_ne!(Program::taproot_leaf_depths(4), vec![2, 2, 2, 2]);
    }
}
