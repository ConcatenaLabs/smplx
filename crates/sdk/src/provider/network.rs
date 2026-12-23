use std::str::FromStr;

use simplicityhl::simplicity::elements;
use simplicityhl::simplicity::hashes::{Hash, sha256};

use elements_miniscript::bitcoin::NetworkKind;

use crate::program::BudgetRule;

use crate::constants::{
    LIQUID_DEFAULT_REGTEST_ASSET_STR, LIQUID_POLICY_ASSET_STR, LIQUID_TESTNET_POLICY_ASSET_STR,
    SEQUENTIA_TESTNET_GENESIS_STR, SEQUENTIA_TESTNET_POLICY_ASSET_STR,
};

/// The default Bitcoin `AssetId` used on Liquid testnet.
pub static LIQUID_TESTNET_BITCOIN_ASSET: std::sync::LazyLock<elements::AssetId> = std::sync::LazyLock::new(|| {
    elements::AssetId::from_inner(sha256::Midstate([
        0x49, 0x9a, 0x81, 0x85, 0x45, 0xf6, 0xba, 0xe3, 0x9f, 0xc0, 0x3b, 0x63, 0x7f, 0x2a, 0x4e, 0x1e, 0x64, 0xe5,
        0x90, 0xca, 0xc1, 0xbc, 0x3a, 0x6f, 0x6d, 0x71, 0xaa, 0x44, 0x43, 0x65, 0x4c, 0x14,
    ]))
});

/// The genesis block hash for Liquid mainnet.
pub static LIQUID_MAINNET_GENESIS: std::sync::LazyLock<elements::BlockHash> = std::sync::LazyLock::new(|| {
    elements::BlockHash::from_byte_array([
        0x03, 0x60, 0x20, 0x8a, 0x88, 0x96, 0x92, 0x37, 0x2c, 0x8d, 0x68, 0xb0, 0x84, 0xa6, 0x2e, 0xfd, 0xf6, 0x0e,
        0xa1, 0xa3, 0x59, 0xa0, 0x4c, 0x94, 0xb2, 0x0d, 0x22, 0x36, 0x58, 0x27, 0x66, 0x14,
    ])
});

/// The genesis block hash for Liquid testnet.
pub static LIQUID_TESTNET_GENESIS: std::sync::LazyLock<elements::BlockHash> = std::sync::LazyLock::new(|| {
    elements::BlockHash::from_byte_array([
        0xc1, 0xb1, 0x6a, 0xe2, 0x4f, 0x24, 0x23, 0xae, 0xa2, 0xea, 0x34, 0x55, 0x22, 0x92, 0x79, 0x3b, 0x5b, 0x5e,
        0x82, 0x99, 0x9a, 0x1e, 0xed, 0x81, 0xd5, 0x6a, 0xee, 0x52, 0x8e, 0xda, 0x71, 0xa7,
    ])
});

/// The genesis block hash for Elements regtest environments.
pub static LIQUID_REGTEST_GENESIS: std::sync::LazyLock<elements::BlockHash> = std::sync::LazyLock::new(|| {
    elements::BlockHash::from_byte_array([
        0x21, 0xca, 0xb1, 0xe5, 0xda, 0x47, 0x18, 0xea, 0x14, 0x0d, 0x97, 0x16, 0x93, 0x17, 0x02, 0x42, 0x2f, 0x0e,
        0x6a, 0xd9, 0x15, 0xc8, 0xd9, 0xb5, 0x83, 0xca, 0xc2, 0x70, 0x6b, 0x2a, 0x90, 0x00,
    ])
});

/// Sequentia's Simplicity budget: four weight units per witness byte
/// (`SIMPLICITY_BUDGET_PER_WITNESS_BYTE` in the node), and an annex of up to 100,000 bytes relays
/// on a Simplicity leaf (`MAX_STANDARD_SIMPLICITY_ANNEX_SIZE`).
pub const SEQUENTIA_SIMPLICITY_BUDGET: BudgetRule = BudgetRule {
    per_witness_byte: 4,
    max_standard_annex: 100_000,
};

/// A network this build of Simplex refuses: any but Sequentia's.
///
/// The build parses and serialises every transaction in Sequentia's encoding, in which an
/// issuance carries one more byte than in Elements', so it would read, sign and broadcast a
/// Liquid or Elements transaction with an issuance wrongly. The Liquid and Elements variants of
/// [`SimplicityNetwork`] stay, so the upstream code that names them still builds, but a signer,
/// a provider, the test context and the regtest runner refuse them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "{0:?} is not a Sequentia network. This build of Simplex speaks Sequentia's transaction encoding only, \
     which differs from Liquid's and Elements' in every issuance; use upstream Simplex for Liquid and Elements"
)]
pub struct UnsupportedNetwork(pub SimplicityNetwork);

/// The name a Sequentia mainnet node gives its chain (`-chain=sequentia`, the `chain` field of
/// `getblockchaininfo`).
pub const SEQUENTIA_MAINNET_CHAIN: &str = "sequentia";

/// The chain names of a local Sequentia test chain: the node's own regtest, and the custom
/// chains a local network is started as (`-chain=elementsregtest` by this repository's runner).
///
/// The name is not enough by itself: a chain in Bitcoin mode, which has no policy asset, is no
/// Sequentia chain under any name. The present node's `-chain=regtest` is one, the chain a local
/// network uses as its Bitcoin parent.
pub const SEQUENTIA_REGTEST_CHAINS: [&str; 3] = ["regtest", "sequentia-regtest", "elementsregtest"];

/// A chain a Sequentia node runs that this build cannot name, and so refuses.
///
/// A [`SimplicityNetwork`] decides the address prefixes, the key derivation paths and the
/// signature hashes a signer uses, so a chain is never guessed: only the testnet, known by its
/// genesis block and its policy asset together, and a chain whose name is one of
/// [`SEQUENTIA_REGTEST_CHAINS`] are recognised.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UnrecognisedChain {
    /// The node runs Sequentia mainnet, which this build does not define.
    #[error(
        "the node runs Sequentia mainnet (chain `sequentia`, genesis {genesis_hash}), which this \
         build of Simplex does not define: the mainnet's genesis block and policy asset are placeholders until \
         it launches, and it is not treated as a test chain"
    )]
    Mainnet {
        /// The genesis block hash the node reports.
        genesis_hash: elements::BlockHash,
    },

    /// The node reports the testnet's genesis block with a policy asset that is not the testnet's.
    #[error(
        "the node runs chain `{chain}` with the Sequentia testnet's genesis block but policy asset \
         {policy_asset}, which is not the testnet's: a node that contradicts itself is not taken for the testnet"
    )]
    TestnetPolicyAssetMismatch {
        /// The chain name the node reports.
        chain: String,
        /// The policy asset the node reports.
        policy_asset: elements::AssetId,
    },

    /// The node runs a chain named as a local test chain, but in Bitcoin mode.
    #[error(
        "the node runs chain `{chain}` in Bitcoin mode: it has no policy asset, and its transactions are in \
         Bitcoin's encoding. It is not a Sequentia chain; a local Sequentia chain's Bitcoin parent answers so"
    )]
    BitcoinMode {
        /// The chain name the node reports.
        chain: String,
    },

    /// The node runs a chain that is neither the testnet nor a local test chain by name.
    #[error(
        "the node runs chain `{chain}` (genesis {genesis_hash}), which is neither the Sequentia testnet nor a \
         local test chain (`regtest`, `sequentia-regtest` or `elementsregtest`)"
    )]
    Unknown {
        /// The chain name the node reports.
        chain: String,
        /// The genesis block hash the node reports.
        genesis_hash: elements::BlockHash,
    },
}

/// Represents the target network configuration for Simplicity interactions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SimplicityNetwork {
    /// Liquid mainnet.
    Liquid,
    /// Liquid testnet.
    LiquidTestnet,
    /// Local Elements Regtest environment.
    ElementsRegtest {
        /// Regtest mode `AssetId`, which is used as a default policy asset locally.
        policy_asset: elements::AssetId,
    },
    /// Custom Elements environment whose genesis is derived from its chain parameters.
    ElementsCustom {
        /// Custom network policy asset.
        policy_asset: elements::AssetId,
        /// Custom network genesis block hash.
        genesis_hash: elements::BlockHash,
    },
    /// The Sequentia testnet (`-chain=test`).
    SequentiaTestnet,
    /// A local Sequentia chain: one named in [`SEQUENTIA_REGTEST_CHAINS`], such as
    /// `elementsregtest`, whose genesis and policy asset are read from its node.
    SequentiaRegtest {
        /// The chain's policy asset. On Sequentia it is one fee asset among any the node accepts.
        policy_asset: elements::AssetId,
        /// The chain's genesis block hash.
        genesis_hash: elements::BlockHash,
    },
}

impl SimplicityNetwork {
    /// Creates a default Elements Regtest configuration.
    ///
    /// # Panics
    /// This function will panic if the provided `LIQUID_DEFAULT_REGTEST_ASSET_STR` cannot be parsed.
    #[must_use]
    pub fn default_regtest() -> Self {
        let policy_asset = elements::AssetId::from_str(LIQUID_DEFAULT_REGTEST_ASSET_STR).unwrap();
        Self::ElementsRegtest { policy_asset }
    }

    /// Names the Sequentia network a node runs from what the node reports of its chain: the
    /// chain's name (the `chain` field of `getblockchaininfo`), its genesis block hash and its
    /// policy asset.
    ///
    /// The three must agree. The testnet is known by its genesis block, under any chain name but
    /// mainnet's, and only with the testnet's own policy asset: a node that reports the testnet's
    /// genesis with another policy asset, or with none, contradicts itself and is refused. A
    /// local test chain is known by its name, one of [`SEQUENTIA_REGTEST_CHAINS`], and takes its
    /// genesis and policy asset from the node; it must have a policy asset, since a chain without
    /// one is in Bitcoin mode and its transactions are Bitcoin's. Every other chain is refused,
    /// mainnet included: this build defines no mainnet, because the node's mainnet genesis and
    /// policy asset are placeholders until the network launches. A chain named as mainnet is
    /// refused whatever else it reports, the testnet's genesis included. In particular an unknown
    /// chain is never taken for a local test chain, which would give it `ert` addresses and
    /// test-network keys.
    ///
    /// # Errors
    /// Returns [`UnrecognisedChain`] for Sequentia mainnet, for a chain with the testnet's genesis
    /// and another policy asset, for a chain in Bitcoin mode, and for any chain that is neither
    /// the testnet nor a local test chain by name.
    pub fn from_sequentia_chain(
        chain: &str,
        genesis_hash: elements::BlockHash,
        policy_asset: elements::AssetId,
    ) -> Result<Self, UnrecognisedChain> {
        // The name comes first: no genesis block and no policy asset make a chain that calls
        // itself mainnet anything else.
        if chain == SEQUENTIA_MAINNET_CHAIN {
            return Err(UnrecognisedChain::Mainnet { genesis_hash });
        }

        if genesis_hash == Self::SequentiaTestnet.genesis_block_hash() {
            // `SequentiaTestnet` carries the testnet's policy asset, so a node is given that
            // name only when it reports the same one. The null asset of Bitcoin mode fails here
            // as any other does.
            if policy_asset != Self::SequentiaTestnet.policy_asset() {
                return Err(UnrecognisedChain::TestnetPolicyAssetMismatch {
                    chain: chain.to_string(),
                    policy_asset,
                });
            }

            return Ok(Self::SequentiaTestnet);
        }

        if SEQUENTIA_REGTEST_CHAINS.contains(&chain) {
            // The node derives a policy asset for every chain in Elements mode, and reports the
            // null asset in Bitcoin mode.
            if policy_asset == elements::AssetId::from_inner(sha256::Midstate([0; 32])) {
                return Err(UnrecognisedChain::BitcoinMode {
                    chain: chain.to_string(),
                });
            }

            return Ok(Self::SequentiaRegtest {
                policy_asset,
                genesis_hash,
            });
        }

        Err(UnrecognisedChain::Unknown {
            chain: chain.to_string(),
            genesis_hash,
        })
    }

    /// Returns the policy `AssetId` associated with the current network.
    ///
    /// # Panics
    /// This function will panic if the provided `LIQUID_DEFAULT_REGTEST_ASSET_STR` cannot be parsed.
    #[must_use]
    pub fn policy_asset(&self) -> elements::AssetId {
        match self {
            Self::Liquid => elements::AssetId::from_str(LIQUID_POLICY_ASSET_STR).unwrap(),
            Self::LiquidTestnet => elements::AssetId::from_str(LIQUID_TESTNET_POLICY_ASSET_STR).unwrap(),
            Self::SequentiaTestnet => elements::AssetId::from_str(SEQUENTIA_TESTNET_POLICY_ASSET_STR).unwrap(),
            Self::ElementsRegtest { policy_asset }
            | Self::ElementsCustom { policy_asset, .. }
            | Self::SequentiaRegtest { policy_asset, .. } => *policy_asset,
        }
    }

    /// Returns the genesis block hash for the network variant.
    ///
    /// # Panics
    /// This function will panic if a built-in genesis hash constant cannot be parsed.
    #[must_use]
    pub fn genesis_block_hash(&self) -> elements::BlockHash {
        match self {
            Self::Liquid => *LIQUID_MAINNET_GENESIS,
            Self::LiquidTestnet => *LIQUID_TESTNET_GENESIS,
            Self::ElementsRegtest { .. } => *LIQUID_REGTEST_GENESIS,
            Self::SequentiaTestnet => elements::BlockHash::from_str(SEQUENTIA_TESTNET_GENESIS_STR).unwrap(),
            Self::ElementsCustom { genesis_hash, .. } | Self::SequentiaRegtest { genesis_hash, .. } => *genesis_hash,
        }
    }

    /// Whether this is a Sequentia network, the only kind this build works with.
    #[must_use]
    pub fn is_sequentia(&self) -> bool {
        matches!(self, Self::SequentiaTestnet | Self::SequentiaRegtest { .. })
    }

    /// Whether this is a local test chain, on which a block is mined at will rather than
    /// awaited.
    #[must_use]
    pub fn is_regtest(&self) -> bool {
        matches!(self, Self::ElementsRegtest { .. } | Self::SequentiaRegtest { .. })
    }

    /// Refuses any network but Sequentia's.
    ///
    /// # Errors
    /// Returns [`UnsupportedNetwork`] for Liquid and Elements networks.
    pub fn require_sequentia(&self) -> Result<(), UnsupportedNetwork> {
        if self.is_sequentia() {
            Ok(())
        } else {
            Err(UnsupportedNetwork(*self))
        }
    }

    /// Determines if the current network is the mainnet (Liquid).
    #[must_use]
    pub fn is_mainnet(&self) -> bool {
        self == &Self::Liquid
    }

    /// Whether consensus on this network accepts fees only in its policy asset.
    ///
    /// Where it does, the signer pays every fee in the policy asset. Where it does not, the
    /// signer pays in the asset it is told to, or in the one asset a transaction moves, and
    /// never falls back to the policy asset.
    #[must_use]
    pub fn fee_asset_is_fixed(&self) -> bool {
        match self {
            Self::Liquid | Self::LiquidTestnet | Self::ElementsRegtest { .. } | Self::ElementsCustom { .. } => true,
            Self::SequentiaTestnet | Self::SequentiaRegtest { .. } => false,
        }
    }

    /// The asset a send moves when it names none: the policy asset where this network has a
    /// default asset, and `None` where every send must name its asset.
    #[must_use]
    pub fn default_asset(&self) -> Option<elements::AssetId> {
        match self {
            Self::Liquid | Self::LiquidTestnet | Self::ElementsRegtest { .. } | Self::ElementsCustom { .. } => {
                Some(self.policy_asset())
            }
            // The Sequence token is one asset among equals, so nothing is sent by default.
            Self::SequentiaTestnet | Self::SequentiaRegtest { .. } => None,
        }
    }

    /// Whether the signer's default change output is confidential on this network.
    ///
    /// Where it is not, change is explicit unless the transaction spends a confidential input
    /// and has no other blinded output, in which case the change is blinded because the
    /// transaction cannot balance otherwise.
    #[must_use]
    pub fn confidential_change_by_default(&self) -> bool {
        match self {
            Self::Liquid | Self::LiquidTestnet | Self::ElementsRegtest { .. } | Self::ElementsCustom { .. } => true,
            Self::SequentiaTestnet | Self::SequentiaRegtest { .. } => false,
        }
    }

    /// Whether this network's nodes charge a confidential transaction's fee on its discounted
    /// weight. A Sequentia node does not unless started with `-acceptdiscountct=1`, so the signer
    /// charges the full weight there.
    #[must_use]
    pub fn discounted_ct_fees(&self) -> bool {
        match self {
            Self::Liquid | Self::LiquidTestnet | Self::ElementsRegtest { .. } | Self::ElementsCustom { .. } => true,
            Self::SequentiaTestnet | Self::SequentiaRegtest { .. } => false,
        }
    }

    /// How this network turns a Simplicity spend's witness into execution budget, and the
    /// largest annex it relays to raise it.
    #[must_use]
    pub fn simplicity_budget(&self) -> BudgetRule {
        match self {
            Self::Liquid | Self::LiquidTestnet | Self::ElementsRegtest { .. } | Self::ElementsCustom { .. } => {
                BudgetRule::ELEMENTS
            }
            Self::SequentiaTestnet | Self::SequentiaRegtest { .. } => SEQUENTIA_SIMPLICITY_BUDGET,
        }
    }

    /// Returns the address parameters associated with the current enum variant.
    #[must_use]
    pub const fn address_params(&self) -> &'static elements::AddressParams {
        match self {
            Self::Liquid => &elements::AddressParams::LIQUID,
            Self::LiquidTestnet => &elements::AddressParams::LIQUID_TESTNET,
            Self::SequentiaTestnet => &elements::AddressParams::SEQUENTIA_TESTNET,
            Self::ElementsRegtest { .. } | Self::ElementsCustom { .. } | Self::SequentiaRegtest { .. } => {
                &elements::AddressParams::ELEMENTS
            }
        }
    }
}

impl From<SimplicityNetwork> for NetworkKind {
    fn from(value: SimplicityNetwork) -> Self {
        (&value).into()
    }
}

impl From<&SimplicityNetwork> for NetworkKind {
    fn from(value: &SimplicityNetwork) -> Self {
        if value.is_mainnet() {
            NetworkKind::Main
        } else {
            NetworkKind::Test
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supported_networks_expose_policy_and_address_metadata() {
        let liquid = SimplicityNetwork::Liquid;
        let testnet = SimplicityNetwork::LiquidTestnet;
        let regtest = SimplicityNetwork::default_regtest();

        assert!(liquid.is_mainnet());
        assert!(!testnet.is_mainnet());
        assert!(!regtest.is_mainnet());

        for (network, asset, genesis, params) in [
            (
                liquid,
                "6f0279e9ed041c3d710a9f57d0c02928416460c4b722ae3457a11eec381c526d",
                "1466275836220db2944ca059a3a10ef6fd2ea684b0688d2c379296888a206003",
                &elements::AddressParams::LIQUID,
            ),
            (
                testnet,
                "144c654344aa716d6f3abcc1ca90e5641e4e2a7f633bc09fe3baf64585819a49",
                "a771da8e52ee6ad581ed1e9a99825e5b3b7992225534eaa2ae23244fe26ab1c1",
                &elements::AddressParams::LIQUID_TESTNET,
            ),
            (
                regtest,
                "5ac9f65c0efcc4775e0baec4ec03abdde22473cd3cf33c0419ca290e0751b225",
                "00902a6b70c2ca83b5d9c815d96a0e2f4202179316970d14ea1847dae5b1ca21",
                &elements::AddressParams::ELEMENTS,
            ),
        ] {
            assert_eq!(network.policy_asset().to_string(), asset);
            assert_eq!(network.genesis_block_hash().to_string(), genesis);
            assert_eq!(network.address_params(), params);
        }

        assert_eq!(NetworkKind::from(liquid), NetworkKind::Main);

        let sequentia = SimplicityNetwork::SequentiaTestnet;
        assert!(!sequentia.is_mainnet());
        assert!(!sequentia.fee_asset_is_fixed());
        assert!(!sequentia.confidential_change_by_default());
        assert_eq!(
            sequentia.policy_asset().to_string(),
            "c8eccacf0953e1931cd31e434d8319101cc36e6c38b0e2104d8687552fae3e40"
        );
        assert_eq!(
            sequentia.genesis_block_hash().to_string(),
            "ddd11d54c87a2bd94400fd31ce05d8e1110bb4b78e7103f738342086fc4ea92e"
        );
        assert_eq!(sequentia.address_params().bech_hrp.as_str(), "tb");
        assert_eq!(sequentia.address_params().blech_hrp.as_str(), "tsqb");
        assert_eq!(sequentia.simplicity_budget(), SEQUENTIA_SIMPLICITY_BUDGET);
        assert_eq!(sequentia.default_asset(), None);
        assert_eq!(liquid.simplicity_budget(), BudgetRule::ELEMENTS);
        assert_eq!(liquid.default_asset(), Some(liquid.policy_asset()));
        assert_eq!(NetworkKind::from(&testnet), NetworkKind::Test);
        assert_eq!(NetworkKind::from(regtest), NetworkKind::Test);
    }

    #[test]
    fn only_sequentia_networks_are_supported() {
        let sequentia_regtest = SimplicityNetwork::SequentiaRegtest {
            policy_asset: SimplicityNetwork::SequentiaTestnet.policy_asset(),
            genesis_hash: SimplicityNetwork::SequentiaTestnet.genesis_block_hash(),
        };

        for network in [SimplicityNetwork::SequentiaTestnet, sequentia_regtest] {
            assert!(network.require_sequentia().is_ok());
        }

        for network in [
            SimplicityNetwork::Liquid,
            SimplicityNetwork::LiquidTestnet,
            SimplicityNetwork::default_regtest(),
            SimplicityNetwork::ElementsCustom {
                policy_asset: SimplicityNetwork::SequentiaTestnet.policy_asset(),
                genesis_hash: SimplicityNetwork::SequentiaTestnet.genesis_block_hash(),
            },
        ] {
            let refused = network.require_sequentia().unwrap_err();
            assert_eq!(refused, UnsupportedNetwork(network));
            assert!(refused.to_string().contains("Sequentia's transaction encoding only"));
        }
    }

    /// The genesis block and policy asset of the mainnet placeholder in the node's chain
    /// parameters, which a launch replaces.
    const MAINNET_PLACEHOLDER_GENESIS: &str = "35770fd00f7a4ce6cc550b3682ca9cd5b07e2cff4f0478ac0ecaf29de5638660";

    fn local_genesis() -> elements::BlockHash {
        elements::BlockHash::from_byte_array([0x42; 32])
    }

    fn local_policy_asset() -> elements::AssetId {
        elements::AssetId::from_slice(&[0x24; 32]).unwrap()
    }

    #[test]
    fn a_local_test_chain_is_known_by_its_name() {
        for chain in ["regtest", "sequentia-regtest", "elementsregtest"] {
            assert_eq!(
                SimplicityNetwork::from_sequentia_chain(chain, local_genesis(), local_policy_asset()),
                Ok(SimplicityNetwork::SequentiaRegtest {
                    policy_asset: local_policy_asset(),
                    genesis_hash: local_genesis(),
                }),
                "{chain}"
            );
        }
    }

    #[test]
    fn the_testnet_is_known_by_its_genesis() {
        let testnet = SimplicityNetwork::SequentiaTestnet;

        // `test` is the name a testnet node reports; the genesis decides under any name but
        // mainnet's.
        for chain in ["test", "elementsregtest", "anything"] {
            assert_eq!(
                SimplicityNetwork::from_sequentia_chain(chain, testnet.genesis_block_hash(), testnet.policy_asset()),
                Ok(testnet),
                "{chain}"
            );
        }

        // The name alone does not make a chain the testnet, nor a test chain.
        assert_eq!(
            SimplicityNetwork::from_sequentia_chain("test", local_genesis(), local_policy_asset()),
            Err(UnrecognisedChain::Unknown {
                chain: "test".to_string(),
                genesis_hash: local_genesis(),
            })
        );
    }

    fn null_asset() -> elements::AssetId {
        elements::AssetId::from_slice(&[0; 32]).unwrap()
    }

    /// The testnet's genesis block named the testnet whatever policy asset came with it, so a
    /// node reporting another asset, or none, was signed for as the testnet.
    #[test]
    fn the_testnets_genesis_with_another_policy_asset_is_refused() {
        let testnet = SimplicityNetwork::SequentiaTestnet;
        let liquid_policy_asset = SimplicityNetwork::Liquid.policy_asset();

        // Under the testnet's own name, a local test chain's, and one that is neither.
        for chain in [
            "test",
            "regtest",
            "sequentia-regtest",
            "elementsregtest",
            "anything",
            "",
        ] {
            for policy_asset in [null_asset(), local_policy_asset(), liquid_policy_asset] {
                let refused =
                    SimplicityNetwork::from_sequentia_chain(chain, testnet.genesis_block_hash(), policy_asset)
                        .unwrap_err();

                assert_eq!(
                    refused,
                    UnrecognisedChain::TestnetPolicyAssetMismatch {
                        chain: chain.to_string(),
                        policy_asset,
                    },
                    "{chain:?} {policy_asset}"
                );
                assert!(refused.to_string().contains("not the testnet's"), "{refused}");
                assert!(refused.to_string().contains(&policy_asset.to_string()), "{refused}");
            }
        }
    }

    /// A chain that calls itself mainnet is mainnet, though its genesis block is the testnet's:
    /// with the testnet's policy asset, with another, and with none.
    #[test]
    fn the_testnets_genesis_under_mainnets_name_is_refused() {
        let testnet = SimplicityNetwork::SequentiaTestnet;
        let genesis_hash = testnet.genesis_block_hash();

        for policy_asset in [testnet.policy_asset(), local_policy_asset(), null_asset()] {
            assert_eq!(
                SimplicityNetwork::from_sequentia_chain("sequentia", genesis_hash, policy_asset),
                Err(UnrecognisedChain::Mainnet { genesis_hash }),
                "{policy_asset}"
            );
        }
    }

    /// The testnet's policy asset does not make a chain the testnet: the genesis does, and a
    /// local test chain may be given any policy asset.
    #[test]
    fn the_testnets_policy_asset_alone_names_no_testnet() {
        let testnet = SimplicityNetwork::SequentiaTestnet;

        assert_eq!(
            SimplicityNetwork::from_sequentia_chain("test", local_genesis(), testnet.policy_asset()),
            Err(UnrecognisedChain::Unknown {
                chain: "test".to_string(),
                genesis_hash: local_genesis(),
            })
        );
        assert_eq!(
            SimplicityNetwork::from_sequentia_chain("regtest", local_genesis(), testnet.policy_asset()),
            Ok(SimplicityNetwork::SequentiaRegtest {
                policy_asset: testnet.policy_asset(),
                genesis_hash: local_genesis(),
            })
        );
    }

    /// The node's `-chain=regtest` is a Bitcoin chain, the parent a local Sequentia chain anchors
    /// to: it answers the calls a Sequentia node does, with the null asset for a policy asset.
    #[test]
    fn a_chain_in_bitcoin_mode_is_refused_under_a_test_chain_name() {
        for chain in SEQUENTIA_REGTEST_CHAINS {
            let refused = SimplicityNetwork::from_sequentia_chain(chain, local_genesis(), null_asset()).unwrap_err();

            assert_eq!(
                refused,
                UnrecognisedChain::BitcoinMode {
                    chain: chain.to_string()
                }
            );
            assert!(refused.to_string().contains("in Bitcoin mode"));
        }
    }

    /// A mainnet node answers as any Sequentia node does. It was once taken for a local test
    /// chain, with that chain's `ert` addresses and test-network keys; it is refused instead.
    #[test]
    fn mainnet_is_refused_and_never_taken_for_a_test_chain() {
        let genesis = elements::BlockHash::from_str(MAINNET_PLACEHOLDER_GENESIS).unwrap();

        // Whatever genesis and policy asset the launch gives it, the chain's name is enough to
        // refuse it.
        for genesis_hash in [genesis, local_genesis()] {
            for policy_asset in [local_policy_asset(), null_asset()] {
                let refused =
                    SimplicityNetwork::from_sequentia_chain("sequentia", genesis_hash, policy_asset).unwrap_err();

                assert_eq!(refused, UnrecognisedChain::Mainnet { genesis_hash });
                assert!(refused.to_string().contains("Sequentia mainnet"));
                assert!(refused.to_string().contains("not treated as a test chain"));
            }
        }
    }

    #[test]
    fn an_unknown_chain_is_refused() {
        // Bitcoin-mode and Liquid chain names, a custom chain, an empty name, and names that
        // only resemble a known one: matching is exact.
        for chain in [
            "main",
            "signet",
            "liquidv1",
            "liquidv1test",
            "liquidtestnet",
            "mychain",
            "",
            "Regtest",
            "regtest ",
            "elementsregtest2",
            "sequentia-testnet",
            "Sequentia",
        ] {
            let refused =
                SimplicityNetwork::from_sequentia_chain(chain, local_genesis(), local_policy_asset()).unwrap_err();

            assert_eq!(
                refused,
                UnrecognisedChain::Unknown {
                    chain: chain.to_string(),
                    genesis_hash: local_genesis(),
                },
                "{chain:?}"
            );
            assert!(
                refused
                    .to_string()
                    .contains("neither the Sequentia testnet nor a local test chain")
            );
        }
    }

    /// No network this build signs for is a main network: there is no Sequentia mainnet variant,
    /// and the Liquid one is refused. Should one be added, its keys and addresses must follow.
    #[test]
    fn no_supported_network_is_a_main_network() {
        let regtest =
            SimplicityNetwork::from_sequentia_chain("regtest", local_genesis(), local_policy_asset()).unwrap();

        for network in [SimplicityNetwork::SequentiaTestnet, regtest] {
            assert!(network.is_sequentia());
            assert!(!network.is_mainnet());
            assert_eq!(NetworkKind::from(network), NetworkKind::Test);
        }

        assert_eq!(regtest.address_params().bech_hrp.as_str(), "ert");
        assert_eq!(
            SimplicityNetwork::SequentiaTestnet.address_params().bech_hrp.as_str(),
            "tb"
        );
    }

    #[test]
    fn only_regtest_networks_mine_on_broadcast() {
        let sequentia_regtest = SimplicityNetwork::SequentiaRegtest {
            policy_asset: SimplicityNetwork::SequentiaTestnet.policy_asset(),
            genesis_hash: SimplicityNetwork::SequentiaTestnet.genesis_block_hash(),
        };

        assert!(sequentia_regtest.is_regtest());
        assert!(SimplicityNetwork::default_regtest().is_regtest());
        assert!(!SimplicityNetwork::SequentiaTestnet.is_regtest());
        assert!(!SimplicityNetwork::Liquid.is_regtest());
    }
}
