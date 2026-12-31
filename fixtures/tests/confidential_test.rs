use simplex::simplicityhl::elements::AssetId;

use simplex::signer::Signer;
use simplex::transaction::partial_input::IssuanceInput;
use simplex::transaction::{FinalTransaction, PartialInput, PartialOutput, RequiredSignature};

fn make_confidential_to_bob(alice: &Signer, bob: &Signer, asset: AssetId) -> anyhow::Result<()> {
    let mut ft = FinalTransaction::new();

    ft.add_output(
        PartialOutput::new(bob.get_address().script_pubkey(), 1000, asset)
            .with_blinding_key(bob.get_blinding_public_key()),
    );

    let tx_receipt = alice.broadcast(&ft)?;
    println!("Broadcast: {}", tx_receipt);

    Ok(())
}

fn issue_confidential_to_alice(alice: &Signer, bob: &Signer) -> anyhow::Result<()> {
    let utxos = bob.get_utxos()?;

    let mut ft = FinalTransaction::new();

    let issuance_details = ft.add_issuance_input(
        PartialInput::new(utxos[0].clone()),
        IssuanceInput::new_issuance(1000, 100, [1u8; 32]),
        RequiredSignature::NativeEcdsa,
    );

    ft.add_output(
        PartialOutput::new(alice.get_address().script_pubkey(), 1000, issuance_details.asset_id)
            .with_blinding_key(alice.get_blinding_public_key()),
    );
    ft.add_output(
        PartialOutput::new(
            alice.get_address().script_pubkey(),
            100,
            issuance_details.inflation_asset_id,
        )
        .with_blinding_key(alice.get_blinding_public_key()),
    );

    let tx_receipt = bob.broadcast(&ft)?;
    println!("Broadcast: {}", tx_receipt);

    Ok(())
}

#[simplex::test]
fn confidential_test(context: simplex::TestContext) -> anyhow::Result<()> {
    let seq = context.get_network().policy_asset();
    let alice = context.get_default_signer();
    let bob = context.random_signer().with_fee_asset(seq);

    make_confidential_to_bob(alice, &bob, seq)?;
    issue_confidential_to_alice(alice, &bob)?;

    // spend confidential
    let tx_receipt = bob.send_asset(alice.get_address().script_pubkey(), 50, seq)?;
    println!("Broadcast: {}", tx_receipt);

    Ok(())
}
