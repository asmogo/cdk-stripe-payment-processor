use std::collections::HashMap;
use std::pin::Pin;

use async_trait::async_trait;
use cdk_common::nuts::MeltQuoteState;
use cdk_common::payment::{
    CreateIncomingPaymentResponse, Event, IncomingPaymentOptions,
    MakePaymentResponse as CdkMakePaymentResponse,
    OutgoingPaymentOptions,
    PaymentIdentifier, PaymentQuoteResponse as CdkPaymentQuoteResponse,
    SettingsResponse, WaitPaymentResponse,
};
use cdk_common::{Amount, CurrencyUnit};
use futures_core::Stream;
use tokio::sync::mpsc;

use crate::settings::Config;
use crate::stripe::payment_request::StripePayoutRequest;
use crate::stripe::StripeProvider;

pub struct StripeBackend {
    stripe: StripeProvider,
}

impl StripeBackend {
    pub fn new(cfg: Config) -> anyhow::Result<Self> {
        let stripe = StripeProvider::new(cfg.stripe.clone())?;
        Ok(Self { stripe })
    }

    pub fn stripe(&self) -> &StripeProvider {
        &self.stripe
    }
}

#[async_trait]
impl cdk_common::payment::MintPayment for StripeBackend {
    type Err = cdk_common::payment::Error;

    async fn get_settings(&self) -> Result<SettingsResponse, Self::Err> {
        Ok(SettingsResponse {
            unit: "usd".to_string(),
            bolt11: None,
            bolt12: None,
            custom: HashMap::from([("stripe".to_string(), "{\"sandbox\":true}".to_string())]),
        })
    }

    async fn create_incoming_payment_request(
        &self,
        _unit: &CurrencyUnit,
        options: IncomingPaymentOptions,
    ) -> Result<CreateIncomingPaymentResponse, Self::Err> {
        let mut amount_cents: i64 = 0;
        let mut extra_json: Option<serde_json::Value> = None;

        match options {
            IncomingPaymentOptions::Bolt11(opts) => {
                amount_cents = Into::<u64>::into(opts.amount) as i64;
            }
            IncomingPaymentOptions::Bolt12(opts) => {
                if let Some(amount) = opts.amount {
                    amount_cents = Into::<u64>::into(amount) as i64;
                }
            }
            IncomingPaymentOptions::Custom(opts) => {
                amount_cents = Into::<u64>::into(opts.amount) as i64;
                extra_json = opts.extra_json.and_then(|s| serde_json::from_str(&s).ok());
            }
        }

        let mut metadata = HashMap::new();
        metadata.insert("unit".to_string(), "usd".to_string());
        metadata.insert("amount_cents".to_string(), amount_cents.to_string());

        let intent = self
            .stripe
            .rest()
            .create_payment_intent(
                amount_cents,
                "usd",
                None,
                None,
                Some("automatic"),
                Some(&metadata),
                Some(true),
                None,
            )
            .await
            .map_err(|e| cdk_common::payment::Error::Custom(e.to_string()))?;

        let payment_state = self.stripe.payment_state();
        let _rx = payment_state
            .register_waiter(&intent.id)
            .await
            .map_err(|e| cdk_common::payment::Error::Custom(e.to_string()))?;

        tracing::debug!(
            payment_intent_id = %intent.id,
            "Registered payment waiter for new payment intent"
        );

        Ok(CreateIncomingPaymentResponse {
            request_lookup_id: PaymentIdentifier::CustomId(intent.id.clone()),
            request: intent.client_secret.unwrap_or_else(|| intent.id.clone()),
            expiry: None,
            extra_json,
        })
    }

    async fn get_payment_quote(
        &self,
        _unit: &CurrencyUnit,
        options: OutgoingPaymentOptions,
    ) -> Result<CdkPaymentQuoteResponse, Self::Err> {
        let payout_request = match options {
            OutgoingPaymentOptions::Bolt11(opts) => {
                StripePayoutRequest::decode(&opts.bolt11.to_string()).map_err(|e| {
                    cdk_common::payment::Error::Custom(format!("Failed to decode payment request: {}", e))
                })?
            }
            OutgoingPaymentOptions::Bolt12(opts) => {
                StripePayoutRequest::decode(&opts.offer.to_string()).map_err(|e| {
                    cdk_common::payment::Error::Custom(format!("Failed to decode payment request: {}", e))
                })?
            }
            OutgoingPaymentOptions::Custom(opts) => {
                StripePayoutRequest::decode(&opts.request).map_err(|e| {
                    cdk_common::payment::Error::Custom(format!("Failed to decode payment request: {}", e))
                })?
            }
        };

        payout_request.validate().map_err(|e| {
            cdk_common::payment::Error::Custom(format!("Invalid payment request: {}", e))
        })?;

        let quote_store = self.stripe.quote_store();
        let quote = quote_store
            .create_quote(payout_request.clone(), format!("{:?}", payout_request))
            .await
            .map_err(|e| cdk_common::payment::Error::Custom(format!("Failed to create quote: {}", e)))?;

        let fee_msats = quote.fee_cents as u64 * 10;

        tracing::debug!(
            quote_id = %quote.quote_id,
            amount_cents = quote.payment_request.amount_cents,
            fee_cents = quote.fee_cents,
            method = ?quote.payment_request.method,
            "Created payment quote"
        );

        Ok(CdkPaymentQuoteResponse {
            request_lookup_id: Some(PaymentIdentifier::CustomId(quote.quote_id)),
            amount: Amount::new(quote.payment_request.amount_cents as u64, CurrencyUnit::Usd),
            fee: Amount::new(fee_msats, CurrencyUnit::Msat),
            state: MeltQuoteState::Unpaid,
        })
    }

    async fn make_payment(
        &self,
        _unit: &CurrencyUnit,
        options: OutgoingPaymentOptions,
    ) -> Result<CdkMakePaymentResponse, Self::Err> {
        let payout_request = match options {
            OutgoingPaymentOptions::Bolt11(opts) => {
                StripePayoutRequest::decode(&opts.bolt11.to_string()).map_err(|e| {
                    cdk_common::payment::Error::Custom(format!("Failed to decode payment request: {}", e))
                })?
            }
            OutgoingPaymentOptions::Bolt12(opts) => {
                StripePayoutRequest::decode(&opts.offer.to_string()).map_err(|e| {
                    cdk_common::payment::Error::Custom(format!("Failed to decode payment request: {}", e))
                })?
            }
            OutgoingPaymentOptions::Custom(opts) => {
                StripePayoutRequest::decode(&opts.request).map_err(|e| {
                    cdk_common::payment::Error::Custom(format!("Failed to decode payment request: {}", e))
                })?
            }
        };

        let mut metadata = HashMap::new();
        metadata.insert(
            "amount_cents".to_string(),
            payout_request.clone().amount_cents.to_string(),
        );
        for (k, v) in payout_request.clone().metadata {
            metadata.insert(k.clone(), v.clone());
        }

        let idempotency_key = format!("quote_{}", payout_request.payment_id.clone());

        let transfer = self
            .stripe
            .rest()
            .create_transfer(
                payout_request.clone().amount_cents,
                payout_request.clone().currency.as_str(),
                &payout_request.clone().destination,
                payout_request.clone().description.as_deref(),
                Some(&metadata),
                Some("card"),
                Some(&idempotency_key),
            )
            .await
            .map_err(|e| cdk_common::payment::Error::Custom(format!("create transfer failed: {}", e)))?;

        tracing::debug!(
            transfer_id = %transfer.id,
            "Quote marked as executed"
        );

        let payout_state = self.stripe.payout_state();
        let _rx = payout_state
            .register_waiter(&transfer.id)
            .await
            .map_err(|e| cdk_common::payment::Error::Custom(format!("failed to register transfer waiter: {}", e)))?;

        tracing::debug!(transfer_id = %transfer.id, "Registered transfer waiter for new transfer");

        Ok(CdkMakePaymentResponse {
            payment_lookup_id: PaymentIdentifier::CustomId(transfer.id.clone()),
            payment_proof: Some(transfer.id),
            status: MeltQuoteState::Paid,
            total_spent: Amount::new(payout_request.amount_cents as u64, CurrencyUnit::Usd),
        })
    }

    async fn check_incoming_payment_status(
        &self,
        payment_identifier: &PaymentIdentifier,
    ) -> Result<Vec<WaitPaymentResponse>, Self::Err> {
        let intent_id = match payment_identifier {
            PaymentIdentifier::CustomId(id) => id.clone(),
            _ => {
                return Err(cdk_common::payment::Error::Custom(
                    "Expected payment intent ID".to_string(),
                ))
            }
        };

        let intent = self
            .stripe
            .rest()
            .retrieve_intent(&intent_id)
            .await
            .map_err(|e| cdk_common::payment::Error::Custom(format!("retrieve payment intent failed: {}", e)))?;

        if intent.status == "succeeded" {
            Ok(vec![WaitPaymentResponse {
                payment_identifier: payment_identifier.clone(),
                payment_amount: Amount::new(intent.amount as u64, CurrencyUnit::Usd),
                payment_id: intent.id,
            }])
        } else {
            Ok(vec![])
        }
    }

    async fn check_outgoing_payment(
        &self,
        payment_identifier: &PaymentIdentifier,
    ) -> Result<CdkMakePaymentResponse, Self::Err> {
        let transfer_id = match payment_identifier {
            PaymentIdentifier::CustomId(id) => id.clone(),
            _ => {
                return Err(cdk_common::payment::Error::Custom(
                    "Expected transfer ID".to_string(),
                ))
            }
        };

        let transfer = self
            .stripe
            .rest()
            .retrieve_transfer(&transfer_id)
            .await
            .map_err(|e| cdk_common::payment::Error::Custom(format!("retrieve transfer failed: {}", e)))?;

        let status = if transfer.reversed.unwrap_or(false) {
            MeltQuoteState::Failed
        } else {
            MeltQuoteState::Paid
        };

        let payment_proof = if !transfer.reversed.unwrap_or(false) {
            Some(transfer.id.clone())
        } else {
            None
        };

        Ok(CdkMakePaymentResponse {
            payment_lookup_id: payment_identifier.clone(),
            payment_proof,
            status,
            total_spent: Amount::new(transfer.amount as u64, CurrencyUnit::Usd),
        })
    }

    async fn wait_payment_event(
        &self,
    ) -> Result<Pin<Box<dyn Stream<Item = Event> + Send>>, Self::Err> {
        let mut rx = self.stripe.payment_state().subscribe();
        let (tx, rx_stream) = mpsc::channel(128);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    update = rx.recv() => {
                        match update {
                            Ok(msg) => {
                                tracing::debug!(
                                    payment_intent_id = %msg.payment_intent_id,
                                    status = ?msg.status,
                                    "Received payment status update from broadcast"
                                );
                                if let crate::stripe::payment_state::PaymentStatus::Succeeded { amount, currency: _ } = msg.status {
                                    if amount <= 0 || msg.payment_intent_id.is_empty() {
                                        tracing::debug!("Skipping invalid payment update (amount: {}, id: '{}')", amount, msg.payment_intent_id);
                                        continue;
                                    }
                                    let event = Event::PaymentReceived(WaitPaymentResponse {
                                        payment_identifier: PaymentIdentifier::CustomId(msg.payment_intent_id.clone()),
                                        payment_amount: Amount::new(amount as u64, CurrencyUnit::Usd),
                                        payment_id: msg.payment_intent_id,
                                    });

                                    if tx.send(event).await.is_err() {
                                        tracing::debug!("WaitIncomingPayment stream closed by client");
                                        break;
                                    }
                                }
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                                break;
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                                continue;
                            }
                        }
                    }
                    _ = tokio::task::yield_now() => {
                        continue;
                    }
                }
            }
        });

        Ok(Box::pin(tokio_stream::wrappers::ReceiverStream::new(rx_stream)))
    }

    fn is_wait_invoice_active(&self) -> bool {
        false
    }

    fn cancel_wait_invoice(&self) {}
}
