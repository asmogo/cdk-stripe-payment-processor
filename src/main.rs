mod server;
mod settings;
mod stripe;
mod webhook_server;

use std::{fs, path::Path};
use std::sync::Arc;

use anyhow::Result;
use cdk_payment_processor::PaymentProcessorServer;
use tracing_subscriber::EnvFilter;

use crate::server::StripeBackend;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env().add_directive("info".parse().unwrap()))
        .init();

    let cfg = settings::Config::from_env();

    if cfg.stripe.api_key.is_empty() {
        tracing::error!("STRIPE_API_KEY not set; exiting");
        return Ok(());
    }
    tracing::info!("Starting Stripe payment processor");

    let backend = Arc::new(StripeBackend::new(cfg.clone())?);

    if !cfg.stripe.webhook_secret.is_empty() {
        let webhook_port = cfg.server_port + 1;
        let payment_state = backend.stripe().payment_state();
        let payout_state = backend.stripe().payout_state();
        let webhook_secret = cfg.stripe.webhook_secret.clone();
        let tolerance_seconds = cfg.stripe.webhook_tolerance_seconds;

        tokio::spawn(async move {
            if let Err(e) = webhook_server::run_webhook_server(
                webhook_port,
                payment_state,
                payout_state,
                webhook_secret,
                tolerance_seconds,
            )
            .await
            {
                tracing::error!("Webhook server failed: {}", e);
            }
        });

        tracing::info!(
            webhook_port = webhook_port,
            "Webhook HTTP server starting on port {}",
            webhook_port
        );
    } else {
        tracing::warn!("Webhook secret not configured - webhook server will not start");
    }

    tracing::info!(
        "Starting CDK Payment Processor server on {}:{}",
        cfg.server_addr,
        cfg.server_port
    );

    let tls_dir = if cfg.tls_enable {
        Some(std::path::PathBuf::from(&cfg.tls_cert_path).parent().unwrap().to_path_buf())
    } else {
        None
    };

    let mut server = PaymentProcessorServer::new(
        backend,
        &cfg.server_addr,
        cfg.server_port,
    )?;

    if cfg.tls_enable {
        let cert_path = Path::new(&cfg.tls_cert_path);
        let key_path = Path::new(&cfg.tls_key_path);
        let ca_path = {
            let stem = cert_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("cert");
            let ca_file = format!("{stem}.ca.pem");
            cert_path.with_file_name(ca_file)
        };

        if !cert_path.exists() || !key_path.exists() {
            tracing::warn!(
                cert = %cert_path.display(),
                key = %key_path.display(),
                "TLS enabled but certificate or key not found; generating CA and server certificate"
            );
            if let Some(parent) = cert_path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            if let Some(parent) = key_path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            if let Some(parent) = ca_path.parent() {
                let _ = fs::create_dir_all(parent);
            }

            let mut ca_params = rcgen::CertificateParams::default();
            ca_params
                .distinguished_name
                .push(rcgen::DnType::CommonName, "CDK Stripe Dev CA");
            ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            ca_params.key_usages = vec![
                rcgen::KeyUsagePurpose::KeyCertSign,
                rcgen::KeyUsagePurpose::CrlSign,
                rcgen::KeyUsagePurpose::DigitalSignature,
            ];
            let ca_cert = rcgen::Certificate::from_params(ca_params).expect("generate CA cert");

            let mut server_params =
                rcgen::CertificateParams::new(vec!["localhost".into(), "127.0.0.1".into()]);
            server_params
                .distinguished_name
                .push(rcgen::DnType::CommonName, "localhost");
            server_params
                .distinguished_name
                .push(rcgen::DnType::CommonName, "127.0.0.1");
            server_params
                .extended_key_usages
                .push(rcgen::ExtendedKeyUsagePurpose::ServerAuth);

            let server_cert =
                rcgen::Certificate::from_params(server_params).expect("generate server cert");
            let server_cert_pem = server_cert
                .serialize_pem_with_signer(&ca_cert)
                .expect("serialize server cert pem");
            let server_key_pem = server_cert.serialize_private_key_pem();
            let ca_cert_pem = ca_cert.serialize_pem().expect("serialize ca pem");

            fs::write(&cert_path, server_cert_pem).expect("write server cert pem");
            fs::write(&key_path, server_key_pem).expect("write server key pem");
            fs::write(&ca_path, ca_cert_pem).expect("write ca cert pem");
        }

        if let Some(tls) = tls_dir {
            server.start(Some(tls)).await?;
        } else {
            server.start(None).await?;
        }
    } else {
        server.start(None).await?;
    }

    tokio::signal::ctrl_c().await?;

    server.stop().await?;
    tracing::info!("Server stopped gracefully");

    Ok(())
}
