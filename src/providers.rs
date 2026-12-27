//! Product-independent adapters for explicitly trusted, digest-pinned connections.
use std::{collections::BTreeMap, sync::Arc, time::Duration};

use anyhow::{Context, Result, ensure};
use serde::Serialize;
use svod_kernel::{
    AppState,
    domain::settings::Settings,
    jobs::JobQueue,
    mailer::Mailer,
    platform::{Platform, Port},
    plugin::{Plugin, PluginDep, PluginManifest},
};
use svod_plugin_auth::{
    OidcPlugin,
    oidc::{ConfigSource, OidcConfig, ProviderConfig, ProviderRevision},
};
use svod_plugin_notifications::{DeliveryChannels, EmailNotificationsPlugin};
use svod_plugin_protocol::v3::{Delivery, delivery::Kind};
use uuid::Uuid;

use crate::{Connection, Registry, manifest::identifier};

mod channels;
use channels::Channels;

const MAIL_HANDLER: &str = "deliver_mail";

struct Binding {
    id: String,
    digest: String,
}

impl Binding {
    fn parse(value: &str) -> Result<Self> {
        let (id, digest) = value
            .split_once('@')
            .context("expected connection@digest")?;
        ensure!(
            identifier(id) && digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid connection id or package digest"
        );
        Ok(Self {
            id: id.into(),
            digest: digest.to_ascii_lowercase(),
        })
    }

    fn accepts(&self, id: &str, digest: &str) -> bool {
        id == self.id && digest == self.digest
    }

    fn resolve(&self, registry: &Registry) -> Option<Arc<Connection>> {
        let snapshot = registry.snapshot();
        let connection = snapshot.connections.get(&self.id)?;
        self.accepts(&connection.id, &connection.digest)
            .then(|| connection.clone())
    }
}

struct Provider<I> {
    registry: Arc<Registry>,
    binding: Arc<Binding>,
    identity: I,
}

#[async_trait::async_trait]
impl ConfigSource for Provider<Arc<str>> {
    async fn current(&self, known: Option<ProviderRevision>) -> Option<ProviderConfig> {
        let connection = self.binding.resolve(&self.registry)?;
        let settings = connection.settings.initial();
        if connection.package != "oidc" || settings.get("issuer")?.as_str()? != &*self.identity {
            return None;
        }
        self.registry.ensure_current(&connection).await.ok()?;
        let revision = connection.launch_id;
        if known == Some(revision) {
            return Some(ProviderConfig::Unchanged);
        }
        Some(ProviderConfig::Changed {
            revision,
            config: OidcConfig::from_provider_settings(settings).ok()?,
        })
    }
}

/// Private system calls never receive a host callback token.
async fn send_private(
    connection: &Connection,
    handler: &str,
    payload: impl Serialize,
) -> Result<()> {
    let id = Uuid::new_v4().to_string();
    let delivery = Delivery {
        id: id.clone(),
        source: "system".into(),
        name: handler.into(),
        kind: Kind::Command as i32,
        payload_json: serde_json::to_vec(&payload)?,
        ..Default::default()
    };
    let response = connection.client.deliver(delivery, &id).await?;
    ensure!(response.is_null(), "invalid provider reply");
    Ok(())
}

#[derive(Clone)]
struct MailIdentity {
    sender: Arc<str>,
    host: Arc<str>,
}

#[derive(Serialize)]
struct Mail<'a> {
    to: &'a str,
    subject: &'a str,
    text: &'a str,
    html: Option<&'a str>,
}

impl Provider<MailIdentity> {
    fn connection(&self) -> Option<Arc<Connection>> {
        let connection = self.binding.resolve(&self.registry)?;
        let settings = connection.settings.initial();
        (connection.package == "mail"
            && settings.get("from")?.as_str()? == &*self.identity.sender
            && settings
                .get("host")?
                .as_str()?
                .eq_ignore_ascii_case(&self.identity.host)
            && !connection.services.commands.contains(MAIL_HANDLER)
            && connection.queries.is_empty())
        .then_some(connection)
    }

    async fn deliver(&self, mail: Mail<'_>) -> Result<()> {
        let connection = self
            .connection()
            .context("bound mail provider is unavailable")?;
        self.registry.ensure_current(&connection).await?;
        svod_plugin_sdk::with_rpc_timeout(
            Duration::from_secs(20),
            send_private(&connection, MAIL_HANDLER, mail),
        )
        .await
        .map_err(|_| anyhow::anyhow!("mail provider did not confirm delivery"))
    }
}

#[async_trait::async_trait]
impl Mailer for Provider<MailIdentity> {
    fn configured(&self, _: &Settings) -> bool {
        self.connection().is_some()
    }

    async fn send(&self, _: &Settings, to: &str, subject: &str, text: &str) -> Result<()> {
        self.deliver(Mail {
            to,
            subject,
            text,
            html: None,
        })
        .await
    }

    async fn send_html(
        &self,
        _: &Settings,
        to: &str,
        subject: &str,
        text: &str,
        html: &str,
    ) -> Result<()> {
        self.deliver(Mail {
            to,
            subject,
            text,
            html: Some(html),
        })
        .await
    }
}

struct IntegrationPorts {
    oidc: Option<(Arc<Binding>, Arc<str>)>,
    mail: Option<(Arc<Binding>, MailIdentity)>,
    channels: Arc<Channels>,
}

#[async_trait::async_trait]
impl Plugin for IntegrationPorts {
    fn manifest(&self) -> PluginManifest {
        const AUTH: &str = <dyn ConfigSource>::NAME;
        const MAIL: &str = <dyn Mailer>::NAME;
        const SINKS: &str = <dyn DeliveryChannels>::NAME;
        let provides: &'static [&'static str] = match (
            self.oidc.is_some(),
            self.mail.is_some(),
            !self.channels.0.is_empty(),
        ) {
            (true, true, true) => &[AUTH, MAIL, SINKS],
            (true, true, false) => &[AUTH, MAIL],
            (true, false, true) => &[AUTH, SINKS],
            (true, false, false) => &[AUTH],
            (false, true, true) => &[MAIL, SINKS],
            (false, true, false) => &[MAIL],
            (false, false, true) => &[SINKS],
            (false, false, false) => &[],
        };
        PluginManifest {
            id: "integration-ports",
            name: "Trusted integration providers",
            version: env!("CARGO_PKG_VERSION"),
            kernel: "0.4",
            deps: &[PluginDep {
                id: "plugin-host",
                version: "0.1",
            }],
            default_enabled: true,
            requires: &[Registry::NAME, <dyn JobQueue>::NAME],
            provides,
            features: &[],
        }
    }

    async fn provide_ports(&self, platform: &mut Platform) -> Result<()> {
        let registry = platform.require::<Registry>();
        if let Some((binding, identity)) = &self.oidc {
            platform.provide::<dyn ConfigSource>(Arc::new(Provider {
                registry: registry.clone(),
                binding: binding.clone(),
                identity: identity.clone(),
            }));
        }
        if let Some((binding, identity)) = &self.mail {
            platform.provide::<dyn Mailer>(Arc::new(Provider {
                registry,
                binding: binding.clone(),
                identity: identity.clone(),
            }));
        }
        if !self.channels.0.is_empty() {
            platform.provide::<dyn DeliveryChannels>(self.channels.clone());
        }
        Ok(())
    }

    fn wire(&self, state: &AppState) {
        if !self.channels.0.is_empty() {
            self.channels.wire(state);
        }
    }

    fn routes(&self) -> axum::Router<AppState> {
        axum::Router::new()
    }
}

fn pin<I>(name: &str, identity: impl FnOnce() -> Option<I>) -> Option<(Arc<Binding>, I)> {
    let raw = std::env::var_os(name)?;
    if let Some(binding) = raw.to_str().and_then(|value| Binding::parse(value).ok())
        && let Some(identity) = identity()
    {
        return Some((Arc::new(binding), identity));
    }
    tracing::warn!(name, "Invalid provider binding or identity pin; disabled");
    None
}

/// Register only explicitly bound adapters. The product supplies its environment namespace.
pub fn plugins(prefix: &str) -> Vec<Box<dyn Plugin>> {
    let identity = |suffix: &str| {
        let value = std::env::var(format!("{prefix}_{suffix}")).ok()?;
        (!value.is_empty() && value.trim() == value).then(|| Arc::<str>::from(value))
    };
    let oidc = pin(&format!("{prefix}_OIDC_PROVIDER"), || {
        identity("OIDC_ISSUER")
    });
    let mail = pin(&format!("{prefix}_MAIL_PROVIDER"), || {
        Some(MailIdentity {
            sender: identity("MAIL_FROM")?,
            host: identity("MAIL_SMTP_HOST")?,
        })
    });
    let channels = identity("NOTIFICATION_PROVIDERS")
        .map(|value| {
            Channels::parse(&value).unwrap_or_else(|_| {
                tracing::warn!("Invalid notification binding list; external channels disabled");
                Channels(BTreeMap::new())
            })
        })
        .unwrap_or_default();
    let mut plugins: Vec<Box<dyn Plugin>> = Vec::new();
    if oidc.is_some() {
        plugins.push(Box::new(OidcPlugin));
    }
    if mail.is_some() {
        plugins.push(Box::new(EmailNotificationsPlugin));
    }
    if oidc.is_some() || mail.is_some() || !channels.0.is_empty() {
        plugins.push(Box::new(IntegrationPorts {
            oidc,
            mail,
            channels: Arc::new(channels),
        }));
    }
    plugins
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binding_rejects_bad_digests_and_cannot_follow_a_replaced_package() -> Result<()> {
        let digest = "ab".repeat(32);
        let binding = Binding::parse(&format!("corporate@{}", digest.to_uppercase()))?;
        assert!(binding.accepts("corporate", &digest));
        assert!(!binding.accepts("other", &digest));
        assert!(!binding.accepts("corporate", &"ba".repeat(32)));
        assert!(Binding::parse("corporate").is_err());
        assert!(Binding::parse(&format!("../corporate@{digest}")).is_err());
        assert!(Binding::parse(&format!("corporate@{digest}@other")).is_err());
        Ok(())
    }
}
