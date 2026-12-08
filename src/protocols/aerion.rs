use anyhow::{Context, bail, ensure};
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use tokio::sync::{Mutex as AsyncMutex, RwLock};
use tracing::{error, info, warn};

mod flux;
mod runner;
mod shadowsocks;
mod users;

use crate::accounting::Accounting;
use crate::acme;
use crate::panel::{NodeConfigResponse, PanelUser};
use crate::protocols::ProtocolKind;

use super::shared::{EffectiveTlsConfig, aerion_ech_keys, effective_listen_ip, tls};

use runner::{RunningServer, spawn_running_server};
use users::{core_users, credentials_for_server, mieru_identity, split_primary};

pub struct ServerController {
    protocol: ProtocolKind,
    accounting: Arc<Accounting>,
    core: ::aerion::core::ProxyCore,
    flux_state: Option<::aerion::FluxServerState>,
    users: RwLock<Vec<PanelUser>>,
    remote: RwLock<Option<NodeConfigResponse>>,
    last_traffic: Mutex<HashMap<String, [u64; 2]>>,
    watched_tls_files: Mutex<Vec<(PathBuf, Option<(u64, SystemTime)>)>>,
    inner: AsyncMutex<Option<RunningServer>>,
}

struct AerionTlsIdentity {
    cert_path: PathBuf,
    key_path: PathBuf,
    certificates: Vec<String>,
    key: Option<String>,
}

enum BuiltServerConfig {
    Anytls(::aerion::ServerConfig),
    Flux(::aerion::FluxServerConfig),
    Hysteria2(::aerion::Hysteria2ServerConfig),
    Mieru(::aerion::MieruServerConfig),
    Sudoku(::aerion::SudokuServerConfig),
    Naive(::aerion::NaiveServerConfig),
    Shadowsocks(::aerion::ShadowsocksServerConfig),
    Trojan(::aerion::TrojanServerConfig),
    Tuic(::aerion::TuicServerConfig),
    Vless(::aerion::VlessServerConfig),
    Vmess(::aerion::VmessServerConfig),
}

impl ServerController {
    pub fn new(protocol: ProtocolKind, accounting: Arc<Accounting>) -> Self {
        let core = ::aerion::core::ProxyCore::empty();
        Self {
            protocol,
            accounting,
            flux_state: (protocol == ProtocolKind::Flux)
                .then(|| ::aerion::FluxServerState::new(core.clone(), true)),
            core,
            users: RwLock::new(Vec::new()),
            remote: RwLock::new(None),
            last_traffic: Mutex::new(HashMap::new()),
            watched_tls_files: Mutex::new(Vec::new()),
            inner: AsyncMutex::new(None),
        }
    }

    pub fn protocol(&self) -> ProtocolKind {
        self.protocol
    }

    pub async fn apply_remote_config(&self, remote: &NodeConfigResponse) -> anyhow::Result<()> {
        ignore_unmapped_routing_and_fallbacks(self.protocol.as_str(), remote);
        *self.remote.write().await = Some(remote.clone());
        self.restart().await
    }

    pub async fn replace_users(&self, users: &[PanelUser]) -> anyhow::Result<()> {
        self.flush_traffic().await?;
        self.accounting.replace_users(users);
        let active = users
            .iter()
            .map(|user| user.id.to_string())
            .collect::<HashSet<_>>();
        self.last_traffic
            .lock()
            .expect("Aerion traffic lock poisoned")
            .retain(|uid, _| active.contains(uid));
        let previous_users = {
            let mut guard = self.users.write().await;
            let previous = guard.clone();
            *guard = users.to_vec();
            previous
        };

        let remote = self.remote.read().await.clone();
        let Some(remote) = remote else {
            return Ok(());
        };
        let core_users = core_users(self.protocol, &remote, users)?;
        let mut inner = self.inner.lock().await;
        if users.is_empty() {
            self.stop_locked(&mut inner).await;
            self.core.replace_users(Vec::new())?;
            return Ok(());
        }
        if inner.is_some() {
            if protocol_requires_listener_user_reload(self.protocol)
                && credentials_changed(self.protocol, &remote, &previous_users, users)
            {
                info!(
                    protocol = self.protocol.as_str(),
                    "user credentials changed for protocol requiring listener restart; restarting runtime"
                );
                drop(inner);
                return self.restart().await;
            }
            self.core.replace_users(core_users)?;
            return Ok(());
        }
        drop(inner);
        self.restart().await
    }

    pub async fn refresh_runtime_assets(&self) -> anyhow::Result<()> {
        let remote = self.remote.read().await.clone();
        if let Some(remote) = remote
            && let Ok(tls) = EffectiveTlsConfig::from_remote(&remote)
            && let tls::TlsMaterialSource::Acme {
                cert_path,
                key_path,
                config,
            } = &tls.source
        {
            acme::ensure_certificate(config, cert_path, key_path)
                .await
                .context("refresh ACME certificate")?;
        }
        let watched = self
            .watched_tls_files
            .lock()
            .expect("watched TLS files lock poisoned")
            .clone();
        if watched.is_empty() {
            return Ok(());
        }
        for (path, previous) in &watched {
            if file_fingerprint(path).await != *previous {
                info!(
                    protocol = self.protocol.as_str(),
                    path = %path.display(),
                    "certificate file changed on disk; reloading runtime"
                );
                return self.restart().await;
            }
        }
        Ok(())
    }

    pub async fn flush_traffic(&self) -> anyhow::Result<()> {
        let snapshots = self.core.snapshot().await;
        let mut last = self
            .last_traffic
            .lock()
            .expect("Aerion traffic lock poisoned");
        let active = snapshots
            .iter()
            .map(|snapshot| snapshot.user_id.clone())
            .collect::<HashSet<_>>();
        for snapshot in snapshots {
            let uid = snapshot
                .user_id
                .parse::<i64>()
                .with_context(|| format!("parse Aerion user id {}", snapshot.user_id))?;
            let previous = last.entry(snapshot.user_id).or_insert([0, 0]);
            let upload = snapshot.upload_bytes.saturating_sub(previous[0]);
            let download = snapshot.download_bytes.saturating_sub(previous[1]);
            previous[0] = snapshot.upload_bytes;
            previous[1] = snapshot.download_bytes;
            let counter = self.accounting.traffic_counter(uid);
            counter.record_upload(upload);
            counter.record_download(download);
        }
        last.retain(|uid, _| active.contains(uid));
        Ok(())
    }

    pub async fn snapshot_alive(&self) -> anyhow::Result<HashMap<i64, Vec<String>>> {
        let mut alive = HashMap::new();
        for snapshot in self.core.snapshot().await {
            if snapshot.online_ip_list.is_empty() {
                continue;
            }
            let uid = snapshot
                .user_id
                .parse::<i64>()
                .with_context(|| format!("parse Aerion user id {}", snapshot.user_id))?;
            let ips = snapshot
                .online_ip_list
                .into_iter()
                .map(normalize_ip)
                .collect::<Vec<_>>();
            alive.insert(uid, ips);
        }
        Ok(alive)
    }

    pub async fn shutdown(&self) {
        if let Err(error) = self.flush_traffic().await {
            error!(protocol = self.protocol.as_str(), %error, "flush Aerion traffic before shutdown failed");
        }
        self.stop().await;
        self.core.cancel_all_sessions();
    }

    pub async fn ensure_running(&self) -> anyhow::Result<()> {
        let inner = self.inner.lock().await;
        if let Some(server) = inner.as_ref() {
            ensure!(
                !server.handles.iter().any(|handle| handle.is_finished()),
                "protocol listener exited during configuration change"
            );
        }
        Ok(())
    }

    async fn restart(&self) -> anyhow::Result<()> {
        let mut inner = self.inner.lock().await;
        let remote = self.remote.read().await.clone();
        let users = self.users.read().await.clone();
        let Some(remote) = remote else {
            return Ok(());
        };
        if users.is_empty() {
            self.stop_locked(&mut inner).await;
            self.watched_tls_files
                .lock()
                .expect("watched TLS files lock poisoned")
                .clear();
            self.core.replace_users(Vec::new())?;
            return Ok(());
        }

        let config = build_server_config(self.protocol, &remote, &users).await?;
        let watched = collect_watched_tls_files(&config).await;
        let core_users = core_users(self.protocol, &remote, &users)?;
        self.stop_listeners_locked(&mut inner, self.protocol == ProtocolKind::Flux)
            .await;
        self.core.replace_users(core_users)?;
        *inner = Some(spawn_running_server(
            self.protocol,
            config,
            self.core.clone(),
            self.flux_state.clone(),
        )?);
        *self
            .watched_tls_files
            .lock()
            .expect("watched TLS files lock poisoned") = watched;
        info!(
            protocol = self.protocol.as_str(),
            "Aerion protocol runtime task started"
        );
        Ok(())
    }

    async fn stop(&self) {
        let mut inner = self.inner.lock().await;
        self.stop_locked(&mut inner).await;
    }

    async fn stop_locked(&self, inner: &mut Option<RunningServer>) {
        self.stop_listeners_locked(inner, false).await;
    }

    async fn stop_listeners_locked(
        &self,
        inner: &mut Option<RunningServer>,
        preserve_sessions: bool,
    ) {
        let old = inner.take();
        if let Some(old) = old {
            if let Some(stop) = &old.stop {
                stop.stop();
            }
            if !preserve_sessions {
                self.core.cancel_all_sessions();
            }
            for mut handle in old.handles {
                if old.stop.is_some()
                    && let Ok(res) = tokio::time::timeout(Duration::from_secs(2), &mut handle).await
                {
                    if let Err(error) = res
                        && !error.is_cancelled()
                    {
                        error!(protocol = self.protocol.as_str(), %error, "Aerion server task join failed during stop");
                    }
                    continue;
                }
                handle.abort();
                if let Err(error) = handle.await
                    && !error.is_cancelled()
                {
                    error!(protocol = self.protocol.as_str(), %error, "Aerion server task join failed during stop");
                }
            }
        }
    }
}

async fn build_server_config(
    protocol: ProtocolKind,
    remote: &NodeConfigResponse,
    users: &[PanelUser],
) -> anyhow::Result<BuiltServerConfig> {
    match protocol {
        ProtocolKind::Anytls => build_anytls_config(remote, users).await,
        ProtocolKind::Flux => flux::build_config(remote, users).await,
        ProtocolKind::Hysteria2 => build_hysteria2_config(remote, users).await,
        ProtocolKind::Mieru => build_mieru_config(remote, users),
        ProtocolKind::Sudoku => {
            let options = serde_json::from_value::<::aerion::SudokuOptions>(
                remote
                    .sudoku
                    .clone()
                    .context("Sudoku node is missing sudoku settings")?,
            )?;
            options.validate()?;
            let (key, users) = split_primary(credentials_for_server(protocol, users)?)?;
            Ok(BuiltServerConfig::Sudoku(::aerion::SudokuServerConfig {
                listen: effective_listen_ip(remote)
                    .parse::<IpAddr>()
                    .map(|ip| SocketAddr::new(ip, remote.server_port))?,
                key,
                users,
                options,
            }))
        }
        ProtocolKind::Naive => build_naive_config(remote, users).await,
        ProtocolKind::Shadowsocks => shadowsocks::build_config(remote, users),
        ProtocolKind::Trojan => build_trojan_config(remote, users).await,
        ProtocolKind::Tuic => build_tuic_config(remote, users).await,
        ProtocolKind::Vless => build_vless_config(remote, users).await,
        ProtocolKind::Vmess => build_vmess_config(remote, users).await,
    }
}

async fn build_anytls_config(
    remote: &NodeConfigResponse,
    users: &[PanelUser],
) -> anyhow::Result<BuiltServerConfig> {
    require_tcp_network(remote, "AnyTLS")?;
    let tls = tls_config(remote)?;
    ensure!(
        tls.reality.is_none(),
        "REALITY settings are not valid for AnyTLS nodes"
    );
    ignore_unsupported_field("anytls", "alpn", !tls.alpn.is_empty());
    let identity = aerion_tls_identity(&tls, "AnyTLS").await?;
    Ok(BuiltServerConfig::Anytls(::aerion::ServerConfig {
        listen: listen_addr(remote)?,
        password: String::new(),
        users: credentials_for_server(ProtocolKind::Anytls, users)?,
        cert_path: identity.cert_path,
        key_path: identity.key_path,
        certificates: identity.certificates,
        key: identity.key,
        padding_scheme: if remote.padding_scheme.is_empty() {
            ::aerion::padding::PaddingScheme::default_lines()
        } else {
            remote.padding_scheme.clone()
        },
        heartbeat_interval_secs: heartbeat_interval_secs(remote)?,
        ech: aerion_ech_keys(&tls, false)?,
    }))
}

async fn build_hysteria2_config(
    remote: &NodeConfigResponse,
    users: &[PanelUser],
) -> anyhow::Result<BuiltServerConfig> {
    validate_hysteria2_remote(remote)?;
    let tls = tls_config(remote)?;
    ensure!(
        tls.reality.is_none(),
        "HY2 does not support REALITY TLS mode"
    );
    let identity = aerion_tls_identity(&tls, "Hysteria2").await?;
    let (obfs, obfs_password) = hysteria2_obfs(remote)?;
    let auth_timeout = remote.auth_timeout.trim();
    let auth_timeout = if auth_timeout.is_empty() {
        ::aerion::config::default_hy2_auth_timeout_secs()
    } else {
        auth_timeout
            .strip_suffix('s')
            .unwrap_or(auth_timeout)
            .parse::<u64>()
            .context("parse Hysteria2 auth timeout seconds")?
    };
    ensure!(auth_timeout > 0, "Hysteria2 auth timeout must be positive");
    Ok(BuiltServerConfig::Hysteria2(
        ::aerion::Hysteria2ServerConfig {
            listen: listen_addr(remote)?,
            password: String::new(),
            users: credentials_for_server(ProtocolKind::Hysteria2, users)?,
            cert_path: identity.cert_path,
            key_path: identity.key_path,
            certificates: identity.certificates,
            key: identity.key,
            obfs,
            obfs_password,
            upload_bandwidth: remote.up_mbps.as_ref().map(value_to_u64).transpose()?,
            udp: hysteria2_udp_enabled(&remote.udp_relay_mode),
            cc_rx: hysteria2_cc_rx(remote.up_mbps.as_ref(), remote.ignore_client_bandwidth)?,
            congestion_control: remote.congestion_control.clone(),
            auth_timeout: Duration::from_secs(auth_timeout),
        },
    ))
}

fn build_mieru_config(
    remote: &NodeConfigResponse,
    users: &[PanelUser],
) -> anyhow::Result<BuiltServerConfig> {
    ignore_mieru_unused_fields(remote);
    let users = users
        .iter()
        .map(|user| {
            let identity = mieru_identity(user).ok_or_else(|| {
                anyhow::anyhow!("Mieru user {} is missing password/uuid", user.id)
            })?;
            Ok(::aerion::MieruUser::password(identity, identity))
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    Ok(BuiltServerConfig::Mieru(::aerion::MieruServerConfig {
        listen: listen_addr(remote)?,
        username: String::new(),
        password: String::new(),
        users,
        mtu: 0,
        user_hint_mandatory: false,
        transport: mieru_underlay(remote),
        traffic_pattern: mieru_traffic_pattern(remote)?,
    }))
}

async fn build_naive_config(
    remote: &NodeConfigResponse,
    users: &[PanelUser],
) -> anyhow::Result<BuiltServerConfig> {
    validate_naive_remote(remote)?;
    let tls = tls_config(remote)?;
    ensure!(
        tls.reality.is_none(),
        "REALITY settings are not valid for Naive nodes"
    );
    let identity = aerion_tls_identity(&tls, "Naive").await?;
    let (primary, extra) = split_primary(credentials_for_server(ProtocolKind::Naive, users)?)?;
    let (username, password) = primary
        .split_once(':')
        .with_context(|| format!("Naive primary credential must be username:password"))?;
    Ok(BuiltServerConfig::Naive(::aerion::NaiveServerConfig {
        listen: listen_addr(remote)?,
        username: username.to_string(),
        password: password.to_string(),
        users: extra,
        cert_path: identity.cert_path,
        key_path: identity.key_path,
        certificates: identity.certificates,
        key: identity.key,
        udp_over_tcp: !is_disabled(&remote.udp_relay_mode),
        tcp: true,
        quic: naive_quic_enabled(remote)?,
        quic_congestion_control: if remote.congestion_control.trim().is_empty() {
            ::aerion::naive::default_naive_quic_congestion_control()
        } else {
            remote.congestion_control.clone()
        },
    }))
}

async fn build_trojan_config(
    remote: &NodeConfigResponse,
    users: &[PanelUser],
) -> anyhow::Result<BuiltServerConfig> {
    validate_trojan_remote(remote)?;
    let transport = vless_transport(remote)?;
    let tls = tls_config(remote)?;
    ensure!(
        tls.reality.is_none(),
        "Aerion Trojan server does not support REALITY TLS mode"
    );
    let identity = aerion_tls_identity(&tls, "Trojan").await?;
    Ok(BuiltServerConfig::Trojan(::aerion::TrojanServerConfig {
        listen: listen_addr(remote)?,
        password: String::new(),
        users: credentials_for_server(ProtocolKind::Trojan, users)?,
        cert_path: identity.cert_path,
        key_path: identity.key_path,
        certificates: identity.certificates,
        key: identity.key,
        transport,
        ech: aerion_ech_keys(&tls, false)?,
        fallback: ::aerion::TrojanServerConfig::default_fallback(),
    }))
}

async fn build_tuic_config(
    remote: &NodeConfigResponse,
    users: &[PanelUser],
) -> anyhow::Result<BuiltServerConfig> {
    validate_tuic_remote(remote)?;
    let tls = tls_config(remote)?;
    ensure!(
        tls.reality.is_none(),
        "TUIC does not support REALITY TLS mode"
    );
    let identity = aerion_tls_identity(&tls, "TUIC").await?;
    let users = users
        .iter()
        .map(|user| {
            let uuid = user.uuid.trim();
            let password = user.password.trim();
            ensure!(!uuid.is_empty(), "TUIC user {} is missing uuid", user.id);
            ensure!(
                !password.is_empty(),
                "TUIC user {} is missing password",
                user.id
            );
            Ok(format!("{uuid}:{password}"))
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    Ok(BuiltServerConfig::Tuic(::aerion::TuicServerConfig {
        listen: listen_addr(remote)?,
        uuid: String::new(),
        password: String::new(),
        users,
        cert_path: identity.cert_path,
        key_path: identity.key_path,
        certificates: identity.certificates,
        key: identity.key,
        udp: !is_disabled(&remote.udp_relay_mode),
        congestion_control: remote.congestion_control.clone(),
        alpn_protocols: remote.alpn.clone(),
        heartbeat_interval_secs: heartbeat_interval_secs(remote)?,
    }))
}

async fn build_vless_config(
    remote: &NodeConfigResponse,
    users: &[PanelUser],
) -> anyhow::Result<BuiltServerConfig> {
    validate_vless_remote(remote)?;
    let credentials = credentials_for_server(ProtocolKind::Vless, users)?;
    let (user_id, rest) = split_primary(credentials)?;
    let transport = vless_transport(remote)?;
    let tls = if vless_tls_enabled(remote) {
        Some(tls_config(remote)?)
    } else {
        None
    };
    let (cert_path, key_path, certificates, key, reality) = match tls.as_ref() {
        Some(tls) if tls.reality.is_some() => (
            PathBuf::new(),
            PathBuf::new(),
            Vec::new(),
            None,
            Some(reality_config(tls, &transport)?),
        ),
        Some(tls) => {
            let identity = aerion_tls_identity(tls, "VLESS").await?;
            (
                identity.cert_path,
                identity.key_path,
                identity.certificates,
                identity.key,
                None,
            )
        }
        None => (PathBuf::new(), PathBuf::new(), Vec::new(), None, None),
    };
    let has_reality = reality.is_some();
    Ok(BuiltServerConfig::Vless(::aerion::VlessServerConfig {
        listen: listen_addr(remote)?,
        user_id,
        users: rest,
        tls: tls.is_some() && !has_reality,
        cert_path,
        key_path,
        certificates,
        key,
        flow: remote.flow.trim().to_string(),
        reality,
        transport,
        ech: match tls.as_ref() {
            Some(tls) => aerion_ech_keys(tls, has_reality)?,
            None => None,
        },
    }))
}

async fn build_vmess_config(
    remote: &NodeConfigResponse,
    users: &[PanelUser],
) -> anyhow::Result<BuiltServerConfig> {
    validate_vmess_remote(remote, users)?;
    let credentials = credentials_for_server(ProtocolKind::Vmess, users)?;
    let (user_id, rest) = split_primary(credentials)?;
    let transport = vless_transport(remote)?;
    let tls = if remote.tls_mode() == 1 {
        Some(tls_config(remote)?)
    } else {
        None
    };
    let (cert_path, key_path, certificates, key) = if let Some(tls) = tls.as_ref() {
        let identity = aerion_tls_identity(&tls, "VMess").await?;
        (
            Some(identity.cert_path),
            Some(identity.key_path),
            identity.certificates,
            identity.key,
        )
    } else {
        (None, None, Vec::new(), None)
    };
    Ok(BuiltServerConfig::Vmess(::aerion::VmessServerConfig {
        listen: listen_addr(remote)?,
        user_id,
        users: rest,
        tls: remote.tls_mode() == 1,
        cert_path,
        key_path,
        certificates,
        key,
        transport,
        ech: match tls.as_ref() {
            Some(tls) => aerion_ech_keys(tls, false)?,
            None => None,
        },
    }))
}

fn ignore_mieru_unused_fields(remote: &NodeConfigResponse) {
    const PROTOCOL: &str = "mieru";
    ignore_unsupported_field(PROTOCOL, "tls", remote.tls_mode() != 0);
    ignore_unsupported_field(
        PROTOCOL,
        "tlsSettings",
        remote.tls_settings.is_configured() || remote.tls_settings.has_reality_key_material(),
    );
    ignore_unsupported_field(
        PROTOCOL,
        "realitySettings",
        remote.reality_settings.is_configured(),
    );
    ignore_unsupported_field(PROTOCOL, "cert_config", remote.cert_config.is_some());
    ignore_unsupported_field(
        PROTOCOL,
        "networkSettings",
        configured_value(remote.network_settings.as_ref()),
    );
    ignore_unsupported_field(
        PROTOCOL,
        "multiplex",
        configured_value(remote.multiplex.as_ref()),
    );
}

fn ignore_unmapped_routing_and_fallbacks(protocol: &str, remote: &NodeConfigResponse) {
    ignore_unsupported_field(
        protocol,
        "routes",
        !remote.routes.is_empty()
            || !remote.custom_outbounds.is_empty()
            || !remote.custom_routes.is_empty(),
    );
    ignore_unsupported_field(
        protocol,
        "fallback",
        configured_value(remote.fallback.as_ref())
            || configured_value(remote.fallbacks.as_ref())
            || configured_value(remote.fallback_for_alpn.as_ref()),
    );
}

fn require_tcp_network(remote: &NodeConfigResponse, protocol: &str) -> anyhow::Result<()> {
    let network = remote.network.trim().to_ascii_lowercase();
    ignore_unsupported_field(
        protocol,
        "network",
        !network.is_empty() && network != "tcp" && network != "raw",
    );
    ignore_unsupported_field(
        protocol,
        "networkSettings",
        configured_value(remote.network_settings.as_ref()),
    );
    ignore_unsupported_field(
        protocol,
        "transport",
        configured_value(remote.transport.as_ref()),
    );
    Ok(())
}

fn validate_hysteria2_remote(remote: &NodeConfigResponse) -> anyhow::Result<()> {
    let network = remote.network.trim().to_ascii_lowercase();
    ignore_unsupported_field(
        "hysteria2",
        "network",
        !network.is_empty() && !matches!(network.as_str(), "udp" | "quic" | "hysteria2" | "hy2"),
    );
    ignore_unsupported_field("hysteria2", "udp_over_stream", remote.udp_over_stream);
    ignore_unsupported_field("hysteria2", "multiplex", remote.multiplex_enabled());
    ignore_unsupported_field(
        "hysteria2",
        "masquerade",
        configured_value(remote.masquerade.as_ref()),
    );
    if let Some(version) = &remote.version {
        let version = value_to_u64(version).context("parse HY2 version")?;
        ensure!(version == 2, "HY2 only supports hysteria version 2");
    }
    Ok(())
}

fn validate_naive_remote(remote: &NodeConfigResponse) -> anyhow::Result<()> {
    let network = remote.network.trim().to_ascii_lowercase();
    ensure!(
        network.is_empty()
            || matches!(
                network.as_str(),
                "tcp" | "raw" | "http" | "https" | "h2" | "quic" | "h3" | "http3"
            ),
        "Naive network must be empty, tcp/raw/http/https/h2 or quic/h3/http3"
    );
    ignore_unsupported_field("naive", "multiplex", remote.multiplex_enabled());
    ignore_unsupported_field("naive", "udp_over_stream", remote.udp_over_stream);
    ignore_unsupported_field(
        "naive",
        "networkSettings",
        configured_value(remote.network_settings.as_ref()),
    );
    Ok(())
}

fn validate_trojan_remote(remote: &NodeConfigResponse) -> anyhow::Result<()> {
    ensure!(
        !matches!(remote.tls_mode(), 2),
        "Aerion Trojan server does not support REALITY TLS mode"
    );
    ignore_unsupported_field(
        "trojan",
        "realitySettings",
        remote.reality_settings.is_configured() || remote.tls_settings.has_reality_key_material(),
    );
    Ok(())
}

fn validate_tuic_remote(remote: &NodeConfigResponse) -> anyhow::Result<()> {
    let network = remote.network.trim().to_ascii_lowercase();
    ignore_unsupported_field(
        "tuic",
        "network",
        !network.is_empty() && !matches!(network.as_str(), "udp" | "quic" | "tuic"),
    );
    ignore_unsupported_field("tuic", "udp_over_stream", remote.udp_over_stream);
    ignore_unsupported_field("tuic", "multiplex", remote.multiplex_enabled());
    ignore_unsupported_field("tuic", "zero_rtt_handshake", remote.zero_rtt_handshake);
    Ok(())
}

fn validate_vless_remote(remote: &NodeConfigResponse) -> anyhow::Result<()> {
    if !matches!(remote.tls_mode(), 0 | 1 | 2) {
        bail!(
            "Xboard tls mode {} is not supported for VLESS nodes",
            remote.tls_mode()
        );
    }
    ignore_unsupported_field(
        "vless",
        "tlsSettings",
        remote.tls_mode() == 0 && remote.tls_settings.is_configured(),
    );
    let packet_encoding = remote.packet_encoding.trim();
    ensure!(
        packet_encoding.is_empty()
            || packet_encoding.eq_ignore_ascii_case("none")
            || packet_encoding.eq_ignore_ascii_case("xudp"),
        "unsupported VLESS packet_encoding {packet_encoding}"
    );
    ignore_unsupported_field(
        "vless",
        "decryption",
        !remote.decryption.trim().is_empty() && !remote.decryption.eq_ignore_ascii_case("none"),
    );
    Ok(())
}

fn validate_vmess_remote(remote: &NodeConfigResponse, users: &[PanelUser]) -> anyhow::Result<()> {
    if !matches!(remote.tls_mode(), 0 | 1) {
        bail!(
            "Xboard tls mode {} is not supported for VMess nodes",
            remote.tls_mode()
        );
    }
    ignore_unsupported_field(
        "vmess",
        "realitySettings",
        remote.reality_settings.is_configured() || remote.tls_settings.has_reality_key_material(),
    );
    ignore_unsupported_field(
        "vmess",
        "tlsSettings",
        remote.tls_mode() == 0 && remote.tls_settings.is_configured(),
    );
    ignore_unsupported_field(
        "vmess",
        "alterId",
        users.iter().any(|user| user.alter_id > 0),
    );
    Ok(())
}

fn tls_config(remote: &NodeConfigResponse) -> anyhow::Result<EffectiveTlsConfig> {
    EffectiveTlsConfig::from_remote(remote)
}

async fn aerion_tls_identity(
    config: &EffectiveTlsConfig,
    protocol: &str,
) -> anyhow::Result<AerionTlsIdentity> {
    match &config.source {
        tls::TlsMaterialSource::Files {
            cert_path,
            key_path,
        } => Ok(AerionTlsIdentity {
            cert_path: cert_path.clone(),
            key_path: key_path.clone(),
            certificates: Vec::new(),
            key: None,
        }),
        tls::TlsMaterialSource::Acme {
            cert_path,
            key_path,
            config,
        } => {
            acme::ensure_certificate(config, cert_path, key_path)
                .await
                .context("ensure ACME certificate")?;
            Ok(AerionTlsIdentity {
                cert_path: cert_path.clone(),
                key_path: key_path.clone(),
                certificates: Vec::new(),
                key: None,
            })
        }
        tls::TlsMaterialSource::Inline { .. } | tls::TlsMaterialSource::SelfSigned { .. } => {
            let (cert_pem, key_pem) = tls::load_source_materials(&config.source).await?;
            Ok(AerionTlsIdentity {
                cert_path: PathBuf::new(),
                key_path: PathBuf::new(),
                certificates: vec![
                    String::from_utf8(cert_pem).with_context(|| {
                        format!("{protocol} certificate PEM is not valid UTF-8")
                    })?,
                ],
                key: Some(
                    String::from_utf8(key_pem).with_context(|| {
                        format!("{protocol} private key PEM is not valid UTF-8")
                    })?,
                ),
            })
        }
    }
}

fn reality_config(
    tls: &EffectiveTlsConfig,
    transport: &::aerion::vless_transport::VlessTransportConfig,
) -> anyhow::Result<::aerion::RealityServerConfig> {
    let Some(reality) = tls.reality.as_ref() else {
        bail!("VLESS REALITY config is missing");
    };
    Ok(::aerion::RealityServerConfig {
        server_name: reality.server_name.clone(),
        server_port: reality.server_port,
        server_names: reality.server_names.clone(),
        private_key: reality.private_key,
        short_ids: reality.short_ids.clone(),
        alpn_protocols: transport.alpn_protocols(),
        max_time_diff_secs: 0,
        max_client_version: None,
        fallback_limit: ::aerion::RealityFallbackLimit::default(),
    })
}

fn vless_transport(
    remote: &NodeConfigResponse,
) -> anyhow::Result<::aerion::vless_transport::VlessTransportConfig> {
    let object = remote.network_settings.as_ref().and_then(Value::as_object);
    let path = string_field(object, &["path"]);
    let host = string_field(object, &["host", "Host"])
        .or_else(|| header_value(object, "host"))
        .or_else(|| {
            let host = remote.host.trim();
            (!host.is_empty()).then(|| host.to_string())
        });
    let headers = headers(object);
    let network = remote.network.trim();
    let normalized = network.to_ascii_lowercase().replace(['-', '_'], "");
    match normalized.as_str() {
        "xhttp" | "splithttp" => ::aerion::vless_transport::VlessTransportConfig::xhttp(
            path,
            host,
            headers,
            string_field(object, &["mode"]),
        ),
        _ => {
            let service_name = string_field(object, &["serviceName", "service_name"]);
            let path = if normalized == "grpc" {
                service_name
            } else {
                path
            };
            ::aerion::vless_transport::VlessTransportConfig::from_network(
                network, path, host, headers,
            )
        }
    }
}

fn string_field(object: Option<&Map<String, Value>>, names: &[&str]) -> Option<String> {
    let object = object?;
    for name in names {
        if let Some(value) = object.get(*name).and_then(value_to_string) {
            return Some(value);
        }
    }
    None
}

fn headers(object: Option<&Map<String, Value>>) -> Vec<(String, String)> {
    let Some(headers) = object
        .and_then(|object| object.get("headers"))
        .and_then(Value::as_object)
    else {
        return Vec::new();
    };
    headers
        .iter()
        .filter_map(|(key, value)| value_to_string(value).map(|value| (key.clone(), value)))
        .collect()
}

fn header_value(object: Option<&Map<String, Value>>, name: &str) -> Option<String> {
    headers(object)
        .into_iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value)
}

fn value_to_string(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.trim().to_string()).filter(|text| !text.is_empty()),
        Value::Number(number) => Some(number.to_string()),
        Value::Bool(value) => Some(value.to_string()),
        _ => None,
    }
}

fn listen_addr(remote: &NodeConfigResponse) -> anyhow::Result<SocketAddr> {
    let ip = effective_listen_ip(remote)
        .parse::<IpAddr>()
        .with_context(|| format!("parse listen_ip {}", effective_listen_ip(remote)))?;
    Ok(SocketAddr::new(ip, remote.server_port))
}

fn heartbeat_interval_secs(remote: &NodeConfigResponse) -> anyhow::Result<u64> {
    let heartbeat = remote.heartbeat.trim();
    if heartbeat.is_empty() {
        return Ok(::aerion::config::default_heartbeat_interval_secs());
    }
    let heartbeat = heartbeat
        .parse::<u64>()
        .context("parse heartbeat interval seconds")?;
    ensure!(heartbeat > 0, "heartbeat interval must be positive");
    Ok(heartbeat)
}

fn hysteria2_obfs(remote: &NodeConfigResponse) -> anyhow::Result<(Option<String>, Option<String>)> {
    let xboard_obfs = remote.is_obfs;
    let Some(obfs) = remote.obfs.as_ref() else {
        if xboard_obfs {
            let mut password = remote.obfs_password.trim();
            if password.is_empty() {
                password = remote.server_key.trim();
            }
            ensure!(
                !password.is_empty(),
                "HY2 salamander obfs password is required"
            );
            return Ok((Some("salamander".to_string()), Some(password.to_string())));
        }
        ensure!(
            remote.obfs_password.trim().is_empty(),
            "HY2 obfs password requires salamander obfs"
        );
        return Ok((None, None));
    };
    if !crate::panel::json_value_is_enabled(obfs) {
        ensure!(!xboard_obfs, "HY2 is_obfs requires salamander obfs");
        ensure!(
            remote.obfs_password.trim().is_empty(),
            "HY2 obfs password requires salamander obfs"
        );
        return Ok((None, None));
    }
    let obfs_type = match obfs {
        Value::String(text) => text.trim(),
        Value::Object(object) => object
            .get("type")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or_default(),
        _ => "",
    };
    ensure!(
        obfs_type.eq_ignore_ascii_case("salamander"),
        "HY2 obfs must be salamander"
    );
    let mut password = remote.obfs_password.trim();
    if password.is_empty() {
        password = remote.server_key.trim();
    }
    ensure!(
        !password.is_empty(),
        "HY2 salamander obfs password is required"
    );
    Ok((Some("salamander".to_string()), Some(password.to_string())))
}

fn hysteria2_udp_enabled(value: &str) -> bool {
    !is_disabled(value)
}

fn naive_quic_enabled(remote: &NodeConfigResponse) -> anyhow::Result<bool> {
    let network = remote.network.trim().to_ascii_lowercase();
    if matches!(network.as_str(), "quic" | "h3" | "http3") {
        return Ok(true);
    }
    if network.is_empty() || matches!(network.as_str(), "tcp" | "raw" | "http" | "https" | "h2") {
        return Ok(false);
    }
    bail!("unsupported Naive network {network}")
}

fn hysteria2_cc_rx(value: Option<&Value>, ignore_client_bandwidth: bool) -> anyhow::Result<String> {
    if ignore_client_bandwidth {
        return Ok("auto".to_string());
    }
    let Some(value) = value else {
        return Ok("0".to_string());
    };
    Ok(value_to_u64(value)?.saturating_mul(125_000).to_string())
}

fn mieru_underlay(remote: &NodeConfigResponse) -> ::aerion::MieruTransport {
    match parse_mieru_transport_value(remote.transport.as_ref()) {
        MieruTransportParse::Tcp => return ::aerion::MieruTransport::Tcp,
        MieruTransportParse::Udp => return ::aerion::MieruTransport::Udp,
        MieruTransportParse::Absent => {}
        MieruTransportParse::Unsupported => {
            ignore_unsupported_field("mieru", "transport", true);
        }
    }
    match remote.network.trim().to_ascii_lowercase().as_str() {
        "" | "tcp" | "raw" => ::aerion::MieruTransport::Tcp,
        "udp" => ::aerion::MieruTransport::Udp,
        _ => {
            ignore_unsupported_field("mieru", "network", true);
            ::aerion::MieruTransport::Tcp
        }
    }
}

enum MieruTransportParse {
    Absent,
    Tcp,
    Udp,
    Unsupported,
}

fn parse_mieru_transport_value(value: Option<&Value>) -> MieruTransportParse {
    if value.is_some_and(|value| !crate::panel::json_value_is_enabled(value)) {
        return MieruTransportParse::Absent;
    }
    match value {
        None | Some(Value::Null) => MieruTransportParse::Absent,
        Some(Value::String(text))
            if text.trim().is_empty() || text.trim().eq_ignore_ascii_case("tcp") =>
        {
            MieruTransportParse::Tcp
        }
        Some(Value::String(text)) if text.trim().eq_ignore_ascii_case("udp") => {
            MieruTransportParse::Udp
        }
        Some(Value::Object(object)) => match object
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "" | "tcp" => MieruTransportParse::Tcp,
            "udp" => MieruTransportParse::Udp,
            _ => MieruTransportParse::Unsupported,
        },
        Some(_) => MieruTransportParse::Unsupported,
    }
}

fn mieru_traffic_pattern(
    remote: &NodeConfigResponse,
) -> anyhow::Result<Option<::aerion::MieruTrafficPattern>> {
    ::aerion::MieruTrafficPattern::parse_pair(
        Some(remote.traffic_pattern.trim()).filter(|value| !value.is_empty()),
        Some(remote.nonce_pattern.trim()).filter(|value| !value.is_empty()),
    )
    .context("parse Mieru traffic pattern")
}

fn value_to_u64(value: &Value) -> anyhow::Result<u64> {
    match value {
        Value::Number(number) => number
            .as_u64()
            .context("value must be a non-negative integer"),
        Value::String(text) => text.trim().parse::<u64>().context("parse decimal integer"),
        _ => bail!("value must be a number or decimal string"),
    }
}

pub(super) fn ignore_unsupported_field(protocol: &str, field: &str, configured: bool) {
    if configured {
        warn!(protocol, field, "ignoring unsupported panel field");
    }
}

fn configured_value(value: Option<&Value>) -> bool {
    value.is_some_and(crate::panel::json_value_is_enabled)
}

fn is_disabled(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "" | "false" | "off" | "no" | "none" | "disabled"
    )
}

fn vless_tls_enabled(remote: &NodeConfigResponse) -> bool {
    remote.tls_mode() != 0
}

fn normalize_ip(ip: String) -> String {
    ip.trim_start_matches("::ffff:").to_string()
}

pub(super) fn protocol_requires_listener_user_reload(protocol: ProtocolKind) -> bool {
    matches!(
        protocol,
        ProtocolKind::Mieru
            | ProtocolKind::Naive
            | ProtocolKind::Shadowsocks
            | ProtocolKind::Tuic
            | ProtocolKind::Vmess
    )
}

pub(super) fn credentials_changed(
    protocol: ProtocolKind,
    remote: &NodeConfigResponse,
    previous_users: &[PanelUser],
    current_users: &[PanelUser],
) -> bool {
    let old_creds = match core_users(protocol, remote, previous_users) {
        Ok(users) => users,
        Err(_) => return true,
    };
    let new_creds = match core_users(protocol, remote, current_users) {
        Ok(users) => users,
        Err(_) => return true,
    };
    if old_creds.len() != new_creds.len() {
        return true;
    }
    let mut old_pairs: Vec<(&str, &str)> = old_creds
        .iter()
        .map(|u| (u.id.as_str(), u.credential.as_str()))
        .collect();
    let mut new_pairs: Vec<(&str, &str)> = new_creds
        .iter()
        .map(|u| (u.id.as_str(), u.credential.as_str()))
        .collect();
    old_pairs.sort_unstable();
    new_pairs.sort_unstable();
    old_pairs != new_pairs
}

async fn file_fingerprint(path: &std::path::Path) -> Option<(u64, SystemTime)> {
    let meta = tokio::fs::metadata(path).await.ok()?;
    let modified = meta.modified().ok()?;
    Some((meta.len(), modified))
}

async fn collect_watched_tls_files(
    config: &BuiltServerConfig,
) -> Vec<(PathBuf, Option<(u64, SystemTime)>)> {
    // File-backed identities must be watched for every TLS listener. Inline and
    // generated identities have empty paths and are deliberately excluded.
    let mut paths = Vec::new();
    let mut add_pair = |cert: Option<&PathBuf>, key: Option<&PathBuf>| {
        for path in [cert, key].into_iter().flatten() {
            if !path.as_os_str().is_empty() && !paths.contains(path) {
                paths.push(path.clone());
            }
        }
    };
    match config {
        BuiltServerConfig::Anytls(cfg) => add_pair(Some(&cfg.cert_path), Some(&cfg.key_path)),
        BuiltServerConfig::Hysteria2(cfg) => add_pair(Some(&cfg.cert_path), Some(&cfg.key_path)),
        BuiltServerConfig::Naive(cfg) => add_pair(Some(&cfg.cert_path), Some(&cfg.key_path)),
        BuiltServerConfig::Trojan(cfg) => add_pair(Some(&cfg.cert_path), Some(&cfg.key_path)),
        BuiltServerConfig::Tuic(cfg) => add_pair(Some(&cfg.cert_path), Some(&cfg.key_path)),
        BuiltServerConfig::Vless(cfg) if cfg.tls => {
            add_pair(Some(&cfg.cert_path), Some(&cfg.key_path));
        }
        BuiltServerConfig::Vmess(cfg) if cfg.tls => {
            add_pair(cfg.cert_path.as_ref(), cfg.key_path.as_ref());
        }
        BuiltServerConfig::Flux(cfg) => {
            for listener in &cfg.listeners {
                if let Some(material) = &listener.tls_material {
                    add_pair(material.cert_path.as_ref(), material.key_path.as_ref());
                }
            }
        }
        BuiltServerConfig::Mieru(_)
        | BuiltServerConfig::Shadowsocks(_)
        | BuiltServerConfig::Sudoku(_)
        | BuiltServerConfig::Vless(_)
        | BuiltServerConfig::Vmess(_) => {}
    }
    let mut out = Vec::with_capacity(paths.len());
    for path in paths {
        let fp = file_fingerprint(&path).await;
        out.push((path, fp));
    }
    out
}

#[cfg(test)]
mod tests;
