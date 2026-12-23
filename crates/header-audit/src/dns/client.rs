//! The clients that ask: first the DNS servers of the system over UDP, and when their
//! answer is cut, the same servers over TCP and the servers of the domain itself.
//!
//! Home routers are often the DNS server of a computer, and many of them cut a long
//! answer and take no question over TCP. A large domain has long lists of TXT records, so
//! without another way its SPF record could not be read there.

use super::{Answer, own_servers};
use hickory_resolver::{
    TokioResolver,
    config::{
        NameServerConfig, ProtocolConfig, ResolveHosts, ResolverConfig, ResolverOpts,
        ServerOrderingStrategy,
    },
    lookup::Lookup,
    net::{NetError, runtime::TokioRuntimeProvider},
    proto::rr::{Name, RData, RecordType},
    system_conf::read_system_conf,
};
use std::{net::Ipv4Addr, sync::Arc, time::Duration};
use tokio::{task::JoinSet, time::timeout};

/// Time one server gets to answer once.
const SERVER_TIME: Duration = Duration::from_secs(2);
/// Time the servers of the system get for the long answer before the servers of the
/// domain are asked too.
const HEAD_START: Duration = Duration::from_secs(1);

/// Makes a client for DNS servers by their addresses.
type Direct = Arc<dyn Fn(&[Ipv4Addr]) -> Option<TokioResolver> + Send + Sync>;

#[derive(Clone)]
pub(super) struct Clients {
    /// The servers of the system. A cut answer is an error here, never a short answer.
    pub(super) short: TokioResolver,
    /// The same servers over TCP, which has room for any answer.
    pub(super) long: TokioResolver,
    pub(super) direct: Direct,
}

impl Clients {
    /// Clients for the servers of the system, or none when they cannot be read.
    pub(super) fn of_the_system() -> Option<Self> {
        let (config, mut options) = read_system_conf().ok()?;
        options.timeout = SERVER_TIME;
        options.attempts = 2;
        Self::new(&config, &options, Arc::new(direct))
    }

    /// Clients for the servers of `config`, with the times and repeats of `options`.
    pub(super) fn new(
        config: &ResolverConfig,
        options: &ResolverOpts,
        direct: Direct,
    ) -> Option<Self> {
        let client = |tcp: bool| {
            let mut config = config.clone();
            for server in &mut config.name_servers {
                server
                    .connections
                    .retain(|connection| matches!(connection.protocol, ProtocolConfig::Tcp) == tcp);
            }
            build(config, options.clone())
        };
        Some(Self {
            short: client(false)?,
            long: client(true)?,
            direct,
        })
    }

    pub(super) async fn ask<T: Send + 'static>(
        &self,
        name: Name,
        kind: RecordType,
        pick: fn(&RData) -> Option<T>,
    ) -> Answer<T> {
        match self.short.lookup(name.clone(), kind).await {
            Err(NetError::Truncated) => self.ask_for_long(name, kind, pick).await,
            found => read(found, kind, pick),
        }
    }

    /// The first answer from the servers of the system over TCP or, after their head
    /// start, from the servers of the domain.
    async fn ask_for_long<T: Send + 'static>(
        &self,
        name: Name,
        kind: RecordType,
        pick: fn(&RData) -> Option<T>,
    ) -> Answer<T> {
        let mut ways = JoinSet::new();
        let (long, asked) = (self.long.clone(), name.clone());
        ways.spawn(async move { read(long.lookup(asked, kind).await, kind, pick) });
        if let Ok(Some(Ok(answer))) = timeout(HEAD_START, ways.join_next()).await
            && !matches!(answer, Answer::Unknown)
        {
            return answer;
        }
        let clients = self.clone();
        ways.spawn(async move { own_servers::ask(&clients, name, kind, pick).await });
        while let Some(done) = ways.join_next().await {
            if let Ok(answer) = done
                && !matches!(answer, Answer::Unknown)
            {
                return answer;
            }
        }
        Answer::Unknown
    }
}

/// The records of `kind` in what a client found.
pub(super) fn read<T>(
    found: Result<Lookup, NetError>,
    kind: RecordType,
    pick: fn(&RData) -> Option<T>,
) -> Answer<T> {
    match found {
        // An alias comes with the records of the name it points to, or alone.
        Ok(found) => {
            let records: Vec<T> = found
                .answers()
                .iter()
                .filter(|record| record.record_type() == kind)
                .filter_map(|record| pick(&record.data))
                .collect();
            if records.is_empty() {
                Answer::Empty
            } else {
                Answer::Records(records)
            }
        }
        Err(error) if error.is_no_records_found() => Answer::Empty,
        Err(_) => Answer::Unknown,
    }
}

/// A client for the servers of a domain. They answer only about their own names, so they
/// are not asked to look further.
fn direct(servers: &[Ipv4Addr]) -> Option<TokioResolver> {
    let servers = servers
        .iter()
        .map(|address| NameServerConfig::tcp((*address).into()))
        .collect();
    let mut options = ResolverOpts::default();
    options.recursion_desired = false;
    options.timeout = SERVER_TIME;
    options.attempts = 1;
    build(
        ResolverConfig::from_parts(None, Vec::new(), servers),
        options,
    )
}

fn build(config: ResolverConfig, mut options: ResolverOpts) -> Option<TokioResolver> {
    options.use_hosts_file = ResolveHosts::Never;
    options.server_ordering_strategy = ServerOrderingStrategy::UserProvidedOrder;
    // A port chosen by the program can make the Windows firewall ask the user.
    options.os_port_selection = true;
    TokioResolver::builder_with_config(config, TokioRuntimeProvider::default())
        .with_options(options)
        .build()
        .ok()
}
