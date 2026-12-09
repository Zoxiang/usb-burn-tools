use std::{
    net::{IpAddr, Ipv4Addr},
    time::Duration,
};
use tokio::net::TcpStream;

const PROBE_TIMEOUT: Duration = Duration::from_millis(800);
const UNREACHABLE: Duration = Duration::from_millis(2000);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum RouteClass {
    SameLan,
    Private,
    Public,
    Other,
}

/// Rank candidate endpoints by route class and TCP connect latency.
///
/// Same-subnet LAN addresses win over other private addresses, which win over
/// public addresses. All candidates are probed in parallel; unreachable
/// candidates are kept at the end as a fallback for the full handshake.
pub async fn rank(
    endpoints: Vec<String>,
    local_subnets: &[(Ipv4Addr, Ipv4Addr)],
) -> Vec<String> {
    let mut classes = Vec::with_capacity(endpoints.len());
    let mut probes = Vec::with_capacity(endpoints.len());
    for endpoint in &endpoints {
        classes.push(classify(endpoint, local_subnets));
        probes.push(probe(endpoint));
    }
    let latencies = futures_util::future::join_all(probes).await;
    let any_reachable = latencies.iter().any(|latency| latency.is_some());

    let mut ranked: Vec<(u8, Option<Duration>, String)> = classes
        .into_iter()
        .zip(latencies)
        .zip(endpoints)
        .map(|((class, latency), endpoint)| {
            let score = match class {
                RouteClass::SameLan => 0,
                RouteClass::Private | RouteClass::Public => 1,
                RouteClass::Other => 2,
            };
            (score, latency, endpoint)
        })
        .collect();
    ranked.sort_by_key(|(score, latency, _)| (*score, latency.unwrap_or(UNREACHABLE)));
    if any_reachable {
        // If at least one candidate answered, do not waste time on the
        // unreachable ones during the full handshake.
        ranked.retain(|(_, latency, _)| latency.is_some());
    }
    ranked.into_iter().map(|(_, _, endpoint)| endpoint).collect()
}

fn classify(endpoint: &str, local_subnets: &[(Ipv4Addr, Ipv4Addr)]) -> RouteClass {
    let Some((host, _)) = split_host_port(endpoint) else {
        return RouteClass::Other;
    };
    let Ok(IpAddr::V4(ip)) = host.parse::<IpAddr>() else {
        return RouteClass::Public;
    };
    if ip.is_loopback() || ip.is_link_local() {
        return RouteClass::Other;
    }
    if !ip.is_private() {
        return RouteClass::Public;
    }
    if local_subnets
        .iter()
        .any(|(local, netmask)| same_subnet(*local, *netmask, ip))
    {
        return RouteClass::SameLan;
    }
    RouteClass::Private
}

fn same_subnet(local: Ipv4Addr, netmask: Ipv4Addr, candidate: Ipv4Addr) -> bool {
    u32::from(local) & u32::from(netmask) == u32::from(candidate) & u32::from(netmask)
}

fn split_host_port(endpoint: &str) -> Option<(&str, u16)> {
    let endpoint = endpoint.trim();
    if let Some(rest) = endpoint.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = &rest[..end];
        let port = rest[end + 1..].strip_prefix(':')?.parse().ok()?;
        return Some((host, port));
    }
    let (host, port) = endpoint.rsplit_once(':')?;
    Some((host, port.parse().ok()?))
}

async fn probe(endpoint: &str) -> Option<Duration> {
    let (host, port) = split_host_port(endpoint)?;
    let addresses = tokio::time::timeout(PROBE_TIMEOUT, tokio::net::lookup_host((host, port)))
        .await
        .ok()?
        .ok()?;
    let mut best = None;
    for address in addresses.take(2) {
        let started = std::time::Instant::now();
        if let Ok(Ok(_)) = tokio::time::timeout(PROBE_TIMEOUT, TcpStream::connect(address)).await {
            let elapsed = started.elapsed();
            best = Some(best.map_or(elapsed, |current: Duration| current.min(elapsed)));
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;

    fn local_net() -> Vec<(Ipv4Addr, Ipv4Addr)> {
        vec![(
            Ipv4Addr::new(192, 168, 1, 20),
            Ipv4Addr::new(255, 255, 255, 0),
        )]
    }

    #[test]
    fn classifies_same_subnet_as_lan() {
        assert_eq!(classify("192.168.1.10:9443", &local_net()), RouteClass::SameLan);
    }

    #[test]
    fn classifies_other_private_as_private() {
        assert_eq!(classify("10.0.0.5:9443", &local_net()), RouteClass::Private);
    }

    #[test]
    fn classifies_public_as_public() {
        assert_eq!(classify("203.0.113.10:9443", &local_net()), RouteClass::Public);
    }

    #[test]
    fn parses_ipv6_endpoints() {
        assert_eq!(split_host_port("[::1]:9443"), Some(("::1", 9443)));
    }

    #[tokio::test]
    async fn rank_drops_unreachable_when_a_candidate_answers() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                if listener.accept().await.is_err() {
                    break;
                }
            }
        });

        let endpoints = vec![
            "10.255.255.1:9".to_string(),
            format!("127.0.0.1:{port}"),
        ];
        let ranked = rank(endpoints, &[]).await;
        assert_eq!(ranked, vec![format!("127.0.0.1:{port}")]);
    }
}
