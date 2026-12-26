use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use ipnetwork::{IpNetwork, IpNetworkError};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

const MAX_CONCURRENT_HOSTS: usize = 512;

/// Хост, отозвавшийся на один из зондируемых портов.
#[derive(Debug)]
pub struct ScanResult {
    pub ip: IpAddr,
    pub open_ports: Vec<u16>,
}

/// Асинхронно сканирует сеть `cidr` (например `192.168.1.0/24`) и возвращает
/// хосты с хотя бы одним открытым портом из списка `ports`.
pub async fn scan_network(
    cidr: &str,
    ports: &[u16],
    timeout: Duration,
) -> Result<Vec<ScanResult>, IpNetworkError> {
    let network: IpNetwork = cidr.parse()?;
    let hosts: Vec<IpAddr> = network.iter().collect();
    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_HOSTS));

    let mut tasks: JoinSet<Option<ScanResult>> = JoinSet::new();
    for ip in hosts {
        let permit = semaphore.clone().acquire_owned().await.unwrap();
        let ports = ports.to_vec();
        tasks.spawn(async move {
            let _permit = permit;
            scan_host(ip, &ports, timeout).await
        });
    }

    let mut results = Vec::new();
    while let Some(res) = tasks.join_next().await {
        if let Ok(Some(host)) = res {
            results.push(host);
        }
    }
    Ok(results)
}

async fn scan_host(ip: IpAddr, ports: &[u16], timeout: Duration) -> Option<ScanResult> {
    let mut open_ports = Vec::new();
    for &port in ports {
        let addr = SocketAddr::new(ip, port);
        if tokio::time::timeout(timeout, TcpStream::connect(addr))
            .await
            .is_ok()
        {
            open_ports.push(port);
        }
    }
    (!open_ports.is_empty()).then_some(ScanResult { ip, open_ports })
}