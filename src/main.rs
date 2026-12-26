mod scanner;

use std::net::{IpAddr, UdpSocket};
use std::time::Duration;

use scanner::scan_network;
use tokio::io::{AsyncBufReadExt, BufReader};

const DEFAULT_PORTS: &[u16] = &[22, 80, 443, 445, 3389];
const DEFAULT_TIMEOUT: Duration = Duration::from_millis(400);
const SCAN_INTERVAL: Duration = Duration::from_secs(10);

#[tokio::main]
async fn main() {
    let cidr = std::env::args()
        .nth(1)
        .or_else(local_subnet)
        .unwrap_or_else(|| "192.168.1.0/24".to_string());

    println!(
        "netscan: подсеть {cidr}, порты {DEFAULT_PORTS:?}\n\
         команды: scan — сканировать сейчас, quit — выход.\n\
         Автоскан каждые {} с.\n",
        SCAN_INTERVAL.as_secs()
    );

    let mut scan_no = 0u32;
    run_scan(&cidr, &mut scan_no).await;

    let mut reader = BufReader::new(tokio::io::stdin());
    let mut line = String::new();
    let mut interval = tokio::time::interval(SCAN_INTERVAL);
    interval.tick().await; // первый тик мгновенный — пропускаем

    loop {
        tokio::select! {
            _ = interval.tick() => {
                run_scan(&cidr, &mut scan_no).await;
            }
            result = reader.read_line(&mut line) => {
                line.clear();
                match result {
                    Ok(0) => break, // EOF
                    Ok(_) => {
                        let cmd = line.trim();
                        match cmd {
                            "" => {}
                            "quit" | "exit" | "q" => {
                                println!("Выход.");
                                break;
                            }
                            "scan" => {
                                run_scan(&cidr, &mut scan_no).await;
                            }
                            "help" => {
                                println!("scan — сканировать сейчас; quit — выйти");
                            }
                            other => println!("Неизвестная команда: {other} (help — список)"),
                        }
                    }
                    Err(e) => {
                        eprintln!("Ошибка чтения stdin: {e}");
                        break;
                    }
                }
            }
        }
    }
}

async fn run_scan(cidr: &str, scan_no: &mut u32) {
    *scan_no += 1;
    println!("[скан #{scan_no}] {cidr}...");
    match scan_network(cidr, DEFAULT_PORTS, DEFAULT_TIMEOUT).await {
        Ok(mut results) => {
            results.sort_by_key(|r| r.ip);
            for host in &results {
                println!("  {:<15} открытые порты: {:?}", host.ip, host.open_ports);
            }
            println!("  найдено хостов: {}\n", results.len());
        }
        Err(e) => println!("  ошибка сканирования: {e}\n"),
    }
}

/// Определяет локальную подсеть /24 по маршруту до 8.8.8.8.
fn local_subnet() -> Option<String> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("8.8.8.8:80").ok()?;
    let octets = match socket.local_addr().ok()?.ip() {
        IpAddr::V4(v4) => v4.octets(),
        IpAddr::V6(_) => return None,
    };
    Some(format!("{}.{}.{}.0/24", octets[0], octets[1], octets[2]))
}