#![allow(dead_code)]

use std::time::Duration;

#[path = "../src/usb.rs"]
mod usb;

fn hex_to_bytes(s: &str) -> anyhow::Result<Vec<u8>> {
    Ok(hex::decode(s.replace(' ', ""))?)
}

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 {
        eprintln!("usage: hwprobe <read_len> <hex_payload> [read_len hex_payload ...]");
        std::process::exit(2);
    }
    let dev = usb::UsbDevice::open(0x138a, 0x003d, None, None)?;
    let mut parts = args.iter().skip(1);
    while let (Some(read_len_arg), Some(payload_arg)) = (parts.next(), parts.next()) {
        let read_len: usize = read_len_arg.parse()?;
        let payload = hex_to_bytes(payload_arg)?;
        println!("TX ({}): {}", payload.len(), hex::encode(&payload));
        let t0 = std::time::Instant::now();
        match dev.write_command(&payload) {
            Ok(n) => println!("  write ok {n}"),
            Err(e) => {
                println!("  write ERR: {e:#}");
                continue;
            }
        }
        let mut buf = vec![0u8; read_len];
        // read_reply uses fixed 1500ms; okay for quick tests
        match dev.read_reply(&mut buf) {
            Ok(n) => println!(
                "  RX ({} bytes, {} ms): {}",
                n,
                t0.elapsed().as_millis(),
                hex::encode(buf.get(..n).unwrap_or(&buf))
            ),
            Err(e) => println!("  read ERR after {} ms: {e:#}", t0.elapsed().as_millis()),
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(())
}
