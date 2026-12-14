//! Benchmark firmware for the Dabao: no wallet, no approvals, no PIN. It runs the 14 us Keccak configuration of
//! `pool.rs` (the CPU, the combohash engine and the four BIO cores hashing whole chains at once) for a requested time,
//! checks the result against the reference, and reports how many permutations each unit did. Run it with
//! `benchmarking/keccak_bench.py`.
//!
//! Commands (the wallet's framing, so `tools/quazar_display.py` relays them on :7620):
//!   0x01 GET_VERSION
//!   0x40 BENCH   millis u32 -> ok u8, then u64 each: elapsed microseconds, permutations in all, by the CPU, by the
//!                engine, by BIO core 0, 1, 2, 3
//!   0x44 REBOOT  reply, then reset the chip (it comes back in the bootloader when boot wait is on: flash without PROG)

mod biochain;
mod hwkeccak;
mod pool;
mod protocol;
mod transport;

use protocol::{Status, MSG_TYPE};
use std::time::Duration;

const VERSION: &str = "quazar-bench 0.1.0 (Keccak benchmark, no wallet)";
const CMD_BENCH: u8 = 0x40;
const CMD_REBOOT: u8 = 0x44;

struct Bench {
    hw: Option<hwkeccak::HwKeccak>,
    bio: Option<biochain::BioChain>,
}

impl Bench {
    fn new() -> Self {
        let hw = hwkeccak::HwKeccak::new().map_err(|e| log::warn!("combohash engine unavailable: {e:?}")).ok();
        Self { hw, bio: None }
    }

    fn bench(&mut self, ms: u32) -> Result<Vec<u8>, String> {
        let ms = ms.clamp(100, 20_000) as u64;
        // a BIO pool that stopped answering is claimed again
        if self.bio.as_ref().is_some_and(|b| b.failed) {
            self.bio = None;
        }
        if self.bio.is_none() {
            let l = quazar_keccak_fast::hashshape::block_lanes(&pool::P, 0, &[0; 18]);
            self.bio = Some(biochain::BioChain::new([l[0], l[1]])?);
        }
        let hw = self.hw.as_mut().ok_or("no combohash engine")?;
        let (ok, c) = pool::bench(hw, self.bio.as_mut().unwrap(), Duration::from_millis(ms)).map_err(String::from)?;
        let mut out = vec![ok as u8];
        for v in [c.elapsed_us, c.total, c.cpu, c.engine, c.bio[0], c.bio[1], c.bio[2], c.bio[3]] {
            out.extend_from_slice(&v.to_be_bytes());
        }
        Ok(out)
    }
}

impl transport::Handler for Bench {
    fn handle(&mut self, body: &[u8]) -> Vec<u8> {
        if body.len() < 2 || body[0] != MSG_TYPE {
            return protocol::error(Status::BadRequest, "not a Quazar message");
        }
        match body[1] {
            protocol::CMD_GET_VERSION => protocol::response(Status::Ok, VERSION.as_bytes()),
            CMD_BENCH if body.len() == 2 + 4 => match self.bench(u32::from_be_bytes(body[2..6].try_into().unwrap())) {
                Ok(p) => protocol::response(Status::Ok, &p),
                Err(e) => protocol::error(Status::BadRequest, &e),
            },
            CMD_REBOOT => {
                std::thread::spawn(|| {
                    std::thread::sleep(Duration::from_millis(300));
                    let xns = xous_names::XousNames::new().unwrap();
                    match susres::Susres::new_without_hook(&xns) {
                        Ok(s) => {
                            if let Err(e) = s.reboot(true) {
                                log::error!("reboot: {e:?}");
                            }
                        }
                        Err(e) => log::error!("susres: {e:?}"),
                    }
                });
                protocol::response(Status::Ok, b"rebooting")
            }
            _ => protocol::error(Status::UnknownCommand, "unknown command"),
        }
    }
}

fn main() -> ! {
    log_server::init_wait().unwrap();
    log::set_max_level(log::LevelFilter::Info);
    log::info!("{VERSION}");
    transport::serve(Bench::new())
}
