//! Keccak-f[1600] on a Baochip-1x BIO core (PicoRV32 RV32E, firmware/bio-keccak/keccak/main.c).
//!
//! The core loops: pop the 200-byte state as 50 words from FIFO0, permute, push 50 words
//! to FIFO1. Lane i = words 2i (low half) and 2i+1 (high half). The host side claims the
//! core and the two FIFOs from the BIO service (bao1x-hal-service), loads the code, and
//! streams states through the FIFOs (8 deep: the host waits on the FIFO levels).

use bao1x_api::bio::*;
use bao1x_api::bio_resources::*;
use bao1x_hal::bio::{Bio, CoreCsr};
use quazar_c12::Permutation;
use utralib::utra::bio_bdma;

mod code {
    include!("../../bio-keccak/keccak/keccak.rs");
}

pub struct BioKeccak {
    bio: Bio,
    _tx_handle: CoreHandle,
    _rx_handle: CoreHandle,
    tx: CoreCsr,
    rx: CoreCsr,
    grant: ResourceGrant,
    pub perms: u64,
}

impl Resources for BioKeccak {
    fn resource_spec() -> ResourceSpec {
        ResourceSpec {
            claimer: "quazar-keccak".to_string(),
            cores: vec![CoreRequirement::Any],
            fifos: vec![Fifo::Fifo0, Fifo::Fifo1],
            static_pins: vec![],
            dynamic_pin_count: 0,
        }
    }
}

impl Drop for BioKeccak {
    fn drop(&mut self) {
        for &core in self.grant.cores.iter() {
            self.bio.de_init_core(core).ok();
        }
        self.bio.release_resources(self.grant.grant_id).ok();
    }
}

impl BioKeccak {
    pub fn new() -> Result<Self, String> {
        let mut bio = Bio::new();
        let grant = bio.claim_resources(&Self::resource_spec()).map_err(|e| format!("claim: {e:?}"))?;
        // no clock division: the core runs at the full BIO clock
        let config = CoreConfig { clock_mode: ClockMode::FixedDivider(0, 0) };
        bio.init_core(grant.cores[0], code::keccak_bio_code(), config).map_err(|e| format!("init: {e:?}"))?;
        bio.set_core_run_state(&grant, true);
        // safety: the handles live in this object as long as the CSRs derived from them
        let tx_handle = unsafe { bio.get_core_handle(Fifo::Fifo0) }
            .map_err(|e| format!("fifo0: {e:?}"))?
            .ok_or("fifo0 handle unavailable")?;
        let rx_handle = unsafe { bio.get_core_handle(Fifo::Fifo1) }
            .map_err(|e| format!("fifo1: {e:?}"))?
            .ok_or("fifo1 handle unavailable")?;
        log::info!("BIO keccak worker on {:?}, BIO clock {} Hz", grant.cores[0], bio.get_bio_freq());
        Ok(Self {
            tx: CoreCsr::from_handle(&tx_handle),
            rx: CoreCsr::from_handle(&rx_handle),
            _tx_handle: tx_handle,
            _rx_handle: rx_handle,
            bio,
            grant,
            perms: 0,
        })
    }

    /// Feed a state to the core; it starts permuting as soon as all 50 words are in.
    /// The FIFO is 8 deep, so this streams while the core drains it.
    pub fn start(&mut self, state: &[u64; 25]) {
        for lane in state.iter() {
            for w in [*lane as u32, (*lane >> 32) as u32] {
                while self.tx.csr.rf(bio_bdma::SFR_FLEVEL_PCLK_REGFIFO_LEVEL0) >= 8 {}
                self.tx.csr.wo(bio_bdma::SFR_TXF0, w);
            }
        }
    }

    /// Collect the permuted state.
    pub fn finish(&mut self, state: &mut [u64; 25]) {
        for lane in state.iter_mut() {
            let mut halves = [0u32; 2];
            for h in halves.iter_mut() {
                while self.rx.csr.rf(bio_bdma::SFR_FLEVEL_PCLK_REGFIFO_LEVEL1) == 0 {}
                *h = self.rx.csr.r(bio_bdma::SFR_RXF1);
            }
            *lane = halves[0] as u64 | (halves[1] as u64) << 32;
        }
        self.perms += 1;
    }
}

impl Permutation for BioKeccak {
    fn permute(&mut self, state: &mut [u64; 25]) {
        self.start(state);
        self.finish(state);
    }
}
