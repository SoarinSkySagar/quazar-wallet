# Hardware security in Quazar

Quazar is built on one rule: **the laptop is not trusted.** The browser, the companion app,
the bridge and the operating system can all be compromised. The secrets and the decisions
stay on the **Baochip-1x** on the Dabao board:

- the chip makes the seed;
- it keeps the seed sealed;
- it decodes what it is asked to sign;
- it draws the screen you approve on;
- it counts every PIN attempt in a counter that can't go back;
- it signs with its own hashing hardware;
- one of its BIO cores watches a tamper wire, and the device locks itself if the wire is cut.

The Baochip is also a **verifiable** chip: you can check the silicon, the boot code and the
firmware yourself instead of trusting the vendor.

This document collects every hardware-based protection the wallet uses, how each works, and
what is not protected yet. The setup steps are in [walkthrough.md](walkthrough.md).
[Section 10 of the walkthrough](walkthrough.md#10-verify-your-device) has the hands-on checks.

---

## At a glance

| Protection | Baochip hardware | What it stops |
|---|---|---|
| Seed made on the chip | **TRNG** (true random number generator) | weak or host-chosen keys |
| Seed sealed to the chip | **key store**: AES key wrap under a master key derived inside the chip | reading the seed out of storage; copying it to another chip |
| Signing PIN attempts | **one-way counter** advanced before each check | guessing the PIN by cutting the power between tries |
| Signing | **combohash engine** (Keccak), CPU and three **BIO cores** hashing together | signing on a microcontroller taking tens of seconds (about 2.8 s on the board) |
| Fault-attack defence | each signature checked by the signing units, then again with the CPU's software Keccak; hardware-built keys checked against the stored public key | glitched or faulty hashing leaking key material |
| What you approve | screen **rendered on the chip**, decisions from its buttons (and **PROG**) | the laptop changing what the transaction says |
| Tripwire (tamper wire) | a **BIO core** (custom I/O): a random signal from the TRNG-seeded generator on PC11, checked bit by bit on PC10, ~1 Mbit/s, always on; a wrong bit latches and burns the PIN tries on the **one-way counter** | opening the case (cutting the wire) and then using the device |
| Screen and buttons as custom I/O | **BIO cores**: a display engine (palette/run decoding + SPI) and a button engine (1 ms sampling, debounce, hold time); they pass the board's self-test, but the panel build in use drives the screen through the chip's SPI2 and polls the buttons from the CPU | the trusted path stalling or missing presses while the CPU signs; glitches registering as presses |
| Tamper and glitch alarms | **glitch sensors**, `POSSIBLE_ATTACKS` counter, paranoid mode | voltage and clock attacks going unnoticed |
| Boot integrity | **immutable boot0**, signed boot1 and loader, ed25519 **plus SLH-DSA** | running firmware nobody signed |
| A chip you can inspect | open RTL, **IRIS** infrared inspection, published boot hashes | hidden hardware trojans, swapped dies, altered boot code |
| Lifecycle you can read | boot-owned **one-way counters** (developer mode, paranoid, PQ boot) | a device lying about its security state |

---

## 1. A chip you can verify

Most secure elements ask you to trust the vendor. The Baochip-1x was designed so you can
check it yourself, layer by layer.

- **Open design.** The RTL (hardware source) of everything that computes on your data is
  public:
  - the RISC-V CPU;
  - the hashing, AES and big-number engines;
  - the BIO I/O cores;
  - the TRNG;
  - the key store.

  The closed parts are the AXI bus fabric, the USB PHY and the analog blocks (clocks,
  regulators, pads). They sit at the edge of the chip and are mostly wiring.
- **IRIS (Infra-Red In-Situ inspection).** Silicon is transparent at about 1050 nm. A camera
  with its IR filter removed, pointed at the back of the die, sees the chip's layout through
  the silicon without opening it. The Baochip's package exposes the back of the die for
  this, and its layout is published to compare against. IRIS shows large blocks and their
  wiring, enough to catch:
  - added circuitry (a hardware trojan);
  - a swapped die;
  - a layout that doesn't match the published one.

  It can't resolve single transistors; the chip's self-tests cover that level.
- **Reproducible boot code.** Baochip publishes the SHA-512 of each boot0 / boot1 release,
  built with a pinned toolchain ("Baobit Audit References" in `xous-core/bao1x-boot/README.md`).
  **`make audit`** asks your board's boot1 for its own measurement and compares. It only
  reads.
- **Reproducible firmware identity.** Every Quazar build records its source revision
  (`git describe`) and the SHA-256 of each image in `target/firmware-hashes.txt`. The
  firmware reports the same revision (`make security`; Settings → Device check in the
  companion, which also flags a firmware built from a different revision than the app).

Sources: [bunnie's Baochip-1x post](https://www.bunniestudios.com/blog/2026/baochip-1x-a-mostly-open-22nm-soc-for-high-assurance-applications),
[the IRIS paper](https://arxiv.org/abs/2303.07406),
[Dabao on Crowd Supply](https://www.crowdsupply.com/baochip/dabao).

## 2. Boot chain: only signed code runs

- **boot0** is burned in at the factory and can't be changed. It trusts four ed25519 public
  keys: three of Baochip's, and a public **developer key**.
- **boot1** (updatable, signed) checks the **loader**. The loader checks the **Xous kernel**
  and the apps, including Quazar.
- **Post-quantum boot.** Each stage can also carry an **SLH-DSA** (SPHINCS+, NIST SP 800-230)
  signature next to ed25519. Quazar's loader and kernel are SLH-DSA signed; xous-core does
  this by default. **`make harden WHAT=require-pq`** sets the chip's one-way `REQUIRE_PQ`
  counters, after which no stage boots without a valid post-quantum signature. The boot chain
  is then hash-based end to end, like the wallet's own signatures. This is irreversible: the
  command checks every stage already carries a PQ signature and asks for typed confirmation.
- **Key revocation** is also a one-way counter: a revoked boot key can never be used again.
- **Developer mode, recorded for good.** The first time a chip boots developer-signed code,
  boot0 **erases the chip's secret-key area** and sets the `DEVELOPER_MODE` counter
  permanently. Quazar reads that counter and the key store's own developer-mode check at
  boot, and reports the result:
  - in the companion (a notice, and Settings → Device check);
  - in `make security`.

Quazar boards run developer-signed images (only Baochip holds the other boot keys), so they
are in developer mode; [section 9](#9-what-is-not-protected-yet) spells out what that means.

## 3. The seed: made, sealed and backed up on the chip

- **Made by the TRNG.** A brand new (or erased) device makes no wallet by itself: it waits
  until you choose *Create a new wallet* (or *Restore* from your words) in the companion app.
  Then the app takes 32 bytes from the chip's true random
  number generator, mixes in the kernel's hardware entropy pool (SHA-256), and turns them
  into a 24-word BIP-39 phrase. The host never supplies or sees seed material.
- **Sealed by the key store.** The seed is stored only **AES-KWP wrapped** (key-store slots
  302/303) under a **master key that never leaves the key store**. The key store derives that
  master key inside the chip, with HKDF, from:
  - the chip's root seed;
  - its anti-readout "nuisance" keys, plus "chaff" keys read in a random order (against
    power analysis);
  - its UUID;
  - its **lifecycle**: `dev` / `sec` / `oem` / `tampered`.

  As a result:
  - the stored blob is useless if read out of the chip's memory or copied to another chip;
  - if a secure-boot chip is ever switched to developer mode (the only way to run code that
    could ask for the seed), its master key changes and the seed **no longer unwraps**: it is
    lost instead of stolen.

  After wrapping, the app reads the blob back and unwraps it again before using it.
- **Never exported.** No command returns the seed or a private key. Keys are derived in the
  app per account and per key generation: HMAC-SHA512, 8 accounts × 4 keys.
- **Backup and restore on the device itself:**
  - the 24 words are shown on the device's screen after the PIN, 6 per page;
  - a restore is entered on the device with its two buttons, each word found by binary
    search over the word list, with the BIP-39 checksum checked at the end;
  - a passphrase wallet is entered the same way and kept in RAM only.

## 4. Signing with the chip's hardware

**Signature scheme.** leanSPHINCS (SLH-DSA on Keccak-256 and SHAKE256 with WOTS+C one-time keys, the
scheme specified in ethereum/lean-sphincs) is a hash-based, post-quantum signature: about 77k Keccak
permutations per signing pass, 5,646 bytes, a constant 829 permutations (~91k gas) to verify
on chain, 340,000 signatures per key. A key's top tree (~565k permutations) is built once per key
and kept in memory. The work runs on several parts of the chip:

| Engine | Role | Per Keccak-f[1600] |
|---|---|---|
| CPU (RISC-V) | hand-scheduled assembly Keccak (`crates/keccak-fast`, bit-interleaved), checked against the software one at start | 58 µs (70 µs with the `keccak` crate) |
| **combohash engine** | the chip's SHA-3 hardware, used as a bare Keccak-f permutation | 81 µs |
| **three BIO cores** (PicoRV32, 700 MHz) | hand-written assembly Keccak on separate small cores, each running whole hash chains | about 107 µs each |
| **the pool** (`pool.rs`) | batches of independent hashes (WOTS chains, tree levels, search trials) handed to whichever of the above is free | about 2.8 s per signature |

What the signer in this repository does, measured on the board at the chip's default clock (700 MHz, CPU 350 MHz): a
signature takes about **2.8 s** with the CPU, the
engine and three BIO cores hashing together, and building an account's top tree (565,000 permutations) takes about
**15 s** on the same units. The tree is kept in memory and built ahead: the current account's while the device boots,
another account's on a KEY screen when the app switches to it, so a first signature waits for none. A tree built on
the hardware units is kept only if its root matches the account's stored public key; otherwise (and for an account's
very first key, about **40 s**) it is built on the CPU alone. The device starts signing as soon as a request arrives,
behind the approval and PIN screens, and releases the signature only after Approve and the right PIN (a reject, a
timeout or a wrong PIN cancels the work), so the time you spend reading and pressing counts toward those 2.8 s.

**Overclocked (a special case).** Built with `OVERCLOCK=1`, the board runs at 800 MHz (CPU 400 MHz), the vendor's
overclock point, with the core voltage raised from 0.81 V to 0.893 V: about **2.4 s** a signature (2.32-2.44 s
measured, no glitch alarms, results checked as always). It is outside the chip's normal range: more heat, less
margin against the faults the checks above exist for, and a restart from 800 MHz once left the board off USB until
it was unplugged. The default build stays at 700 MHz.

The firmware in `benchmarking/` shows how far the same chip goes with everything working at once: the CPU running
a hand-scheduled assembly kernel (58 µs a permutation, 46 µs for the rounds alone), the combohash engine, and **all
four BIO cores** running hand-written assembly (about 107 µs a permutation per core), each taking whole hash chains
so that only the first block and the end of a chain move. Together they manage **14.3 µs per permutation** on hash
chains of the shape of a leanSPHINCS WOTS chain, results checked against the reference: about 1.1 s of hashing for
the ~77,000 permutations of a signature. The wallet's signer uses the same method with three BIO cores (the fourth
watches the tripwire): about 2.8 s per signature, the rest being the code around the hashing and the signature's
small batches and serial steps.

**Fault-attack defences.** A glitch during hash-based signing can produce a faulty signature,
and faulty signatures can leak key material. Every signature therefore:

1. is **verified** against the public key with the signing units;
2. is **verified again on the CPU** with the software Keccak (`Policy::cpu_check`), against a
   public key that **didn't come from the hashing hardware alone**: an account's key is built on the hardware units
   only when its public key is already stored (from a first build on the CPU), and kept only if the rebuilt public
   key equals the stored one (`Signer::prepare_checked`); otherwise it is built again on the CPU.

Signatures are made once; they used to be computed twice and compared, which was dropped to
halve the signing time. That leaves the "grafting trees" fault attack (a glitch that gives a
valid signature signing a second value) open against an attacker with a physical fault injector.

A hashing engine that is faulty or tampered with in a consistent way would pass its own
checks, but not the second one. On any mismatch the signature is wiped and the screen shows
**FAULT: Signature withheld**. A unit test proves the second check catches a consistently wrong
engine that the first two miss.

**Stateless keys: nothing to count.** leanSPHINCS allows 340,000 signatures per key (the standard profile), far more than a wallet signs; years
of signing at the board's speed, so the device keeps no signature counter: there is no
signing state that a crash, a reflash or a restored seed could roll back into reusing a key.
(The SPHINCS- C12 firmware before it counted every signature in one-way counters 200–231 and
capped each key at 8,192; those counters are no longer touched.)

**Constant verify cost.** Every leanSPHINCS signature verifies in exactly 829 permutations, so
every released signature fits the chain's verify budget (a VERIFY frame uses ~91k of 300k).

## 5. What you approve is decided on the device

- **The device decodes the transaction itself.**
  - The laptop sends the unsigned EIP-8141 transaction, not a hash. The firmware parses its
    RLP, finds:
    - the recipient, the amount and the call;
    - the fee cap, the chain and the nonce;
    - any gas sponsor.
  - The firmware computes the signature hash itself, so it can't be made to sign something
    other than what it shows.
  - It decodes the calls it knows: ERC-20, ERC-721, ERC-1155, `setApprovalForAll`, WETH,
    multisig and key switches.
  - It shows every call of a transaction (up to 8), each on its own review page before the approval, so nothing
    hides behind the first one.
  - Anything it can't show in full gets an amber **BLIND** heading. Token names and decimals
    from the app are marked "from the app", next to the token's address.
- **The screen is rendered on the chip.** The 240×280 frame (the panel's whole glass) is drawn by the firmware
  (`embedded-graphics`). In the panel build the chip sends it to the ST7789 over its own SPI2 and reads the two
  buttons itself; the laptop window of the virtual display only maps palette indices to pixels.
- **BIO screen and button engines.** The firmware also has a BIO display engine (4-bit colour runs to the panel's
  pixels, SPI clocked by the core) and a BIO button engine (1 ms sampling, 10 ms debounce, hold time). They pass the
  board's self-test (`make bio-test`, with two more BIO cores as test equipment, in a `bio-selftest` build), but the
  real ST7789 stays blank with the display engine, so the panel build uses the chip's SPI2 and CPU-polled buttons
  instead.
- **Physical decisions.**
  - Approve and Reject are two buttons, and an approval times out after 60 s.
  - The board's **PROG** button, read straight from its GPIO by the firmware, also approves.
- **Signing PIN on the device.** After Approve, the device asks for an 8-digit PIN entered
  with its two buttons (left = 0, right = 1). The firmware refuses to sign without a PIN.
  - Each attempt advances a **hardware one-way counter before the PIN is compared**, so
    cutting the power can't hide a wrong guess.
  - **5 wrong in a row lock signing** until the PIN is reset by entering this wallet's 24
    words on the device.
  - The PIN record is a salted hash in the key store.
- **Rules enforced in firmware**, whatever the laptop sends:
  - **Key switches:** only to this device's own next key, in the exact checked form.
  - **Sponsor approvals:** signed only through the screen that shows what they pay for.
  - **Test signatures:** domain-separated, so they are never valid on chain.
  - **Messages:** bound to one account on one chain.

## 6. Tamper and glitch response

- The Baochip has **glitch sensors**. The hardening code counts possible attacks in the
  `POSSIBLE_ATTACKS` one-way counter, and past a limit the chip **wipes itself**.
- Quazar reads that counter at boot. Any alarm turns the home screen's status line **red**
  (*N glitch/tamper alarms*) and the companion warns to move the funds.
- **Paranoid mode** (`make harden WHAT=paranoid`, irreversible) puts the detectors on a hair
  trigger, for a device holding real funds.
- **The tripwire** (below) locks the device when a wire through the case is cut, watched by a BIO core without
  pause.
- The firmware reports the lifecycle (developer mode, paranoid, PQ boot required, alarms)
  from boot-owned counters it can read but not change.

## 7. Isolation inside the chip

Xous is a microkernel with the chip's **MMU**: each service is a separate process with its
own memory.
- The key store keeps the master key in its own process. Quazar asks it to wrap and unwrap
  and never sees the key.
- The hashing engine, the BIO core and the GPIOs are reached through their own services.

## 8. On chain: the account checks too

- The QuazarAccount's VERIFY frame checks the leanSPHINCS signature against the transaction's own
  sig hash (`TXPARAM`) before it APPROVEs.
- ERC-1271 messages use a digest that can't collide with a transaction's.
- `rotateKey` and `recordSponsor` accept only their exact calldata length.
- An account pays a sponsored transaction only for a sender whose code is itself a
  QuazarAccount (`extcodehash` check).

## 9. What is not protected yet

The design has limits, and the device reports most of them about itself rather than hiding
them.

- **Developer mode.** The board runs developer-signed firmware, so it is in developer mode.
  The secret-key area is already erased, and anyone who can reflash the board can run code
  that asks the key store to unwrap the seed. Leaving developer mode needs a Quazar release
  signed by Baochip, or chips with Quazar's own key in boot0 (offered for orders of 10,000+
  chips). Keeping developer mode is a choice, to keep building on the board.
- **Virtual display.** In the default build (`SCREEN=virtual`) the laptop draws the screen and sends the button
  presses. The real panel build (`SCREEN=panel`: the ST7789 on SPI2 and two buttons, run on the board) keeps both
  on the device; with the virtual display, malware on the laptop could:
  - fake an approval;
  - read the recovery words and see the PIN being entered.

  It still can't read the seed from the chip, and the per-signature PIN must still be
  entered.
- **8-bit PIN.** Two buttons make a binary PIN: 256 choices, 5 tries, then signing locks. That
  stops a casual thief, not someone who can reflash the board.
- **The tripwire is a wire, not an enclosure.** It catches the loop being cut, not pins 4 and 5 bridged before the
  cut or a signal fed to PC10 in real time; and it is only as good as the case the wire runs through.
- **Open bridge.** Any program on the laptop can talk to the device through the bridge: read
  addresses, or put requests on the screen. Signing still needs Approve and the PIN on the
  device.
- **Unaudited cryptography.** leanSPHINCS is a proposal (not a NIST parameter set) whose
  specification is still being proven; this implementation and its verifier are research code,
  checked against the specification's test vectors. Devnet funds only.

## 10. Check it yourself

| Command | What it shows |
|---|---|
| `make security` | what the running firmware reads from the chip: developer mode, paranoid, PQ boot required, glitch alarms, seed storage, PIN state, firmware revision |
| `make info` | the above plus the scheme, the engines and the fault checks |
| `make audit` | boot1's own report on a board in its bootloader: boot0 / boot1 hashes against Baochip's published references, lifecycle counters, revoked keys, which key signed the loader (read-only) |
| `firmware/dabao-app-quazar/target/firmware-hashes.txt` | the source revision and image hashes of your build |
| IRIS | photograph the die through its back at about 1050 nm and compare with the published layout ([the IRIS paper](https://arxiv.org/abs/2303.07406)) |
| `make harden WHAT=paranoid\|require-pq` | the chip's irreversible hardening switches (typed confirmation; see [walkthrough 10.6](walkthrough.md#106-hardening-switches-irreversible)) |

## Tripwire (tamper detection)

A wire from pin 4 (PC11) to pin 5 (PC10) of the Dabao, routed so that opening the case cuts it. The tripwire is
**always on**: there is no setting, nothing to arm or disarm. One of the chip's **BIO cores** watches the wire on
its own: it sends a never-repeating random signal (seeded from the TRNG at every start) on PC11, about a million
bits a second, and checks every bit as it comes back on PC10. A cut, a held or shorted pin, a loose wire or a
signal that comes back different, **even once**, latches in the core. The device then **locks**: it burns the PIN
attempts on the chip's one-way counter (the same lock as five wrong PINs, so it survives a restart), stops any
signature in progress, shows a locked screen and refuses every command except the version, the security report,
the tripwire status and the PIN reset. **Putting the wire back changes nothing.** The PIN reset (your 24 recovery
words, then a new PIN) unlocks it, and only while the wire reads right again. Tried on the board: pulling the
jumper locked the device; putting it back and restarting left it locked. Limits: this detects a cut or changed
wire, not an attacker who bridges the two pins before cutting the wire or feeds the receiver the sender's signal
in real time, and the lock rests on the one-way counter, not on the stored state byte.
