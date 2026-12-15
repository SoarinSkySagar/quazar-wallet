# Quazar: one-line commands for the post-quantum hardware wallet on the Baochip Dabao.
# `make` or `make help` lists everything. Typical first run:
#
#   make install        tools (Rust, Foundry, Node) + submodules, npm, Python venv, Xous toolchain
#   make devnet         start the Hegota devnet (+ Dora explorer) and deploy the contracts
#   make flash          build the firmware and flash the Dabao
#   make web            bridge + device window + wallet website (http://localhost:5173): set the PIN, create the wallet
#
# The device screen opens with the device: `make flash` / `make boot` open it once the board
# runs, `make emu` starts the emulator with it. If you plug the board in later, a screen that
# is already open (make bridge) picks it up. No board? `make web-emu` is `make web` on the
# emulator. `make test-emu` runs the whole wallet end to end on a fresh emulator.
#
# Device screen: SCREEN=virtual (default for now) approves in a window on this laptop;
# SCREEN=panel builds for the display wired to the board and runs the bridge without a window.
# Pass it to the commands that build firmware or start the bridge, e.g. `make flash SCREEN=panel`.

SHELL := /bin/bash
.DEFAULT_GOAL := help

ROOT      := $(abspath .)
FW        := $(ROOT)/firmware/dabao-app-quazar
XOUS      := $(ROOT)/xous-core
DEVNET    := $(ROOT)/devnet
COMPANION := $(ROOT)/companion
PY        := $(ROOT)/tools/.venv/bin/python
FUNDED    := $(DEVNET)/funded.json
# EIP-8141 VERIFY budget for the devnet's public mempool: a leanSPHINCS VERIFY frame is ~150k gas
VERIFY_GAS ?= 300000

# Where the device screen and its two buttons live: SCREEN=virtual (a window on the laptop, the default) or
# SCREEN=panel (the ST7789 and the two buttons on the board).
# Flashing turns boot1's "boot wait" off so a normal plug-in starts Quazar. BOOTWAIT=keep
# leaves it as it is (handy for development: a board with boot wait on stops in its
# bootloader on every plug-in, ready for the next flash), e.g. `make flash BOOTWAIT=keep`.
BOOTWAIT ?= off
ifeq ($(BOOTWAIT),keep)
  FLASH_FLAGS := --keep-bootwait
else ifeq ($(BOOTWAIT),on)
  FLASH_FLAGS := --bootwait-on
else ifeq ($(BOOTWAIT),off)
  FLASH_FLAGS :=
else
  $(error BOOTWAIT must be `off` (default), `on` or `keep`, not `$(BOOTWAIT)`)
endif

# OVERCLOCK=1: the board images run the chip at 800 MHz (CPU 400 MHz) instead of 700 / 350, the vendor's overclock
# point (core voltage 0.893 V instead of 0.81 V): signing about 2.45 s instead of 2.8 s. Out of the chip's normal
# range: a special case, not the default. `make flash SCREEN=panel OVERCLOCK=1`.
OVERCLOCK ?= 0
ifeq ($(OVERCLOCK),1)
  OC_FLAG := --overclock
else ifeq ($(OVERCLOCK),0)
  OC_FLAG :=
else
  $(error OVERCLOCK must be 0 (default) or 1, not `$(OVERCLOCK)`)
endif

SCREEN ?= virtual
ifeq ($(SCREEN),virtual)
  VDISPLAY_FLAG := --vdisplay=true
  STACK_FLAGS   :=
else ifeq ($(SCREEN),panel)
  # the panel is drawn through the chip's SPI2 and its buttons are polled by the CPU (--panel-udma): the BIO display
  # engine leaves the real ST7789 blank, and this build claims no BIO core
  VDISPLAY_FLAG := --vdisplay=false --panel-udma
  STACK_FLAGS   := --panel
else
  $(error SCREEN must be `virtual` (laptop window) or `panel` (display on the board), not `$(SCREEN)`)
endif

rpc = $(shell node -p "require('$(FUNDED)').rpcUrl" 2>/dev/null)

.PHONY: help
help: ## list the commands
	@awk 'BEGIN {FS = ":.*?## "} /^[a-zA-Z0-9_-]+:.*?## / {printf "  \033[1mmake %-17s\033[0m %s\n", $$1, $$2} /^## / {printf "\n\033[2m%s\033[0m\n", substr($$0, 4)}' $(MAKEFILE_LIST)
	@printf "\n\033[2mSCREEN=virtual (default) or SCREEN=panel on firmware, flash, boot, emu, web and bridge commands.\033[0m\n"
	@printf "\033[2mBOOTWAIT=keep on flash, flash-only and boot: leave boot1's boot wait as it is (default: turn it off).\033[0m\n"

## ---- install / setup ---------------------------------------------------

.PHONY: install setup submodules deps toolchain doctor
install: ## install the tools (Rust, Foundry, Node) and everything below (first run)
	$(ROOT)/tools/install.sh
	@# freshly installed tools are not on this shell's PATH yet
	@export PATH="$$HOME/.cargo/bin:$$HOME/.foundry/bin:$$PATH"; \
	  if ! command -v node >/dev/null && [ -s "$$HOME/.nvm/nvm.sh" ]; then . "$$HOME/.nvm/nvm.sh"; fi; \
	  $(MAKE) --no-print-directory setup && $(MAKE) --no-print-directory doctor

setup: submodules deps toolchain ## project setup once the tools are installed

submodules: ## fetch xous-core, the devnet and forge-std (pinned versions)
	git submodule update --init xous-core devnet contracts/lib/forge-std
	@# the image signer versions builds with `git describe --tags`; the btchip fork has no tags
	@git -C $(XOUS) describe --tags >/dev/null 2>&1 || git -C $(XOUS) fetch --quiet --tags https://github.com/betrusted-io/xous-core

deps: ## npm packages (companion, tools) and the Python venv (bridge, client)
	cd $(COMPANION) && npm install
	cd $(ROOT)/tools && npm install
	test -x $(PY) || python3 -m venv $(ROOT)/tools/.venv
	$(PY) -m pip install -q -r $(ROOT)/tools/requirements.txt

toolchain: submodules ## Rust target + Xous toolchain for the Baochip (cargo xtask install-toolkit)
	cd $(XOUS) && cargo xtask install-toolkit

doctor: ## check that the tools this project needs are installed
	@for c in git cargo rustup node npm python3 forge cast docker kurtosis; do \
	  if command -v $$c >/dev/null; then printf "  ok       %s\n" $$c; else printf "  MISSING  %s\n" $$c; fi; done
	@test -d $(XOUS)/.git -o -f $(XOUS)/.git && echo "  ok       xous-core submodule" || echo "  MISSING  xous-core submodule (make submodules)"
	@test -f $(DEVNET)/devnet.sh && echo "  ok       devnet submodule" || echo "  MISSING  devnet submodule (make submodules)"
	@test -x $(PY) && echo "  ok       tools/.venv" || echo "  MISSING  tools/.venv (make deps)"

## ---- devnet (Hegota: ethrex + lighthouse + Dora explorer, via Kurtosis) --

.PHONY: devnet devnet-up devnet-down devnet-info devnet-logs deploy contracts
devnet: devnet-up contracts deploy ## start the devnet (fresh chain) and deploy the contracts
	@$(MAKE) --no-print-directory devnet-info

devnet-up: ## start (or restart, wiping it) the devnet (VERIFY_GAS=300000 by default)
	cd $(DEVNET) && EL_EXTRA_PARAMS="--mempool.max-verify-gas=$(VERIFY_GAS)" ./devnet.sh up

devnet-down: ## stop the devnet and delete its data
	cd $(DEVNET) && ./devnet.sh down

devnet-info: ## RPC, explorer URL, chain id, funded key
	cd $(DEVNET) && ./devnet.sh info

devnet-logs: ## follow the execution client's logs (S=el|cl|vc|dora)
	cd $(DEVNET) && ./devnet.sh logs $(or $(S),el)

contracts: ## build the contracts (forge build)
	cd $(ROOT)/contracts && forge build

deploy: contracts ## deploy missing contracts to the running devnet, update the companion config
	node $(ROOT)/tools/deploy.mjs --funded $(FUNDED)
	node $(ROOT)/tools/clear-release.mjs

## ---- firmware (Xous app on the Dabao) ---------------------------------

.PHONY: firmware firmware-emu firmware-device flash flash-only boot emu sim emu-only emu-reset screens
firmware: ## build for the emulator and the board
	$(FW)/build.sh all $(VDISPLAY_FLAG) $(OC_FLAG)

firmware-emu: ## build the emulator binary
	$(FW)/build.sh emu $(VDISPLAY_FLAG)

firmware-device: ## build the board images (loader.uf2, xous.uf2, apps.uf2)
	$(FW)/build.sh device $(VDISPLAY_FLAG) $(OC_FLAG)

flash: flash-only ## build, flash and start the Dabao, then open its screen (hold PROG while plugging in)
	@$(ROOT)/tools/stack.sh $(STACK_FLAGS)

flash-only: firmware-device ## build, flash and start the Dabao, without opening the screen
	$(ROOT)/tools/flash.sh $(FLASH_FLAGS)

boot: ## start a board sitting in the bootloader (like pressing PROG), then open its screen
	$(ROOT)/tools/flash.sh --boot $(FLASH_FLAGS)
	@$(ROOT)/tools/stack.sh $(STACK_FLAGS)

emu: firmware-emu ## run Quazar in the emulator with its screen (device window + bridge; Ctrl+C stops)
	@$(ROOT)/tools/stack.sh --emu $(STACK_FLAGS)

sim: emu ## same as make emu

emu-only: firmware-emu ## the emulator alone, no screen or bridge (device on 127.0.0.1:7610)
	cd $(XOUS) && cargo xtask dabao-emu $(FW)/target/release/quazar

emu-reset: ## forget the emulator's seed and counters (its next start is a new device)
	rm -f $(FW)/target/quazar-state.bin

screens: ## render every device screen to PNGs in screens/ (no device needed)
	mkdir -p $(ROOT)/screens
	cd $(FW) && QUAZAR_SCREENS=$(ROOT)/screens cargo test --release dump_screens -q
	@$(PY) -c "import os,sys; os.environ['PYGAME_HIDE_SUPPORT_PROMPT']='1'; import pygame; d='$(ROOT)/screens'; \
	  [pygame.image.save(pygame.transform.scale(pygame.image.load(os.path.join(d,f)),(480,480)), os.path.join(d,f[:-4]+'.png')) or os.remove(os.path.join(d,f)) for f in os.listdir(d) if f.endswith('.ppm')]"
	@echo "screens in $(ROOT)/screens"

## ---- companion + bridge (bridge on :7620 for tools, :7630 for browsers) -----

.PHONY: web web-emu wallet wallet-emu web-only dapp bridge bridge-emu extension companion info security audit harden bio-test
web: ## bridge + device window + wallet website on :5173, for the board (Ctrl+C stops all)
	@$(ROOT)/tools/stack.sh --web $(STACK_FLAGS)

web-emu: firmware-emu ## the same on the emulator: emulator + bridge + window + website
	@$(ROOT)/tools/stack.sh --emu --web $(STACK_FLAGS)

wallet: web ## same as make web
wallet-emu: web-emu ## same as make web-emu

web-only: ## the wallet website alone (when a bridge is already running)
	cd $(COMPANION) && npm run dev -w apps/web -- --host 127.0.0.1 --port 5173

dapp: ## the demo dApp on :5175 (sign in with Ethereum, contract calls, batches): needs the extension and a bridge
	cd $(COMPANION) && npm run dev -w apps/dapp

bridge: ## the bridge (+ device window) alone, for the board over USB, e.g. for the extension
	@$(ROOT)/tools/stack.sh $(STACK_FLAGS)

bridge-emu: ## the bridge (+ window) alone, for an emulator started with `make emu-only`
	$(PY) $(ROOT)/tools/quazar_display.py --emu $(if $(filter panel,$(SCREEN)),--headless,)

extension: ## build the Chrome extension into companion/apps/extension/dist (load unpacked)
	cd $(COMPANION) && npm run build -w apps/extension
	@echo "chrome://extensions -> Developer mode -> Load unpacked -> $(COMPANION)/apps/extension/dist"
	@echo "the extension talks to the device through a bridge: run make bridge (or make sim)"

companion: ## typecheck and build the website and the extension
	cd $(COMPANION) && npm run typecheck && npm run build

info: ## ask the device (through the bridge) for its version, seed and engines
	$(PY) $(ROOT)/tools/quazar_client.py info

audit: ## boot1's audit of a board in its bootloader: boot code vs Baochip's published hashes, lifecycle counters (read-only)
	$(PY) $(ROOT)/tools/audit.py $(if $(RAW),--raw,)

harden: ## IRREVERSIBLE: WHAT=paranoid or WHAT=require-pq on a board in its bootloader (asks you to type a confirmation)
	@test -n "$(WHAT)" || { echo "usage: make harden WHAT=paranoid|require-pq (read tools/harden.py first: it can't be undone)"; exit 2; }
	$(PY) $(ROOT)/tools/harden.py $(WHAT)

bio-test: ## board: check the BIO display and button engines with two BIO test cores (no panel or buttons needed)
	$(PY) $(ROOT)/tools/quazar_client.py bio-test

security: ## the chip's security state: developer mode, paranoid mode, alarms, seed storage, firmware id
	$(PY) $(ROOT)/tools/quazar_client.py security

## ---- tests -------------------------------------------------------------

.PHONY: test test-rust test-firmware test-contracts test-companion test-emu e2e
test: test-rust test-firmware test-contracts test-companion ## run every unit test suite (no devnet needed)

test-rust: ## signer crates (leanSPHINCS EthLib vectors, budget, digests, fault checks)
	cargo test --release -q

test-firmware: ## firmware unit tests (screens, frame-tx decoding, key policy)
	cd $(FW) && cargo test --release -q

test-contracts: ## Foundry tests (verifier, account, multisig)
	cd $(ROOT)/contracts && forge test

test-companion: ## companion core tests (frame-tx encoding, sponsorship codes)
	cd $(COMPANION) && npm test

test-emu: ## wallet end to end on a fresh emulator: send, reject, messages, sponsorship, key switch, multisig (needs the devnet)
	$(FW)/build.sh emu --vdisplay=true
	$(ROOT)/tools/emu-test.sh

e2e: contracts ## on-chain end to end with software leanSPHINCS keys (needs the devnet)
	cargo build --release -q -p quazar-lean-cli
	node $(ROOT)/tools/m1-e2e.mjs --rpc $(rpc)

## ---- housekeeping --------------------------------------------------------

.PHONY: clean
clean: ## remove build outputs (keeps node_modules, the venv and xous-core's build cache)
	cargo clean
	cd $(FW) && cargo clean
	cd $(ROOT)/contracts && forge clean
	rm -rf $(COMPANION)/apps/*/dist $(ROOT)/screens
