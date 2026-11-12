# Quazar: one-line commands for the post-quantum hardware wallet on the Baochip Dabao.
# `make` or `make help` lists everything. Typical first run:
#
#   make setup          submodules, npm, Python venv, Rust/Xous toolchain
#   make devnet         start the Hegota devnet (+ Dora explorer) and deploy the contracts
#   make flash          build the firmware and flash the Dabao
#   make wallet         bridge + device window + wallet website (http://localhost:5173): pair here
#
# No board? `make wallet-emu` does the same on the emulator. `make test-emu` runs the whole
# wallet end to end on a fresh emulator.

SHELL := /bin/bash
.DEFAULT_GOAL := help

ROOT      := $(abspath .)
FW        := $(ROOT)/firmware/dabao-app-quazar
XOUS      := $(ROOT)/xous-core
DEVNET    := $(ROOT)/devnet
COMPANION := $(ROOT)/companion
PY        := $(ROOT)/tools/.venv/bin/python
FUNDED    := $(DEVNET)/funded.json
# EIP-8141 VERIFY budget for the devnet's public mempool: a C12 VERIFY frame is ~214k gas
VERIFY_GAS ?= 300000
# firmware: --vdisplay=false builds for a real panel (no virtual display; signing refused until one exists)
VDISPLAY  ?= true

rpc = $(shell node -p "require('$(FUNDED)').rpcUrl" 2>/dev/null)

.PHONY: help
help: ## list the commands
	@awk 'BEGIN {FS = ":.*?## "} /^[a-zA-Z0-9_-]+:.*?## / {printf "  \033[1mmake %-17s\033[0m %s\n", $$1, $$2} /^## / {printf "\n\033[2m%s\033[0m\n", substr($$0, 4)}' $(MAKEFILE_LIST)

## ---- setup -------------------------------------------------------------

.PHONY: setup submodules deps toolchain doctor
setup: submodules deps toolchain ## everything needed to build (first run)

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

## ---- firmware (Xous app on the Dabao) ---------------------------------

.PHONY: firmware firmware-emu firmware-device flash boot emu sim emu-reset screens
firmware: ## build for the emulator and the board
	$(FW)/build.sh all --vdisplay=$(VDISPLAY)

firmware-emu: ## build the emulator binary
	$(FW)/build.sh emu --vdisplay=$(VDISPLAY)

firmware-device: ## build the board images (loader.uf2, xous.uf2, apps.uf2)
	$(FW)/build.sh device --vdisplay=$(VDISPLAY)

flash: firmware-device ## build and flash the Dabao (hold PROG while plugging it in), then start it
	$(ROOT)/tools/flash.sh

boot: ## start Quazar on a board sitting in the bootloader (same as pressing PROG)
	$(ROOT)/tools/flash.sh --boot

emu: firmware-emu ## run Quazar in the Xous emulator (device on 127.0.0.1:7610)
	cd $(XOUS) && cargo xtask dabao-emu $(FW)/target/release/quazar

sim: firmware-emu ## emulator + bridge + device window in one terminal (close the window or Ctrl+C to stop)
	@$(ROOT)/tools/stack.sh --emu

emu-reset: ## forget the emulator's seed and counters (its next start is a new device)
	rm -f $(FW)/target/quazar-state.bin

screens: ## render every device screen to PNGs in screens/ (no device needed)
	mkdir -p $(ROOT)/screens
	cd $(FW) && QUAZAR_SCREENS=$(ROOT)/screens cargo test --release dump_screens -q
	@$(PY) -c "import os,sys; os.environ['PYGAME_HIDE_SUPPORT_PROMPT']='1'; import pygame; d='$(ROOT)/screens'; \
	  [pygame.image.save(pygame.transform.scale(pygame.image.load(os.path.join(d,f)),(480,480)), os.path.join(d,f[:-4]+'.png')) or os.remove(os.path.join(d,f)) for f in os.listdir(d) if f.endswith('.ppm')]"
	@echo "screens in $(ROOT)/screens"

## ---- device bridge (virtual display window + USB/TCP bridge on :7620 / :7630) --

.PHONY: bridge bridge-emu info
bridge: ## device window + bridge for the board over USB
	$(PY) $(ROOT)/tools/quazar_display.py

bridge-emu: ## device window + bridge for the emulator (run `make emu` first)
	$(PY) $(ROOT)/tools/quazar_display.py --emu

info: ## ask the device (through the bridge) for its version, seed and engines
	$(PY) $(ROOT)/tools/quazar_client.py info

## ---- companion (wallet website, Chrome extension) ----------------------

.PHONY: wallet wallet-emu web extension companion
wallet: ## pair and use the board: bridge + device window + website on :5173 (Ctrl+C stops all)
	@$(ROOT)/tools/stack.sh --web

wallet-emu: firmware-emu ## the same on the emulator: emulator + bridge + window + website (Ctrl+C stops all)
	@$(ROOT)/tools/stack.sh --emu --web

web: ## wallet website only, with live reload on http://localhost:5173 (needs a bridge)
	cd $(COMPANION) && npm run dev -w apps/web -- --host 127.0.0.1 --port 5173

extension: ## build the Chrome extension into companion/apps/extension/dist (load unpacked)
	cd $(COMPANION) && npm run build -w apps/extension
	@echo "chrome://extensions -> Developer mode -> Load unpacked -> $(COMPANION)/apps/extension/dist"

companion: ## typecheck and build the website and the extension
	cd $(COMPANION) && npm run typecheck && npm run build

## ---- tests -------------------------------------------------------------

.PHONY: test test-rust test-firmware test-contracts test-companion test-emu e2e
test: test-rust test-firmware test-contracts test-companion ## run every unit test suite (no devnet needed)

test-rust: ## C12 signer crates (known-answer vectors, budget, digests)
	cargo test --release -q

test-firmware: ## firmware unit tests (screens, frame-tx decoding, key policy)
	cd $(FW) && cargo test --release -q

test-contracts: ## Foundry tests (verifier, account, multisig)
	cd $(ROOT)/contracts && forge test

test-companion: ## companion core tests (frame-tx encoding, sponsorship codes)
	cd $(COMPANION) && npm test

test-emu: firmware-emu ## wallet end to end on a fresh emulator: send, reject, messages, sponsorship, key switch, multisig (needs the devnet)
	$(ROOT)/tools/emu-test.sh

e2e: contracts ## on-chain end to end with software C12 keys (needs the devnet)
	cargo build --release -q -p quazar-c12-cli
	node $(ROOT)/tools/m1-e2e.mjs --rpc $(rpc)

## ---- housekeeping --------------------------------------------------------

.PHONY: clean
clean: ## remove build outputs (keeps node_modules, the venv and xous-core's build cache)
	cargo clean
	cd $(FW) && cargo clean
	cd $(ROOT)/contracts && forge clean
	rm -rf $(COMPANION)/apps/*/dist $(ROOT)/screens
