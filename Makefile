# noisesh

SHELL := /bin/bash
LAKE  ?= lake
BIN   := .lake/build/bin

.PHONY: all build test axioms e2e

all: build

build:
	$(LAKE) build --log-level=warning Noisesh noisesh noiseshd noisesh-keygen noisesh-test noisesh-interop-peer

# Building noisesh-test also checks Tests/Rejects.lean and Tests/Axioms.lean.
test: build
	$(BIN)/noisesh-test

axioms: build
	@./scripts/check-axioms.sh

# noisesh against noiseshd over TCP; interop/e2e-interop.sh <noiseshell_go> adds Go's.
e2e: build
	@./interop/e2e-interop.sh none
