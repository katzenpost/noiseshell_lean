# noisesh

SHELL := /bin/bash
LAKE  ?= lake
BIN   := .lake/build/bin

.PHONY: all build test axioms pipe-test pty-test signal-test

all: build

build:
	$(LAKE) build --log-level=warning Noisesh noisesh noiseshd noisesh-keygen noisesh-test noisesh-pty-test

# Building noisesh-test also checks Tests/Rejects.lean and Tests/Axioms.lean.
test: build
	$(BIN)/noisesh-test

axioms: build
	@./scripts/check-axioms.sh

pipe-test: build
	@./scripts/pipe-test.sh

pty-test: build
	@./scripts/pty-test.sh

signal-test: build
	@./scripts/signal-test.sh
