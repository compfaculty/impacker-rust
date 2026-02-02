# Impacker Rust — Makefile (GNU Make)
# Use: make [target]. On Windows: mingw32-make or make (Git for Windows / Chocolatey).

.PHONY: all build build-dev test lint fmt fmt-check clippy check clean install run help doc

CARGO ?= cargo
BINARY ?= mssqlclient
ARGS ?= --help

# Default target
all: build

# Release build (whole workspace)
build:
	$(CARGO) build --release --workspace

# Debug build (faster compile, for dev)
build-dev:
	$(CARGO) build --workspace

# Run tests
test:
	$(CARGO) test --workspace

# Lint: format check + clippy
lint: fmt-check clippy

# Format code (in-place)
fmt:
	$(CARGO) fmt

# Check format only (CI)
fmt-check:
	$(CARGO) fmt -- --check

# Clippy with warnings as errors
clippy:
	$(CARGO) clippy --workspace --all-targets -- -D warnings

# Quick check (no codegen, fast)
check:
	$(CARGO) check --workspace

# Remove target dir
clean:
	$(CARGO) clean

# Install mssqlclient binary to ~/.cargo/bin
install:
	$(CARGO) install --path $(BINARY)

# Run mssqlclient (default ARGS=--help). Example: make run ARGS="user@192.168.1.10"
run:
	$(CARGO) run -p $(BINARY) --release -- $(ARGS)

# Build docs (output in target/doc)
doc:
	$(CARGO) doc --workspace --no-deps

# Show this help
help:
	@echo "Impacker Rust — targets:"
	@echo "  all, build     Release build (default)"
	@echo "  build-dev      Debug build"
	@echo "  test           Run tests"
	@echo "  lint           fmt-check + clippy"
	@echo "  fmt            Format code"
	@echo "  fmt-check      Check format (CI)"
	@echo "  clippy         Clippy -D warnings"
	@echo "  check          cargo check"
	@echo "  clean          Remove target/"
	@echo "  install        cargo install --path mssqlclient"
	@echo "  run            Run mssqlclient --help (ARGS= for custom args)"
	@echo "  doc            Build docs"
	@echo "  help           This message"
