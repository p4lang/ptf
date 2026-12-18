# SPDX-FileCopyrightText: 2021 Nex Sabre
#
# SPDX-License-Identifier: Apache-2.0

.PHONY: format-check
format-check:
	@echo "Checking format..."
	uv run ruff format --check src/ ptf

.PHONY: format
format:
	@echo "Formatting..."
	uv run ruff format src/ ptf

.PHONY: lint
lint:
	@echo "Linting..."
	uv run ruff check .

.PHONY: type-check
type-check:
	@echo "Checking types..."
	uv run --locked --group type-check ty check --python-platform linux --error-on-warning src/ptf ptf utests

.PHONY: set-dev
set-dev:
	@echo "Installing dev-dependencies..."
	uv sync --dev

.PHONY: test
test:
	@echo "Running tests..."
	export PYTHONPATH=${PWD}/src && uv run pytest utests/

.PHONY: build
build:
	@echo "Building distributions..."
	uv build
