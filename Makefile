# **************************************************************************** #
#                                                                              #
#                                                         :::      ::::::::    #
#    Makefile                                           :+:      :+:    :+:    #
#                                                     +:+ +:+         +:+      #
#    By: abergman <abergman@student.42.fr>          +#+  +:+       +#+         #
#                                                 +#+#+#+#+#+   +#+            #
#    Created: 2026/09/21 08:55:15 by abergman          #+#    #+#              #
#    Updated: 2026/10/16 12:50:04 by abergman         ###   ########.fr        #
#                                                                              #
# **************************************************************************** #

SHELL := /bin/sh
.DEFAULT_GOAL := help

COMPOSE ?= $(shell if command -v podman-compose >/dev/null 2>&1; then echo "podman-compose"; \
             elif command -v podman >/dev/null 2>&1; then echo "podman compose"; \
             elif command -v docker >/dev/null 2>&1; then echo "docker compose"; fi)
RUN_BACKEND := $(COMPOSE) run --rm --no-deps backend

.PHONY: help check-tools env deps dev-image backend-shell \
        backend-build backend-run backend-test backend-lint backend-fmt \
        grpc-list grpc-health db-up db-down db-psql

help: ## Show available targets
	@grep -E '^[a-zA-Z_-]+:.*## ' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*## "}; {printf "  %-14s %s\n", $$1, $$2}'

check-tools: ## Verify that a container engine with compose is installed
	@if [ -z "$(COMPOSE)" ]; then \
		echo "  [missing] podman or docker"; \
		exit 1; \
	fi
	@$(COMPOSE) version >/dev/null 2>&1 || { \
		echo "  [missing] '$(COMPOSE)' does not work (install podman-compose?)"; \
		exit 1; \
	}
	@echo "  [ok]      $(COMPOSE)"

env: ## Create .env from .env.example (never overwrites an existing .env)
	@if [ -f .env ]; then \
		echo ".env already exists, left untouched."; \
	else \
		umask 077 && cp .env.example .env && \
		echo ".env created with mode 600. Fill in the secrets."; \
	fi

dev-image: check-tools ## Build the Rust development image
	$(COMPOSE) build backend

deps: dev-image ## Download all project dependencies (inside the container)
	$(RUN_BACKEND) cargo fetch

backend-shell: ## Open a shell inside the Rust container
	$(RUN_BACKEND) bash

backend-build: ## Compile the back-end (debug)
	$(RUN_BACKEND) cargo build --locked

backend-run: ## Run the back-end on 127.0.0.1:50051 (needs: make db-up)
	$(COMPOSE) run --rm --no-deps --service-ports backend

backend-test: ## Run back-end unit tests
	$(RUN_BACKEND) cargo test --locked

backend-fmt: ## Reformat Rust code in place (rustfmt)
	$(RUN_BACKEND) cargo fmt

backend-lint: ## Check formatting and run clippy with warnings as errors
	$(RUN_BACKEND) cargo fmt --check
	$(RUN_BACKEND) cargo clippy --locked --all-targets -- -D warnings

backend-re:
	podman ps --format '{{.ID}}  {{.Names}}  {{.Ports}}' | grep 50051
	podman ps -a --filter name=backend --format '{{.ID}}' | xargs -r podman rm -f
	make backend-run

grpc-list: ## List gRPC services (needs backend-run + GRPC_REFLECTION=true)
	$(COMPOSE) --profile tools run --rm grpcurl -plaintext backend:50051 list

grpc-health: ## Call the standard health check on the running back-end
	$(COMPOSE) --profile tools run --rm grpcurl -plaintext \
		-H 'x-platform: cli' -H 'x-device: grpcurl' -H 'x-app-version: dev' \
		backend:50051 grpc.health.v1.Health/Check

db-up: ## Start PostgreSQL in the background and wait until it is healthy
	$(COMPOSE) up -d db

db-down: ## Stop PostgreSQL (data is kept in the pgdata volume)
	$(COMPOSE) stop db

db-psql: ## Open a psql shell inside the database container
	$(COMPOSE) exec db sh -c 'psql -U "$$POSTGRES_USER" -d "$$POSTGRES_DB"'