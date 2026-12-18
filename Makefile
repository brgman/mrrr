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

COMPOSE ?= $(shell if command -v podman-compose >/dev/null 2>&1; then echo "podman-compose"; \
             elif command -v podman >/dev/null 2>&1; then echo "podman compose"; \
             elif command -v docker >/dev/null 2>&1; then echo "docker compose"; fi)
			
RUN_BACKEND := $(COMPOSE) run --rm backend

.PHONY: help check-tools env deps dev-image backend-shell \
        backend-build backend-run backend-test backend-lint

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

dev-image: check-tools ## Build the Rust development image
	$(COMPOSE) build backend

deps: dev-image ## Download all project dependencies (inside the container)
	$(RUN_BACKEND) cargo fetch

backend-shell: ## Open a shell inside the Rust container
	$(RUN_BACKEND) bash

backend-build: ## Compile the back-end (debug)
	$(RUN_BACKEND) cargo build --locked

backend-run: ## Run the back-end on 127.0.0.1:50051 (Ctrl+C to stop)
	$(COMPOSE) up backend

backend-test: ## Run back-end unit tests
	$(RUN_BACKEND) cargo test --locked

backend-lint: ## Check formatting and run clippy with warnings as errors
	$(RUN_BACKEND) cargo fmt --check
	$(RUN_BACKEND) cargo clippy --locked --all-targets -- -D warnings