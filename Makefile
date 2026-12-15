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
.DEFAULT_GOAL := deps

REQUIRED_TOOLS := cargo rustc flutter protoc docker
BACKEND_DIR    := backend

.PHONY: check-tools deps backend-build backend-run backend-test backend-lint

deps: check-tools ## Download all project dependencies
	cd $(BACKEND_DIR) && cargo fetch --locked

backend-build: ## Compile the back-end (debug)
	cd $(BACKEND_DIR) && cargo build --locked

backend-run: ## Run the back-end (reads ../.env)
	cd $(BACKEND_DIR) && cargo run --locked

backend-test: ## Run back-end unit tests
	cd $(BACKEND_DIR) && cargo test --locked

backend-lint: ## Check formatting and run clippy with warnings as errors
	cd $(BACKEND_DIR) && cargo fmt --check
	cd $(BACKEND_DIR) && cargo clippy --locked --all-targets -- -D warnings