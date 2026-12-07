.DEFAULT_GOAL := help
# A second instance with its own settings and state:
#   make up ENV=.env.shop PROJECT=epaphras-shop
ENV ?= .env
PROJECT ?= epaphras
DC := EPAPHRAS_ENV=$(ENV) docker compose -p $(PROJECT)
PY := python3

.PHONY: help up down logs restart test preview once send-now resend mailpit-test

help: ## Show targets
	@awk 'BEGIN {FS = ":.*##"} /^[a-zA-Z_-]+:.*##/ {printf "  %-13s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

$(ENV):
	cp example.env $(ENV)
	@echo "created $(ENV) from example.env — fill it in"; exit 1

up: $(ENV) ## Build and start the service in the background
	$(DC) up -d --build

down: ## Stop the service (state is kept in the volume)
	$(DC) down

restart: ## Rebuild and restart
	$(DC) up -d --build --force-recreate

logs: ## Follow the service log
	$(DC) logs -f

test: ## Run the unit tests
	$(PY) -m unittest discover -s tests -v

preview: $(ENV) ## Read the mailbox read-only and write the digest to data/preview/ (sends nothing, changes nothing)
	DATA_DIR=./data $(PY) -m epaphras --env $(ENV) --dry-run

once: $(ENV) ## One poll + digest if due, using the container's state volume
	$(DC) run --rm epaphras --once

send-now: $(ENV) ## One poll + send the digest now regardless of DIGEST_TIME
	$(DC) run --rm epaphras --once --now

resend: $(ENV) ## Rebuild the last digest from stored reports and send it again
	$(DC) run --rm epaphras --resend

mailpit-test: ## Digest the test fixtures and deliver it to a local Mailpit (localhost:1025)
	env -i PATH="$$PATH" HOME="$$HOME" EMAIL=dmarc@example.org PASSWORD=- IMAP_HOST=- \
	  FWD_REPORT_EMAIL=you@example.org SMTP_HOST=localhost SMTP_PORT=1025 SMTP_SECURITY=none SMTP_USER= \
	  DATA_DIR=./data/mailpit-test $(PY) -m epaphras --env /dev/null --file tests/fixtures/*
