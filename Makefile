COMPOSE ?= docker compose
COMPOSE_BUILD = $(COMPOSE) -f docker-compose.yml -f docker-compose.build.yml
USERNAME ?=

.PHONY: help up up-local pull down logs build create-admin test test-local test-live secrets config ps

help:
	@echo "make secrets       print fresh APP_ENCRYPTION_KEY / SESSION_SECRET values for .env"
	@echo "make up            pull the GHCR images (IMAGE_TAG in .env) and start web + worker"
	@echo "make up-local      build the images from this checkout and start them"
	@echo "make pull          pull newer GHCR images (then 'make up' to restart on them)"
	@echo "make down          stop everything (data volume is kept)"
	@echo "make logs          follow logs (the first-run setup code is printed by 'web')"
	@echo "make create-admin  create an admin from the CLI (USERNAME=name optional)"
	@echo "make test          run the test suite in a container"
	@echo "make test-local    run the test suite with the local python"
	@echo "make test-live     run live namespace tests inside the worker container"
	@echo "make config        validate docker-compose.yml"

.env:
	@echo ".env missing: cp .env.example .env and fill in the secrets (make secrets)"; exit 1

secrets:
	@python3 -c "import base64,os,secrets; print('APP_ENCRYPTION_KEY=' + base64.urlsafe_b64encode(os.urandom(32)).decode()); print('SESSION_SECRET=' + secrets.token_urlsafe(48))"

up: .env
	$(COMPOSE) pull
	$(COMPOSE) up -d

# Build from this checkout instead of using the GHCR images.
up-local: .env
	$(COMPOSE_BUILD) up -d --build

down:
	$(COMPOSE) down

logs:
	$(COMPOSE) logs -f --tail=200

ps:
	$(COMPOSE) ps

pull: .env
	$(COMPOSE) pull

build: .env
	$(COMPOSE_BUILD) build

create-admin: .env
	$(COMPOSE) exec web python -m app.cli create-admin $(if $(USERNAME),--username $(USERNAME),)

test:
	docker build -f web/Dockerfile --target test -t multi-exit-scanner-test:local .
	docker run --rm --network none multi-exit-scanner-test:local

test-local:
	python3 -m pytest

# Live namespace tests, run with exactly the worker's runtime restrictions.
test-live:
	docker build -f worker/Dockerfile --target livetest -t multi-exit-scanner-livetest:local .
	docker run --rm --cap-drop ALL --cap-add NET_ADMIN --cap-add NET_RAW --cap-add SETFCAP --device /dev/net/tun \
	  --security-opt no-new-privileges:true --security-opt seccomp=$(CURDIR)/seccomp/worker.json \
	  multi-exit-scanner-livetest:local

config:
	$(COMPOSE) config --quiet && echo "docker-compose.yml OK"
	$(COMPOSE_BUILD) config --quiet && echo "docker-compose.build.yml override OK"
