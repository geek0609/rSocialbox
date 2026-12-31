# rsocialbox build and test targets.
CARGO ?= cargo
DNS_MOCKS ?= $(CURDIR)/tests/servers/dns-mocks.txt
COMPOSE := docker compose -f tests/servers/docker-compose.yml

.PHONY: build package test integration check clippy doc docs fmt clean docker-up docker-down docker-logs

build:
	$(CARGO) build

package:
	$(CARGO) package --locked

test:
	$(CARGO) test

# Runs the integration tests against the test servers (start them with docker-up first)
integration:
	SOCIALBOX_DNS_MOCKS="$(DNS_MOCKS)" $(CARGO) test --test integration

check:
	$(CARGO) check --all-targets

clippy:
	$(CARGO) clippy --workspace --all-targets -- $(CLIPPY_FLAGS)

doc:
	$(CARGO) doc --no-deps

# Builds the documentation as a website, in target/doc and as target/rsocialbox-docs.zip
docs:
	RUSTDOCFLAGS="-D warnings" $(CARGO) doc --no-deps --locked
	echo '<meta http-equiv="refresh" content="0; url=rsocialbox/index.html">' > target/doc/index.html
	rm -f target/rsocialbox-docs.zip
	cd target/doc && zip -qr ../rsocialbox-docs.zip . -x .lock

fmt:
	$(CARGO) fmt --all

clean:
	$(CARGO) clean

# Starts empty test servers from the newest published image
docker-up:
	$(COMPOSE) pull --policy always
	$(COMPOSE) up -d --wait --force-recreate --renew-anon-volumes

docker-down:
	$(COMPOSE) down -v

docker-logs:
	$(COMPOSE) logs -f
