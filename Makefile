# Developer shortcuts; CI runs the same commands (.github/workflows/ci.yml).
# WBFT_SPEC_DIR names a checkout of github.com/0xmhha/wbft-spec at the
# commit of spec.lock.

.PHONY: all build test lint deps e2e e2e-without-node-options e2e-node-options vectors catalog-check

all: build test lint

build:
	go build -o bin/wbft-inspector ./cmd/wbft-inspector
	go build -o bin/self-adapter ./adapters/self

test:
	go vet ./...
	go test -race ./...

lint: deps
	golangci-lint run ./...
	cd test/e2e && golangci-lint run ./...

deps:
	scripts/check-deps.sh

# End-to-end: the wbft simulator (pinned in test/e2e/go.mod) writes event
# streams and the inspector checks them; with WBFT_SPEC_DIR also every
# public vector against the wbft adapter. Needs cgo.
#
# The bundle run once per wbft node option (the test E2E_NODE_OPTIONS) takes
# longer than all the other tests together, so CI runs the two parts in
# separate jobs: e2e-node-options runs only that test and
# e2e-without-node-options every other one. Together they run each test
# once, as e2e does. WBFT_E2E_OPTION_PART=i/n (i from 0 to n-1) limits
# e2e-node-options to one of n parts of the options, for parallel jobs.
E2E_NODE_OPTIONS = TestSimulatorEventsWithNodeOptions

e2e: e2e-without-node-options e2e-node-options

e2e-without-node-options:
	cd test/e2e && WBFT_SPEC_DIR=$(WBFT_SPEC_DIR) go test -count=1 -timeout 30m -v -skip '^$(E2E_NODE_OPTIONS)$$' ./...

# The first command fails when no test has the name, so that a renamed test
# cannot leave this part without a test (e2e-without-node-options then runs it).
e2e-node-options:
	cd test/e2e && go test -list '^$(E2E_NODE_OPTIONS)$$' . | grep -x '$(E2E_NODE_OPTIONS)'
	cd test/e2e && go test -count=1 -timeout 30m -v -run '^$(E2E_NODE_OPTIONS)$$' ./...

# The inspector's own model against the vectors of the handlers it
# implements (round_timeout, config_at, quorum, proposer, is_justified,
# hash_with_round, seal_data), and its signer recovery and message reading
# against the crypto/ecdsa_recover and encoding/message_codec cases.
vectors: build
	bin/wbft-inspector vectors --impl bin/self-adapter --vectors $(WBFT_SPEC_DIR)/spec/vectors --runner timers --handler round_timeout --out /dev/null
	bin/wbft-inspector vectors --impl bin/self-adapter --vectors $(WBFT_SPEC_DIR)/spec/vectors --runner chain --handler config_at --out /dev/null
	bin/wbft-inspector vectors --impl bin/self-adapter --vectors $(WBFT_SPEC_DIR)/spec/vectors --runner validators --handler quorum --out /dev/null
	bin/wbft-inspector vectors --impl bin/self-adapter --vectors $(WBFT_SPEC_DIR)/spec/vectors --runner validators --handler proposer --out /dev/null
	bin/wbft-inspector vectors --impl bin/self-adapter --vectors $(WBFT_SPEC_DIR)/spec/vectors --runner state_machine --handler is_justified --out /dev/null
	bin/wbft-inspector vectors --impl bin/self-adapter --vectors $(WBFT_SPEC_DIR)/spec/vectors --runner encoding --handler hash_with_round --out /dev/null
	bin/wbft-inspector vectors --impl bin/self-adapter --vectors $(WBFT_SPEC_DIR)/spec/vectors --runner crypto --handler seal_data --out /dev/null
	WBFT_SPEC_VECTORS=$(WBFT_SPEC_DIR)/spec/vectors go test -count=1 -run TestSpecVectors ./internal/spec/secp256k1/ ./internal/spec/message/

# The embedded requirement list against the specification, and a catalog
# row for every Observable requirement of A-05 and A-06.
catalog-check: build
	bin/wbft-inspector catalog coverage --spec $(WBFT_SPEC_DIR)/spec --chapters A-05,A-06
	WBFT_SPEC_VECTORS=$(WBFT_SPEC_DIR)/spec/vectors go test -count=1 -run TestParsesPublishedVectors ./internal/yamlsubset/
