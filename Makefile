.PHONY: build run test vet tidy

build: ## Build every package
	go build ./...

run: ## Run the main package
	go run .

test: ## Run the tests
	go test ./...

vet: ## Report suspicious code
	go vet ./...

tidy: ## Tidy go.mod and go.sum
	go mod tidy

commit: 	
	@git add .
	@git commit -a -m "$(filter-out $@,$(MAKECMDGOALS))"
	@git pull
	@git push

%:
	@:		

# Debugging: `make debug` in ackyDevelop opens the Debug window.
DEBUG_PKG   ?= .
DEBUG_ARGS  ?=
DEBUG_FLAGS ?=
DEBUG_BIN   ?= $(or $(TMPDIR),/tmp)/EnvDesktop-debug-$$$$
DLV         ?= dlv
DLV_LISTEN  ?= 127.0.0.1:0

.PHONY: debug
debug: ## Run under the debugger
	$(DLV) debug $(DEBUG_PKG) --headless --listen=$(DLV_LISTEN) --output="$(DEBUG_BIN)" --build-flags="$(DEBUG_FLAGS)" -- $(DEBUG_ARGS)
