# fscan Makefile
# 

.PHONY: help test test-cover build build-web build-ui build-debug build-race lint lint-fix clean ci deps install-tools stress-test

# 
.DEFAULT_GOAL := help

# 
BINARY_NAME := fscan
GO := go
GOLANGCI_LINT := golangci-lint

# 
BLUE := \033[0;34m
GREEN := \033[0;32m
RED := \033[0;31m
NC := \033[0m # No Color

## help: 
help:
	@echo "$(BLUE)fscan $(NC)"
	@echo ""
	@echo "$(GREEN):$(NC)"
	@grep -E '^## ' $(MAKEFILE_LIST) | sed 's/^## /  /'
	@echo ""

## deps: 
deps:
	@echo "$(BLUE)...$(NC)"
	$(GO) mod download
	$(GO) mod verify
	@echo "$(GREEN)✓ $(NC)"

## test: 
test:
	@echo "$(BLUE)...$(NC)"
	# go testveti18n.GetTextFvetprintf
	# golangci-lintvet.golangci.ymlprintf
	$(GO) test -vet=off -race -v ./...
	@echo "$(GREEN)✓ $(NC)"

## test-cover: 
test-cover:
	@echo "$(BLUE)...$(NC)"
	# go testvet
	$(GO) test -vet=off -race -coverprofile=coverage.out -covermode=atomic ./...
	@echo ""
	@echo "$(BLUE):$(NC)"
	$(GO) tool cover -func=coverage.out | tail -1
	@echo ""
	@echo "$(GREEN) HTML : coverage.html$(NC)"
	$(GO) tool cover -html=coverage.out -o coverage.html
	@echo "$(GREEN)✓ $(NC)"

## build:  pprof
build:
	@echo "$(BLUE) pprof...$(NC)"
	$(GO) build -ldflags="-s -w" -trimpath -o $(BINARY_NAME) .
	@echo "$(GREEN)✓ : $(BINARY_NAME)$(NC)"

## build-web: Web UI
build-web: build-ui
	@echo "$(BLUE)Web...$(NC)"
	$(GO) build -tags web -ldflags="-s -w" -trimpath -o $(BINARY_NAME)-web .
	@echo "$(GREEN)✓ : $(BINARY_NAME)-web$(NC)"
	@echo "$(BLUE):  ./$(BINARY_NAME)-web -web Web$(NC)"

## build-ui: Node.jsnpm
build-ui:
	@echo "$(BLUE)...$(NC)"
	@if [ ! -d "web-ui" ]; then \
		echo "$(RED): web-ui $(NC)"; \
		echo ""; \
		exit 1; \
	fi
	@cd web-ui && npm install && npm run build
	@rm -rf web/dist
	@cp -r web-ui/dist web/dist
	@echo "$(GREEN)✓ $(NC)"

## build-debug:  pprof
build-debug:
	@echo "$(BLUE) pprof...$(NC)"
	$(GO) build -tags=debug -o $(BINARY_NAME)_debug .
	@echo "$(GREEN)✓ : $(BINARY_NAME)_debug$(NC)"
	@echo "$(BLUE):  http://localhost:6060/debug/pprof$(NC)"

## build-race:  race 
build-race:
	@echo "$(BLUE) race ...$(NC)"
	$(GO) build -race -tags=debug -o $(BINARY_NAME)_race .
	@echo "$(GREEN)✓ : $(BINARY_NAME)_race$(NC)"
	@echo "$(BLUE): $(NC)"

## build-all: 
build-all:
	@echo "$(BLUE)...$(NC)"
	@echo "Windows amd64..."
	GOOS=windows GOARCH=amd64 $(GO) build -o dist/$(BINARY_NAME)-windows-amd64.exe .
	@echo "Linux amd64..."
	GOOS=linux GOARCH=amd64 $(GO) build -o dist/$(BINARY_NAME)-linux-amd64 .
	@echo "Darwin amd64..."
	GOOS=darwin GOARCH=amd64 $(GO) build -o dist/$(BINARY_NAME)-darwin-amd64 .
	@echo "$(GREEN)✓ $(NC)"

## lint: 
lint:
	@echo "$(BLUE)...$(NC)"
	@command -v $(GOLANGCI_LINT) >/dev/null 2>&1 || \
		{ echo "$(RED): golangci-lint $(NC)"; \
		  echo " 'make install-tools' "; \
		  exit 1; }
	$(GOLANGCI_LINT) run ./...
	@echo "$(GREEN)✓ $(NC)"

## lint-fix: 
lint-fix:
	@echo "$(BLUE)...$(NC)"
	@command -v $(GOLANGCI_LINT) >/dev/null 2>&1 || \
		{ echo "$(RED): golangci-lint $(NC)"; \
		  echo " 'make install-tools' "; \
		  exit 1; }
	$(GOLANGCI_LINT) run --fix ./...
	@echo "$(GREEN)✓ $(NC)"

## clean: 
clean:
	@echo "$(BLUE)...$(NC)"
	rm -f $(BINARY_NAME) $(BINARY_NAME).exe
	rm -f $(BINARY_NAME)_debug $(BINARY_NAME)_debug.exe
	rm -f $(BINARY_NAME)_race $(BINARY_NAME)_race.exe
	rm -f coverage.out coverage.html
	rm -rf dist/ tests/logs/
	@echo "$(GREEN)✓ $(NC)"

## stress-test:  build-debug
stress-test:
	@echo "$(BLUE)...$(NC)"
	@if [ ! -f $(BINARY_NAME)_debug ] && [ ! -f $(BINARY_NAME)_debug.exe ]; then \
		echo "$(RED): $(BINARY_NAME)_debug $(NC)"; \
		echo " 'make build-debug'"; \
		exit 1; \
	fi
	@if [ -f tests/stress_test.sh ]; then \
		bash tests/stress_test.sh; \
	else \
		echo "$(RED): tests/stress_test.sh $(NC)"; \
		echo ""; \
		exit 1; \
	fi

## ci: CIlint + test + build
ci: lint test build
	@echo "$(GREEN)✓ CI$(NC)"

## install-tools: 
install-tools:
	@echo "$(BLUE)...$(NC)"
	@echo " golangci-lint..."
	@if command -v $(GOLANGCI_LINT) >/dev/null 2>&1; then \
		echo "$(GREEN)✓ golangci-lint $(NC)"; \
		$(GOLANGCI_LINT) version; \
	else \
		echo "$(BLUE) golangci-lint...$(NC)"; \
		if command -v go >/dev/null 2>&1; then \
			echo " go install ..."; \
			go install github.com/golangci/golangci-lint/cmd/golangci-lint@latest && \
			echo "$(GREEN)✓ golangci-lint $(NC)" && \
			$(GOLANGCI_LINT) version || \
			{ echo "$(RED)✗ :$(NC)"; \
			  echo "  go install github.com/golangci/golangci-lint/cmd/golangci-lint@latest"; \
			  echo ": https://golangci-lint.run/welcome/install/"; \
			  exit 1; }; \
		else \
			echo "$(RED)✗ Go  golangci-lint$(NC)"; \
			exit 1; \
		fi; \
	fi

## fmt: 
fmt:
	@echo "$(BLUE)...$(NC)"
	$(GO) fmt ./...
	@echo "$(GREEN)✓ $(NC)"

## vet:  go vetprintf
vet:
	@echo "$(BLUE) go vet...$(NC)"
	$(GO) vet -printf=false ./...
	@echo "$(GREEN)✓ go vet $(NC)"
