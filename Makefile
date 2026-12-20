# Douve 빌드 진입점. `make help` 참고.
ifeq ($(origin VERSION), undefined)
VERSION := $(shell scripts/version.sh)
endif
# 로컬 빌드는 기본으로 서명하지 않는다: 서명 없는 Agent 판은 관리자가 화면에서 패스키로 승인해야 올라간다.
# 자기 키로 서명하려면 SIGNING_KEY=<비밀키 파일> (Hub의 release_keys와 각 서버의 trusted-keys에 공개키가 있어야 한다).
SIGNING_KEY ?=
GO_LDFLAGS := -s -w -X github.com/5sick/douve/internal/version.Version=$(VERSION)

.PHONY: help all hub hub-release package upgrade agent cli test e2e fuzz fmt lint clean

help:
	@echo "make hub         - douve-hub 빌드 (build/douve-hub, 정적)"
	@echo "make agent       - douve-agent 빌드 (dist/douve-agent-linux-{amd64,arm64}, 서명)"
	@echo "make test        - 전체 테스트 (go vet + go test)"
	@echo "make e2e         - E2E 테스트 (가짜 Google·텔레그램·웹훅 서버, 실제 Agent, Chromium 가상 인증기)"
	@echo "                   (필요: python3-jwt, npx playwright install chromium-headless-shell)"
	@echo "make package     - 배포용 Hub(amd64·arm64) + Agent + .deb 패키지 (dist/, dist/pkg/)"
	@echo "make upgrade     - 이 서버의 Hub·Agent 배포 파일 올리기 (DB 백업, 이전 판 .prev 보관, Hub 재시작)"
	@echo "make fuzz        - 퍼징 (FUZZTIME=60초씩)"
	@echo "make fmt         - 코드 포맷 (gofmt)"
	@echo "make lint        - 정적 검사 (go vet, shellcheck)"
	@echo "make clean       - 빌드 산출물 삭제"

all: hub agent

hub:  ## Go Hub (정적) → build/douve-hub
	CGO_ENABLED=0 go build -trimpath -ldflags "$(GO_LDFLAGS)" -o build/douve-hub ./cmd/douve-hub

hub-release:  ## 배포용 Go Hub (정적, amd64·arm64) → dist/douve-hub-linux-*
	@for arch in amd64 arm64; do \
		echo "build douve-hub linux/$$arch"; \
		CGO_ENABLED=0 GOOS=linux GOARCH=$$arch go build -trimpath \
			-ldflags "$(GO_LDFLAGS)" -o dist/douve-hub-linux-$$arch ./cmd/douve-hub || exit 1; \
	done
	scripts/agent-licenses.sh douve-hub > dist/THIRD_PARTY_LICENSES-hub.txt

package: hub hub-release agent  ## .deb 패키지 → dist/pkg/ (dpkg-deb, CI 없이 이 서버에서)
	scripts/package-deb.sh

# 빌드는 일반 사용자로(서명 키가 그 사람 홈에 있다), 설치만 sudo로 한다.
upgrade: hub-release agent cli  ## 이 서버의 Hub와 Agent 배포 파일을 올린다 (DB 백업·이전 판 보관 포함)
	sudo deploy/install-hub.sh dist/douve-hub-linux-$$(go env GOARCH)

cli:  ## 내 컴퓨터용 명령줄 도구 (douve login·ssh): build/douve와 dist/cli/ (리눅스·맥·윈도우)
	CGO_ENABLED=0 go build -trimpath -ldflags "$(GO_LDFLAGS)" -o build/douve ./cmd/douve
	@mkdir -p dist/cli; for t in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64; do \
		ext=""; [ "$${t%/*}" = windows ] && ext=.exe; \
		CGO_ENABLED=0 GOOS=$${t%/*} GOARCH=$${t#*/} go build -trimpath -ldflags "$(GO_LDFLAGS)" \
			-o dist/cli/douve-$${t%/*}-$${t#*/}$$ext ./cmd/douve || exit 1; \
	done

agent:
	@for arch in amd64 arm64; do \
		echo "build douve-agent linux/$$arch"; \
		CGO_ENABLED=0 GOOS=linux GOARCH=$$arch go build -trimpath \
			-ldflags "$(GO_LDFLAGS)" -o dist/douve-agent-linux-$$arch ./cmd/douve-agent || exit 1; \
	done
	cd dist && sha256sum douve-agent-linux-amd64 douve-agent-linux-arm64 > SHA256SUMS
	scripts/agent-licenses.sh > dist/THIRD_PARTY_LICENSES-agent.txt
	echo "$(VERSION)" > dist/VERSION
	CGO_ENABLED=0 go build -trimpath -o dist/douve-sign ./cmd/douve-sign
	@# SIGNING_KEY를 주면 SHA256SUMS에 서명 (없으면 Agent는 관리자 패스키 승인이 있어야 받는다)
	@if [ -n "$(SIGNING_KEY)" ] && [ ! -f "$(SIGNING_KEY)" ]; then echo "서명 키 파일이 없습니다: $(SIGNING_KEY)"; exit 1; fi
	@if [ -n "$(SIGNING_KEY)" ]; then dist/douve-sign sign "$(SIGNING_KEY)" dist/SHA256SUMS "$(VERSION)"; \
	else echo "서명하지 않음 — 올리려면 서버 목록 화면에서 패스키 승인"; rm -f dist/SHA256SUMS.minisig; fi

test:
	go vet ./...
	go test ./...

e2e: hub agent cli
	tests/e2e/google_flow.sh build/douve-hub
	tests/e2e/agent_flow.sh build/douve-hub dist
	tests/e2e/settings_flow.sh build/douve-hub
	tests/e2e/edge_flow.sh build/douve-hub dist
	tests/e2e/multi_edge_flow.sh build/douve-hub dist
	tests/e2e/devnet_flow.sh build/douve-hub dist
	tests/e2e/edge_split_flow.sh build/douve-hub dist
	tests/e2e/tailscale_flow.sh build/douve-hub
	tests/e2e/terminal_flow.sh build/douve-hub dist
	tests/e2e/desktop_flow.sh build/douve-hub dist
	tests/e2e/ssh_flow.sh build/douve-hub dist build/douve
	tests/e2e/member_flow.sh build/douve-hub dist
	tests/e2e/security_flow.sh build/douve-hub dist
	tests/e2e/checkup_flow.sh build/douve-hub dist
	tests/e2e/reach_flow.sh build/douve-hub dist
	tests/e2e/recovery_flow.sh build/douve-hub
	tests/e2e/update_flow.sh build/douve-hub dist
	tests/e2e/rbac_flow.sh build/douve-hub
	tests/e2e/compose_flow.sh build/douve-hub dist
	tests/e2e/backup_flow.sh build/douve-hub dist
	ENGINE=podman tests/e2e/compose_flow.sh build/douve-hub dist
	ENGINE=podman tests/e2e/backup_flow.sh build/douve-hub dist
	tests/e2e/podman_user_flow.sh build/douve-hub dist
	cd tests/e2e/browser && npm ci --no-audit --no-fund >/dev/null && node passkey_flow.mjs ../../../build/douve-hub && node invite_flow.mjs ../../../build/douve-hub

fuzz:  ## 퍼징 (FUZZTIME=60초씩)
	scripts/fuzz.sh go

fmt:
	gofmt -w cmd internal

lint:
	go vet ./...
	@if ls deploy/*.sh >/dev/null 2>&1; then shellcheck deploy/*.sh; fi

clean:
	rm -rf build dist

