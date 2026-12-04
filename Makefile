.PHONY: dist

dist:
	@set -eu; \
	mkdir -p dist; \
	stage=$$(mktemp -d dist/.build.XXXXXX); \
	trap 'rm -rf "$$stage"' EXIT; \
	for arch in amd64 arm64; do \
		CGO_ENABLED=0 GOOS=linux GOARCH=$$arch go build -trimpath -o "$$stage/loglink" .; \
		go version -m "$$stage/loglink" > "$$stage/buildinfo"; \
		version=$$(awk '$$1 == "mod" {print $$3; exit}' "$$stage/buildinfo"); \
		test -n "$$version"; \
		if [ "$$version" = "(devel)" ]; then version=devel; fi; \
		archive="loglink-$$version-linux-$$arch.tar.gz"; \
		tar -czf "$$stage/$$archive" README.md LICENSE THIRD_PARTY_NOTICES LICENSES/GPL-2.0-only.txt \
			docs/images/curl-events.png testdata/NOTICE -C "$$stage" loglink; \
	done; \
	mv "$$stage"/*.tar.gz dist/
