.PHONY: fmt test vet build frontend-check docker-up docker-down clean

fmt:
	cd backend && go fmt ./...

test:
	cd backend && go test ./...

vet:
	cd backend && go vet ./...

build:
	cd backend && go build ./cmd/server

frontend-check:
	cd frontend && npm run typecheck && npm run build

docker-up:
	cd deploy && docker compose up -d --build

docker-down:
	cd deploy && docker compose down

clean:
	rm -rf backend/server frontend/dist
