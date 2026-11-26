#!/usr/bin/env bash
set -euo pipefail

GREEN='\033[0;32m'
BLUE='\033[0;34m'
RED='\033[0;31m'
NC='\033[0m'

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SECRETS_DIR="$PROJECT_ROOT/.dev-secrets"
PID_DIR="$SECRETS_DIR/pids"
NGINX_STARTED=0
mkdir -p "$PID_DIR"
chmod 700 "$SECRETS_DIR" "$PID_DIR"

kill_pid_file() {
    local pid_file=$1
    if [ -f "$pid_file" ]; then
        local pid
        pid=$(tr -d '[:space:]' < "$pid_file" || true)
        if [[ "$pid" =~ ^[0-9]+$ ]]; then
            kill "$pid" 2>/dev/null || true
        fi
        rm -f "$pid_file"
    fi
}

cleanup() {
    echo -e "\n${BLUE}Servisler durduruluyor...${NC}"
    for pid_file in "$PID_DIR"/*.pid; do
        kill_pid_file "$pid_file"
    done
    if [ "$NGINX_STARTED" -eq 1 ] && command -v nginx >/dev/null 2>&1; then
        sudo nginx -c "$PROJECT_ROOT/nginx/nginx.conf" -s quit 2>/dev/null || true
    fi
    exit 0
}
trap cleanup INT TERM

for cmd in cargo pnpm curl nc; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo -e "${RED}Gerekli araç bulunamadı: $cmd${NC}"
        exit 1
    fi
done

# Eski süreçleri güvenli yerel PID dizininden temizle
for pid_file in "$PID_DIR"/*.pid; do
    kill_pid_file "$pid_file"
done

# .env varsa yükle
if [ -f "$PROJECT_ROOT/.env" ]; then
    set -a
    # shellcheck disable=SC1091
    source "$PROJECT_ROOT/.env"
    set +a
fi

# Dev anahtarları ve Argon2id kullanıcı dosyasını fail-closed üret
echo -e "${BLUE}Dev kripto anahtarları ve kimlik dosyaları hazırlanıyor...${NC}"
cargo run --locked -p key-gate -- --init-dev-secrets "$SECRETS_DIR"

export JWT_ED25519_PRIVATE_KEY_PATH="${JWT_ED25519_PRIVATE_KEY_PATH:-$SECRETS_DIR/jwt_ed25519_private.pem}"
export JWT_ED25519_PUBLIC_KEY_PATH="${JWT_ED25519_PUBLIC_KEY_PATH:-$SECRETS_DIR/jwt_ed25519_public.pem}"
export JWT_REVOCATION_FILE="${JWT_REVOCATION_FILE:-$SECRETS_DIR/revoked_jti.txt}"
export AUTH_USERS_FILE="${AUTH_USERS_FILE:-$SECRETS_DIR/users.json}"
export ARGON2_MAX_CONCURRENCY="${ARGON2_MAX_CONCURRENCY:-4}"
export CRYPT_KEYSTORE_PATH="${CRYPT_KEYSTORE_PATH:-$SECRETS_DIR/keystore.json}"
export SCRAMDB_PASSWORD="${SCRAMDB_PASSWORD:-scramdb-dev-password}"
export DATABASE_URL="${DATABASE_URL:-postgres://scramdb:${SCRAMDB_PASSWORD}@127.0.0.1:5432/scramdb}"
export IGGY_CONNECTION_STRING="${IGGY_CONNECTION_STRING:-iggy+tcp://iggy:iggy@127.0.0.1:8090?reconnection_retries=unlimited&reconnection_interval=1s}"
export IGGY_STREAM_NAME="${IGGY_STREAM_NAME:-vault-stream}"
export IGGY_TRANSFERS_TOPIC="${IGGY_TRANSFERS_TOPIC:-vault-transfers}"
export IGGY_SYNC_TOPIC="${IGGY_SYNC_TOPIC:-vault-sync}"
export ALLOWED_ORIGINS="${ALLOWED_ORIGINS:-http://localhost,http://localhost:5173}"
export COOKIE_SECURE="${COOKIE_SECURE:-false}"
export RUST_LOG="${RUST_LOG:-info}"

# ScramDB + Apache Iggy kontrolü (gerekirse docker compose ile başlat)
if ! nc -z 127.0.0.1 8090 2>/dev/null || ! nc -z 127.0.0.1 5432 2>/dev/null; then
    if command -v docker >/dev/null 2>&1; then
        echo -e "${BLUE}ScramDB (:5432) ve Apache Iggy (:8090) başlatılıyor...${NC}"
        docker compose -f "$PROJECT_ROOT/docker-compose.yml" up -d scramdb iggy
        for _ in $(seq 1 30); do
            if nc -z 127.0.0.1 8090 2>/dev/null && nc -z 127.0.0.1 5432 2>/dev/null; then
                break
            fi
            sleep 1
        done
    fi
fi

if ! nc -z 127.0.0.1 8090 2>/dev/null || ! nc -z 127.0.0.1 5432 2>/dev/null; then
    echo -e "${RED}ScramDB (127.0.0.1:5432) veya Apache Iggy (127.0.0.1:8090) erişilebilir değil!${NC}"
    echo "Lütfen 'docker compose up -d scramdb iggy' çalıştırın."
    exit 1
fi
echo -e "${GREEN}ScramDB ve Apache Iggy hazır!${NC}"

wait_health() {
    local url=$1
    local name=$2
    for _ in $(seq 1 45); do
        if curl -sf "$url" >/dev/null 2>&1; then
            echo -e "${GREEN}$name hazır!${NC}"
            return 0
        fi
        sleep 1
    done
    echo -e "${RED}$name sağlık kontrolü başarısız: $url${NC}"
    cleanup
    exit 1
}

echo -e "${BLUE}Rust mikroservisleri başlatılıyor...${NC}"
cargo run --locked -p key-gate &
echo $! > "$PID_DIR/key-gate.pid"

cargo run --locked -p jwt-validator &
echo $! > "$PID_DIR/jwt-validator.pid"

cargo run --locked -p vault-relay &
echo $! > "$PID_DIR/vault-relay.pid"

wait_health "http://127.0.0.1:8082/health" "key-gate"
wait_health "http://127.0.0.1:8084/health" "jwt-validator"
wait_health "http://127.0.0.1:8085/health" "vault-relay"

echo -e "${BLUE}SvelteKit frontend başlatılıyor...${NC}"
(cd "$PROJECT_ROOT/frontend" && pnpm install --frozen-lockfile && exec pnpm dev) &
echo $! > "$PID_DIR/frontend.pid"

if command -v nginx >/dev/null 2>&1; then
    echo -e "${BLUE}Nginx konfigürasyonu doğrulanıyor...${NC}"
    sudo nginx -t -c "$PROJECT_ROOT/nginx/nginx.conf"
    sudo nginx -c "$PROJECT_ROOT/nginx/nginx.conf" -s reload 2>/dev/null || sudo nginx -c "$PROJECT_ROOT/nginx/nginx.conf"
    NGINX_STARTED=1
fi

echo -e "${GREEN}Tüm servisler çalışıyor:${NC}"
echo "  Proxy (Nginx):     http://localhost"
echo "  Frontend:          http://localhost:5173"
echo "  key-gate:          http://127.0.0.1:8082"
echo "  jwt-validator:     http://127.0.0.1:8084"
echo "  vault-relay:       http://127.0.0.1:8085"

wait
