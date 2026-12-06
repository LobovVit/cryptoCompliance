# Контур — крипто-комплаенс ВЭД

Рабочий MVP для компаний Беларуси: PostgreSQL, изоляция организаций, авторизация и роли, досье ВЭД, ручные решения и реальный санкционный скрининг криптоадреса через Chainalysis.

## Локальный запуск

Нужны Go по версии из [go.mod](go.mod) и PostgreSQL 17 в Docker.

```sh
cp .env.example .env
docker compose up -d --wait postgres
set -a; source .env; set +a
env -u GOROOT go run .
```

Открыть http://127.0.0.1:8080 и войти данными `ADMIN_EMAIL` / `ADMIN_PASSWORD`. Первый владелец создаётся только в пустой базе. Пароль должен содержать не менее 12 символов. `.env` не коммитится.

## Проверки

```sh
env -u GOROOT go test -race ./...
env -u GOROOT go vet ./...
env -u GOROOT go build -o /tmp/cryptocompliance .
node --check web/app.js
python3 scripts/check-doc-links.py
```

## Документация

[Оглавление документации](docs/README.md).
