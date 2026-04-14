# Инструкция: запустить и проверить Token Exchange руками

## Требования

- Docker Desktop запущен
- curl установлен (или используй Postman / Insomnia)
- python3 установлен (опционально, для красивого вывода JSON)

---

## 1. Запуск всех сервисов

```bash
# Из корневой папки проекта (C:\Delphington\Auth или /путь/к/Auth)
cd Auth

# Собрать образы и запустить все три контейнера
docker compose up --build
```

Ждёшь пока в консоли появятся три строки:
```
identity-service-1  | Started IdentityApplication in ...
service-a-1         | Started ServiceAApplication in ...
service-b-1         | Started ServiceBApplication in ...
```

> Первый запуск долгий (~5 мин) — Maven скачивает зависимости внутри Docker.
> Повторный запуск быстрый — слои закэшированы.

Сервисы доступны по адресам:
- identity-service → http://localhost:9000
- service-a        → http://localhost:8080
- service-b        → http://localhost:8081

---

## 2. Проверка что всё живо

```bash
curl http://localhost:9000/actuator/health
curl http://localhost:8080/actuator/health
curl http://localhost:8081/actuator/health
```

Каждый должен вернуть:
```json
{"status":"UP"}
```

---

## 3. Получить первичный токен (token1) — client_credentials grant

Это токен для `client-app` с доступом к service-a.

```bash
curl -s -X POST http://localhost:9000/oauth2/token \
  -u "client-app:client-app-secret" \
  -d "grant_type=client_credentials&scope=service-a.read"
```

**Ответ:**
```json
{
  "access_token": "eyJraWQiOi...",
  "scope": "service-a.read",
  "token_type": "Bearer",
  "expires_in": 3599
}
```

**Сохрани токен в переменную** (для удобства):
```bash
# Linux / macOS / Git Bash
TOKEN1=$(curl -s -X POST http://localhost:9000/oauth2/token \
  -u "client-app:client-app-secret" \
  -d "grant_type=client_credentials&scope=service-a.read" \
  | python3 -c "import sys,json; print(json.load(sys.stdin)['access_token'])")

echo $TOKEN1
```

**Декодировать token1 вручную** (смотрим что внутри):
```bash
# JWT состоит из трёх частей: header.payload.signature
# Берём payload (вторую часть) и декодируем base64

echo $TOKEN1 | cut -d. -f2 | base64 -d 2>/dev/null | python3 -m json.tool
```

Увидишь:
```json
{
    "sub": "client-app",
    "aud": ["client-app"],
    "grant_type": "client_credentials",
    "scope": ["service-a.read"],
    "iss": "http://identity-service:9000",
    "client_id": "client-app",
    "exp": 1776206432,
    "iat": 1776202832,
    "jti": "..."
}
```

---

## 4. Вызвать service-a — запускает полный Token Exchange

```bash
curl -s http://localhost:8080/api/hello \
  -H "Authorization: Bearer $TOKEN1"
```

Или явно вставить токен:
```bash
curl -s http://localhost:8080/api/hello \
  -H "Authorization: Bearer eyJraWQiOi..."
```

**Что происходит за кулисами:**
1. service-a принимает token1
2. service-a идёт в identity-service и делает Token Exchange (ШАГ ниже)
3. service-a получает token2
4. service-a вызывает service-b с token2
5. service-a возвращает объединённый ответ

**Ответ:**
```json
{
    "service": "service-a",
    "message": "Token Exchange выполнен успешно!",
    "original_token": {
        "sub": "client-app",
        "client_id": "client-app",
        "scope": "[service-a.read]",
        "grant_type": "client_credentials",
        "iss": "http://identity-service:9000"
    },
    "service_b_response": {
        "service": "service-b",
        "message": "Секретные данные из Service-B! Token Exchange сработал.",
        "received_token_info": {
            "sub": "service-a",
            "client_id": "service-a",
            "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "scope": "[service-b.read]",
            "iss": "http://identity-service:9000",
            "exp": "2026-..."
        }
    }
}
```

---

## 5. Выполнить Token Exchange вручную (то что делает service-a внутри)

```bash
# Нужен token1 из шага 3
curl -s -X POST http://localhost:9000/oauth2/token \
  -u "service-a:service-a-secret" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer" \
  -d "assertion=$TOKEN1" \
  -d "scope=service-b.read"
```

**Ответ:**
```json
{
  "access_token": "eyJraWQiOi... (token2)",
  "scope": "service-b.read",
  "token_type": "Bearer",
  "expires_in": 3599
}
```

**Сохрани token2:**
```bash
TOKEN2=$(curl -s -X POST http://localhost:9000/oauth2/token \
  -u "service-a:service-a-secret" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer" \
  -d "assertion=$TOKEN1" \
  -d "scope=service-b.read" \
  | python3 -c "import sys,json; print(json.load(sys.stdin)['access_token'])")
```

**Декодировать token2:**
```bash
echo $TOKEN2 | cut -d. -f2 | base64 -d 2>/dev/null | python3 -m json.tool
```

Увидишь — **принципиальные отличия от token1**:
```json
{
    "sub": "service-a",                                          ← НЕ client-app
    "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer", ← НЕ client_credentials
    "scope": ["service-b.read"],                                 ← НЕ service-a.read
    "client_id": "service-a",                                    ← НЕ client-app
    "iss": "http://identity-service:9000"
}
```

---

## 6. Вызвать service-b напрямую с token2

```bash
curl -s http://localhost:8081/api/data \
  -H "Authorization: Bearer $TOKEN2"
```

**Ответ:**
```json
{
    "service": "service-b",
    "message": "Секретные данные из Service-B! Token Exchange сработал.",
    "received_token_info": {
        "sub": "service-a",
        "client_id": "service-a",
        "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
        "scope": "[service-b.read]",
        "iss": "http://identity-service:9000"
    }
}
```

---

## 7. Убедиться что token1 НЕ работает в service-b (изоляция scope)

```bash
curl -v http://localhost:8081/api/data \
  -H "Authorization: Bearer $TOKEN1"
```

**Ответ: 401 Unauthorized**

Почему? У token1 scope=`service-a.read`, а service-b ожидает scope=`service-b.read`.
Токены строго изолированы по области доступа.

---

## 8. Посмотреть публичные ключи (JWK Set)

```bash
curl -s http://localhost:9000/oauth2/jwks | python3 -m json.tool
```

Это RSA публичный ключ, которым все сервисы верифицируют подписи JWT.

---

## 9. Посмотреть OIDC Discovery endpoint

```bash
curl -s http://localhost:9000/.well-known/openid-configuration | python3 -m json.tool
```

Содержит все метаданные authorization server:
- `issuer` — кто выдаёт токены
- `token_endpoint` — куда идти за токеном
- `jwks_uri` — где публичные ключи
- `grant_types_supported` — поддерживаемые grant types

---

## 10. Посмотреть логи в реальном времени

```bash
# Все сервисы вместе
docker compose logs -f

# Только identity-service
docker compose logs -f identity-service

# Только service-a
docker compose logs -f service-a

# Только service-b
docker compose logs -f service-b
```

---

## 11. Остановить всё

```bash
# Остановить без удаления контейнеров
docker compose stop

# Остановить и удалить контейнеры (образы сохранятся)
docker compose down

# Остановить, удалить контейнеры и образы
docker compose down --rmi all
```

---

## Быстрый скрипт — весь flow одной командой

```bash
#!/bin/bash

echo "=== 1. Получаем token1 (client_credentials) ==="
TOKEN1=$(curl -s -X POST http://localhost:9000/oauth2/token \
  -u "client-app:client-app-secret" \
  -d "grant_type=client_credentials&scope=service-a.read" \
  | python3 -c "import sys,json; print(json.load(sys.stdin)['access_token'])")
echo "token1 payload:"
echo $TOKEN1 | cut -d. -f2 | base64 -d 2>/dev/null | python3 -m json.tool
echo ""

echo "=== 2. Делаем Token Exchange вручную — получаем token2 ==="
TOKEN2=$(curl -s -X POST http://localhost:9000/oauth2/token \
  -u "service-a:service-a-secret" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer" \
  -d "assertion=$TOKEN1" \
  -d "scope=service-b.read" \
  | python3 -c "import sys,json; print(json.load(sys.stdin)['access_token'])")
echo "token2 payload:"
echo $TOKEN2 | cut -d. -f2 | base64 -d 2>/dev/null | python3 -m json.tool
echo ""

echo "=== 3. Вызываем service-b с token2 ==="
curl -s http://localhost:8081/api/data \
  -H "Authorization: Bearer $TOKEN2" | python3 -m json.tool
echo ""

echo "=== 4. Полный flow через service-a (делает exchange сам) ==="
curl -s http://localhost:8080/api/hello \
  -H "Authorization: Bearer $TOKEN1" | python3 -m json.tool
```

---

## Учётные данные

| Клиент     | client_id    | client_secret      | grant type           | scope          |
|------------|------------- |--------------------|----------------------|----------------|
| client-app | `client-app` | `client-app-secret`| `client_credentials` | `service-a.read` |
| service-a  | `service-a`  | `service-a-secret` | `jwt-bearer`         | `service-b.read` |
