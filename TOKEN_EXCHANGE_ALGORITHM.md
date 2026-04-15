# OAuth 2 Token Exchange — Полный разбор алгоритма

---

## Содержание

1. [Что такое JWT — анатомия токена](#1-что-такое-jwt--анатомия-токена)
2. [Участники системы и роли](#2-участники-системы-и-роли)
3. [Что происходит при старте сервисов](#3-что-происходит-при-старте-сервисов)
4. [Шаг 1 — Получение первичного токена (client_credentials)](#4-шаг-1--получение-первичного-токена-client_credentials)
5. [Шаг 2 — Верификация токена в service-a](#5-шаг-2--верификация-токена-в-service-a)
6. [Шаг 3 — Token Exchange (jwt-bearer grant)](#6-шаг-3--token-exchange-jwt-bearer-grant)
7. [Шаг 4 — Вызов service-b с обменянным токеном](#7-шаг-4--вызов-service-b-с-обменянным-токеном)
8. [caller_context — прокидывание контекста вызывающей стороны](#8-caller_context--прокидывание-контекста-вызывающей-стороны)
9. [Сравнение токенов](#9-сравнение-токенов)
10. [Что происходит при ошибках](#10-что-происходит-при-ошибках)
11. [Почему это безопасно](#11-почему-это-безопасно)
12. [Полная схема компонентов Spring](#12-полная-схема-компонентов-spring)

---

## 1. Что такое JWT — анатомия токена

JWT (JSON Web Token) — это строка из трёх частей, разделённых точками:

```
eyJhbGciOiJSUzI1NiIsImtpZCI6ImZhMTA3OTI3In0   ← HEADER  (base64url)
.
eyJzdWIiOiJjbGllbnQtYXBwIiwic2NvcGUiOlsic2Vyd  ← PAYLOAD (base64url)
mljZS1hLnJlYWQiXX0
.
aqNEFf0pSPYtrwrJduKm...                         ← SIGNATURE (RSA)
```

### Header (заголовок)
```json
{
  "alg": "RS256",
  "kid": "fa107927-ac7c-4ba1-9596-97281f7c6cca"
}
```
- `alg: RS256` — алгоритм подписи: RSA + SHA-256
- `kid` — Key ID: какой именно ключ из JWK Set использован для подписи.
  Нужен чтобы при верификации взять правильный публичный ключ.

### Payload — token1 (client_credentials)
```json
{
  "sub":        "client-app",
  "iss":        "http://identity-service:9000",
  "aud":        ["client-app"],
  "iat":        1776202832,
  "nbf":        1776202832,
  "exp":        1776206432,
  "jti":        "661d4cd3-2b94-468b-95ab-09ed0f607818",
  "scope":      ["service-a.read"],
  "client_id":  "client-app",
  "grant_type": "client_credentials"
}
```

### Payload — token2 (jwt-bearer exchange) — с caller_context
```json
{
  "sub":            "service-a",
  "iss":            "http://identity-service:9000",
  "aud":            ["service-a"],
  "iat":            1776203053,
  "nbf":            1776203053,
  "exp":            1776206653,
  "jti":            "57f3888e-9a9e-42eb-a68e-8296bb347995",
  "scope":          ["service-b.read"],
  "client_id":      "service-a",
  "grant_type":     "urn:ietf:params:oauth:grant-type:jwt-bearer",
  "caller_context": "someTest=2026-04-15T05:01:49.062088934"
}
```

| Claim            | Расшифровка       | Значение                                                    |
|------------------|-------------------|-------------------------------------------------------------|
| `sub`            | Subject           | Кто является владельцем токена                              |
| `iss`            | Issuer            | Кто выдал токен (authorization server)                      |
| `aud`            | Audience          | Для кого предназначен токен                                 |
| `iat`            | Issued At         | Unix timestamp — когда выдан                                |
| `nbf`            | Not Before        | Unix timestamp — с какого момента действует                 |
| `exp`            | Expiration        | Unix timestamp — когда истекает                             |
| `jti`            | JWT ID            | Уникальный ID токена (защита от replay-атак)                |
| `scope`          | Scope             | Области доступа, которые разрешены этим токеном             |
| `client_id`      | *(кастомный)*     | Какой клиент запросил токен                                 |
| `grant_type`     | *(кастомный)*     | Каким grant type получен токен                              |
| `caller_context` | *(кастомный)*     | Кто инициировал запрос через service-a (менеджер, юзер и т.п.) |

### Signature (подпись)

```
RSASSA-PKCS1-v1_5(
  SHA256( base64url(header) + "." + base64url(payload) ),
  privateKey
)
```

Подпись гарантирует:
- Токен создан именно identity-service (только у него есть private key)
- Содержимое не изменялось (любое изменение payload инвалидирует подпись)

Верификация (в resource server):
```
RSA.verify(
  SHA256( base64url(header) + "." + base64url(payload) ),
  signature,
  publicKey   ← берётся с /oauth2/jwks по kid из header
)
```

---

## 2. Участники системы и роли

```
┌──────────────────────────────────────────────────────────────────────────┐
│                           DOCKER NETWORK                                  │
│                                                                           │
│  ┌─────────────┐    ┌──────────────────────────────┐                     │
│  │  client-app │    │      identity-service         │                     │
│  │             │    │  port: 9000                   │                     │
│  │  Роль:      │    │                               │                     │
│  │  OAuth2     │    │  Роль: Authorization Server   │                     │
│  │  Client     │    │  - Выдаёт JWT токены          │                     │
│  │             │    │  - Хранит RSA private key     │                     │
│  │             │    │  - Верифицирует client secret │                     │
│  │             │    │  - Обрабатывает Token Exchange │                    │
│  │             │    │  - Вписывает caller_context   │                     │
│  │             │    │    в claims нового токена     │                     │
│  └─────────────┘    └──────────────────────────────┘                     │
│                                                                           │
│  ┌──────────────────────────────┐   ┌──────────────────────────────┐     │
│  │        service-a             │   │         service-b             │     │
│  │  port: 8080                  │   │  port: 8081                  │     │
│  │                              │   │                               │     │
│  │  Роль: Resource Server       │   │  Роль: Resource Server        │     │
│  │      + OAuth2 Client         │   │                               │     │
│  │  - Принимает token1          │   │  - Принимает token2           │     │
│  │  - Генерирует caller_context │   │  - Верифицирует подпись       │     │
│  │  - Делает Token Exchange     │   │  - Проверяет scope            │     │
│  │  - Вызывает service-b        │   │  - Читает caller_context      │     │
│  └──────────────────────────────┘   └──────────────────────────────┘     │
└──────────────────────────────────────────────────────────────────────────┘
```

### Зарегистрированные клиенты (из application.yml → AuthorizationServerConfig)

```
┌─────────────┬──────────────────┬──────────────────────────────┬──────────────────┐
│ client_id   │ client_secret    │ grant_type                   │ scope            │
├─────────────┼──────────────────┼──────────────────────────────┼──────────────────┤
│ client-app  │ client-app-      │ client_credentials           │ service-a.read   │
│             │ secret           │                              │                  │
├─────────────┼──────────────────┼──────────────────────────────┼──────────────────┤
│ service-a   │ service-a-secret │ urn:ietf:params:oauth:       │ service-b.read   │
│             │                  │ grant-type:jwt-bearer        │                  │
└─────────────┴──────────────────┴──────────────────────────────┴──────────────────┘
```

Секреты хранятся в памяти в виде BCrypt хешей:
```
"client-app-secret" → BCryptPasswordEncoder.encode() → "$2a$10$xK..."
```

---

## 3. Что происходит при старте сервисов

### 3.1 Старт identity-service

```
1. Spring Boot загружает AuthorizationServerConfig

2. Генерация RSA-2048 ключевой пары:
   KeyPairGenerator.getInstance("RSA")
   generator.initialize(2048)
   KeyPair keyPair = generator.generateKeyPair()

   RSA private key → ТОЛЬКО ВНУТРИ identity-service
   RSA public key  → публикуется в GET /oauth2/jwks

3. Создание JWKSource:
   RSAKey rsaKey = new RSAKey.Builder(publicKey)
       .privateKey(privateKey)
       .keyID(UUID.randomUUID().toString())  ← этот kid будет в header каждого JWT
       .build()

4. Создание NimbusJwtEncoder → использует private key для подписи JWT
   Создание NimbusJwtDecoder → использует public key для верификации

5. Регистрация клиентов в InMemoryRegisteredClientRepository:
   client-app  → BCrypt(client-app-secret), scope=service-a.read
   service-a   → BCrypt(service-a-secret),  scope=service-b.read

6. Открытие эндпоинтов:
   POST /oauth2/token                    ← выдача токенов
   GET  /oauth2/jwks                     ← публичные ключи
   GET  /.well-known/openid-configuration ← OIDC Discovery
   GET  /.well-known/oauth-authorization-server ← OAuth2 Discovery

7. Логируется:
   "RSA key pair generated (keyId: fa107927-...)"
   "Registered clients: client-app, service-a"
```

### 3.2 Старт service-a и service-b

Оба сервиса при старте выполняют **OIDC Discovery**:

```
1. Spring Security читает:
   spring.security.oauth2.resourceserver.jwt.issuer-uri: http://identity-service:9000

2. Отправляет запрос:
   GET http://identity-service:9000/.well-known/openid-configuration

3. Получает JSON с метаданными:
   {
     "issuer":                "http://identity-service:9000",
     "token_endpoint":        "http://identity-service:9000/oauth2/token",
     "jwks_uri":              "http://identity-service:9000/oauth2/jwks",
     "grant_types_supported": ["client_credentials", "..."],
     ...
   }

4. Скачивает публичные ключи:
   GET http://identity-service:9000/oauth2/jwks
   Response:
   {
     "keys": [{
       "kty": "RSA",
       "kid": "fa107927-ac7c-4ba1-9596-97281f7c6cca",
       "n":   "xK8B...",   ← RSA modulus (часть публичного ключа)
       "e":   "AQAB"       ← RSA exponent
     }]
   }

5. Кэширует публичный ключ в памяти
   Теперь может верифицировать JWT без обращения к identity-service

6. Настраивает JwtDecoder:
   - issuer validation: iss == "http://identity-service:9000"
   - signature validation: RS256 с публичным ключом
   - expiry validation: exp > now
```

---

## 4. Шаг 1 — Получение первичного токена (client_credentials)

### HTTP запрос

```http
POST http://localhost:9000/oauth2/token
Authorization: Basic Y2xpZW50LWFwcDpjbGllbnQtYXBwLXNlY3JldA==
Content-Type: application/x-www-form-urlencoded

grant_type=client_credentials&scope=service-a.read
```

`Basic Y2xpZW50LWFwcDpjbGllbnQtYXBwLXNlY3JldA==` — это:
```
base64("client-app:client-app-secret") = "Y2xpZW50LWFwcDpjbGllbnQtYXBwLXNlY3JldA=="
```

### Цепочка фильтров Spring Security на /oauth2/token

```
HttpRequest
    │
    ▼
┌─────────────────────────────────────────────────────────────┐
│ ClientSecretBasicAuthenticationFilter                        │
│                                                              │
│  1. Читает заголовок: Authorization: Basic <base64>          │
│  2. Декодирует base64 → "client-app:client-app-secret"       │
│  3. Разделяет по ":" → clientId="client-app",                │
│                         clientSecret="client-app-secret"     │
│  4. Загружает RegisteredClient по clientId                   │
│  5. BCrypt.matches(clientSecret, storedHash) → true ✓        │
│  6. Кладёт OAuth2ClientAuthenticationToken в SecurityContext │
└─────────────────────────────────────────────────────────────┘
    │
    ▼
┌─────────────────────────────────────────────────────────────┐
│ OAuth2TokenEndpointFilter                                    │
│                                                              │
│  1. ClientCredentialsAuthenticationConverter разбирает body: │
│     grant_type = client_credentials                          │
│     scope      = service-a.read                             │
│  2. Создаёт OAuth2ClientCredentialsAuthenticationToken       │
│  3. AuthenticationManager.authenticate(token)                │
└─────────────────────────────────────────────────────────────┘
    │
    ▼
┌─────────────────────────────────────────────────────────────┐
│ ClientCredentialsAuthenticationProvider                      │
│                                                              │
│  1. Берёт clientPrincipal из SecurityContext (уже аутентиф.) │
│  2. registeredClient.getAuthorizationGrantTypes()            │
│     содержит CLIENT_CREDENTIALS? → true ✓                   │
│  3. Проверяет запрошенные scopes ⊆ разрешённые scopes        │
│     ["service-a.read"] ⊆ ["service-a.read"] → true ✓        │
│  4. Формирует DefaultOAuth2TokenContext:                     │
│     registeredClient = client-app                            │
│     principal        = OAuth2ClientAuthenticationToken       │
│     authorizedScopes = ["service-a.read"]                   │
│     tokenType        = ACCESS_TOKEN                          │
│     grantType        = client_credentials                    │
└─────────────────────────────────────────────────────────────┘
    │
    ▼
┌─────────────────────────────────────────────────────────────┐
│ DelegatingOAuth2TokenGenerator → JwtGenerator               │
│                                                              │
│  1. JwtClaimsSet.builder()                                   │
│       .subject("client-app")     ← из registered client id  │
│       .issuer("http://identity-service:9000")                │
│       .audience(["client-app"])                              │
│       .issuedAt(now)                                         │
│       .expiresAt(now + 1h)                                   │
│       .id(UUID.randomUUID())     ← jti                       │
│       .claim("scope", ["service-a.read"])                    │
│       .build()                                               │
│                                                              │
│  2. OAuth2TokenCustomizer добавляет кастомные claims:        │
│       .claim("client_id",  "client-app")                     │
│       .claim("grant_type", "client_credentials")             │
│       (caller_context НЕ добавляется — grant type не jwt-bearer)│
│                                                              │
│  3. NimbusJwtEncoder.encode(claims, jwkSource)               │
│       → header = { alg: RS256, kid: "fa107927..." }          │
│       → base64url(header) + "." + base64url(payload)         │
│       → SHA256(^^^) → RSA.sign(hash, privateKey)             │
│       → JWT = header.payload.signature                        │
│                                                              │
│  4. authorizationService.save(OAuth2Authorization)           │
│     Сохраняем выданный токен в InMemory хранилище            │
└─────────────────────────────────────────────────────────────┘
    │
    ▼
HTTP Response 200 OK:
{
  "access_token": "eyJhbGciOiJSUzI1NiIsImtpZCI6ImZhMTA3OTI3In0...",
  "token_type":   "Bearer",
  "expires_in":   3599,
  "scope":        "service-a.read"
}
```

### Содержимое token1

```json
HEADER:
{
  "alg": "RS256",
  "kid": "fa107927-ac7c-4ba1-9596-97281f7c6cca"
}

PAYLOAD:
{
  "sub":        "client-app",
  "iss":        "http://identity-service:9000",
  "aud":        ["client-app"],
  "nbf":        1776202832,
  "iat":        1776202832,
  "exp":        1776206432,
  "jti":        "661d4cd3-2b94-468b-95ab-09ed0f607818",
  "scope":      ["service-a.read"],
  "client_id":  "client-app",
  "grant_type": "client_credentials"
}
```

---

## 5. Шаг 2 — Верификация токена в service-a

### HTTP запрос к service-a

```http
GET http://localhost:8080/api/hello
Authorization: Bearer eyJhbGciOiJSUzI1NiIsImtpZCI6ImZhMTA3OTI3In0...
```

### Цепочка фильтров в service-a

```
HttpRequest
    │
    ▼
┌─────────────────────────────────────────────────────────────┐
│ BearerTokenAuthenticationFilter                              │
│                                                              │
│  1. Читает заголовок Authorization: Bearer <token>           │
│  2. Извлекает строку JWT                                     │
│  3. Создаёт BearerTokenAuthenticationToken(jwt_string)       │
│  4. Передаёт в AuthenticationManager                         │
└─────────────────────────────────────────────────────────────┘
    │
    ▼
┌─────────────────────────────────────────────────────────────┐
│ JwtAuthenticationProvider                                    │
│                                                              │
│  1. jwtDecoder.decode(jwt_string)                            │
│                                                              │
│     a) Разбиваем JWT на 3 части по "."                       │
│     b) base64url_decode(header) → { alg, kid }               │
│     c) Берём kid = "fa107927-..."                            │
│     d) Находим ключ в кэше JWK Set по kid                    │
│        (скачан при старте с /oauth2/jwks)                    │
│     e) Верифицируем подпись:                                 │
│        RSA.verify(SHA256(header.payload), signature, pubKey) │
│        → true ✓                                              │
│     f) base64url_decode(payload) → JSON claims               │
│                                                              │
│  2. Валидируем claims:                                       │
│     iss == "http://identity-service:9000" ✓                  │
│     exp (1776206432) > now (1776203000) ✓ не истёк          │
│     nbf (1776202832) <= now ✓ уже действует                  │
│                                                              │
│  3. Создаём Jwt объект со всеми claims                       │
│  4. Создаём JwtAuthenticationToken:                          │
│     principal    = Jwt                                       │
│     authorities  = [SCOPE_service-a.read]                    │
│     authenticated = true                                     │
│  5. SecurityContextHolder.setAuthentication(token)           │
└─────────────────────────────────────────────────────────────┘
    │
    ▼
┌─────────────────────────────────────────────────────────────┐
│ AuthorizationFilter                                          │
│                                                              │
│  anyRequest().authenticated() → authentication != null ✓    │
│  Запрос пропускается в контроллер                           │
└─────────────────────────────────────────────────────────────┘
    │
    ▼
ServiceAController.hello(JwtAuthenticationToken authentication)
```

---

## 6. Шаг 3 — Token Exchange (jwt-bearer grant)

Это центральный механизм. Service-a НЕ может переслать token1 в service-b потому что:

```
token1.scope      = ["service-a.read"]  ← service-b требует "service-b.read"
token1.aud        = ["client-app"]      ← не предназначен для service-b
token1.client_id  = "client-app"        ← не service-a
```

Service-a должен получить новый токен, предъявив token1 как "поручительство".

### HTTP запрос Token Exchange (из ServiceAController.performTokenExchange)

```http
POST http://identity-service:9000/oauth2/token
Authorization: Basic c2VydmljZS1hOnNlcnZpY2UtYS1zZWNyZXQ=
               (base64("service-a:service-a-secret"))
Content-Type: application/x-www-form-urlencoded

grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer
&assertion=eyJhbGciOiJSUzI1NiIsImtpZCI6ImZhMTA3OTI3In0...
&scope=service-b.read
&caller_context=someTest%3D2026-04-15T05%3A01%3A49.062088934
```

`grant_type` URL-encoded:
```
urn:ietf:params:oauth:grant-type:jwt-bearer
→ urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer
```

`assertion` — это целый token1 (весь JWT строкой).

`caller_context` — произвольная строка от service-a, которая попадёт в JWT claim token2.
В нашей демо-реализации это `"someTest=" + LocalDateTime.now()`.

### Цепочка обработки на identity-service

```
HttpRequest: POST /oauth2/token
    │
    ▼
┌─────────────────────────────────────────────────────────────┐
│ ClientSecretBasicAuthenticationFilter                        │
│                                                              │
│  1. Декодирует Basic "service-a:service-a-secret"            │
│  2. Загружает RegisteredClient("service-a")                  │
│  3. BCrypt.matches("service-a-secret", storedHash) → true ✓ │
│  4. Кладёт OAuth2ClientAuthenticationToken                   │
│     { name: "service-a", authenticated: true }               │
│     в SecurityContext                                         │
└─────────────────────────────────────────────────────────────┘
    │
    ▼
┌─────────────────────────────────────────────────────────────┐
│ OAuth2TokenEndpointFilter → AccessTokenRequestConverter chain│
│                                                              │
│  Перебирает конвертеры:                                      │
│  1. ClientCredentialsAuthenticationConverter                 │
│     → grant_type == "client_credentials"? НЕТ               │
│  2. JwtBearerGrantAuthenticationConverter  ← наш             │
│     → grant_type == "urn:ietf:...jwt-bearer"? ДА ✓          │
│                                                              │
│  JwtBearerGrantAuthenticationConverter.convert(request):     │
│  1. Читает grant_type → соответствует нашему grant type      │
│  2. Берёт clientPrincipal из SecurityContext (service-a)     │
│  3. Читает assertion = <token1>                              │
│  4. Читает scope = "service-b.read" → Set{"service-b.read"} │
│  5. Читает caller_context = "someTest=2026-04-15T05:01:49..."│
│  6. Создаёт JwtBearerGrantAuthenticationToken:               │
│     {                                                        │
│       assertion:       "<весь token1>",                      │
│       clientPrincipal: OAuth2ClientAuthenticationToken,      │
│       scopes:          ["service-b.read"],                   │
│       callerContext:   "someTest=2026-04-15T05:01:49..."     │
│     }                                                        │
└─────────────────────────────────────────────────────────────┘
    │
    ▼
┌─────────────────────────────────────────────────────────────┐
│ AuthenticationManager → JwtBearerGrantAuthenticationProvider │
│                                                              │
│  ШАГ A: Проверяем клиента                                    │
│  ─────────────────────────────────────────────────────────  │
│  clientPrincipal = (OAuth2ClientAuthenticationToken)         │
│                     authentication.getPrincipal()            │
│  clientPrincipal.isAuthenticated() == true ✓                 │
│  registeredClient = clientPrincipal.getRegisteredClient()    │
│  registeredClient.getClientId() == "service-a"               │
│                                                              │
│  registeredClient.getAuthorizationGrantTypes()               │
│    .contains(AuthorizationGrantType("urn:ietf:...jwt-bearer"))│
│    → true ✓  (service-a зарегистрирован с этим grant type)  │
│                                                              │
│  ШАГ B: Декодируем и валидируем assertion JWT                │
│  ─────────────────────────────────────────────────────────  │
│  jwtDecoder.decode(assertion) ← тот же decoder что у RS      │
│                                                              │
│  Верификация token1:                                         │
│  1. Разбираем header → kid = "fa107927-..."                  │
│  2. Загружаем публичный ключ из JWKSource по kid             │
│  3. RSA.verify(SHA256(header.payload), signature, pubKey)    │
│     → true ✓  (токен подписан нашим private key)            │
│  4. iss == "http://identity-service:9000" ✓                  │
│  5. exp (1776206432) > now ✓ не истёк                        │
│                                                              │
│  Читаем claims из assertion:                                 │
│  {                                                           │
│    sub:        "client-app",                                 │
│    client_id:  "client-app",                                 │
│    grant_type: "client_credentials",                         │
│    scope:      ["service-a.read"]                            │
│  }                                                           │
│                                                              │
│  → Всё логируется в консоль с box-drawing символами          │
│  → caller_context тоже логируется                            │
│                                                              │
│  ШАГ C: Определяем authorized scopes для нового токена       │
│  ─────────────────────────────────────────────────────────  │
│  requestedScopes = {"service-b.read"}   (из запроса)         │
│  allowedScopes   = {"service-b.read"}   (из RegisteredClient)│
│  authorizedScopes = requestedScopes ∩ allowedScopes          │
│                   = {"service-b.read"} ✓                     │
│                                                              │
│  ШАГ D: Формируем контекст для генерации токена              │
│  ─────────────────────────────────────────────────────────  │
│  DefaultOAuth2TokenContext.builder()                         │
│    .registeredClient(registeredClient)  ← "service-a"       │
│    .principal(clientPrincipal)          ← service-a token    │
│    .authorizationServerContext(...)     ← issuer и т.д.      │
│    .authorizedScopes({"service-b.read"})                     │
│    .tokenType(ACCESS_TOKEN)                                  │
│    .authorizationGrantType("urn:ietf:...jwt-bearer")         │
│    .authorizationGrant(jwtBearerAuth)   ← несёт callerContext│
│    .build()                                                  │
│                                                              │
│  ШАГ E: Генерируем token2                                    │
│  ─────────────────────────────────────────────────────────  │
│  tokenGenerator.generate(tokenContext)                       │
│  → JwtGenerator.generate(tokenContext)                       │
│                                                              │
│  JwtClaimsSet:                                               │
│    sub:   "service-a"  ← clientId из registeredClient        │
│    iss:   "http://identity-service:9000"                     │
│    aud:   ["service-a"]                                      │
│    iat:   now                                                │
│    exp:   now + 1h                                           │
│    jti:   новый UUID                                         │
│    scope: ["service-b.read"]                                 │
│                                                              │
│  OAuth2TokenCustomizer добавляет:                            │
│    client_id:      "service-a"                               │
│    grant_type:     "urn:ietf:params:oauth:grant-type:jwt-bearer"│
│    caller_context: "someTest=2026-04-15T05:01:49..."         │
│    (читается из context.getAuthorizationGrant()              │
│     → JwtBearerGrantAuthenticationToken.getCallerContext())  │
│                                                              │
│  NimbusJwtEncoder.encode() → подписываем тем же private key  │
│  → token2 = header.payload.signature                         │
│                                                              │
│  ШАГ F: Сохраняем авторизацию                                │
│  ─────────────────────────────────────────────────────────  │
│  OAuth2Authorization.builder()                               │
│    .registeredClient("service-a")                            │
│    .principalName("client-app")  ← sub из assertion!         │
│                                    Трассируем исходный запрос│
│    .authorizationGrantType("urn:ietf:...jwt-bearer")         │
│    .authorizedScopes({"service-b.read"})                     │
│    .token(accessToken)                                       │
│    .build()                                                  │
│  authorizationService.save(authorization)                    │
│                                                              │
│  Возвращает OAuth2AccessTokenAuthenticationToken             │
└─────────────────────────────────────────────────────────────┘
    │
    ▼
HTTP Response 200 OK:
{
  "access_token": "eyJhbGciOiJSUzI1NiIsImtpZCI6ImZhMTA3OTI3In0...",
  "token_type":   "Bearer",
  "expires_in":   3599,
  "scope":        "service-b.read"
}
```

### Содержимое token2

```json
HEADER:
{
  "alg": "RS256",
  "kid": "fa107927-ac7c-4ba1-9596-97281f7c6cca"   ← тот же kid!
}

PAYLOAD:
{
  "sub":            "service-a",
  "iss":            "http://identity-service:9000",
  "aud":            ["service-a"],
  "nbf":            1776203053,
  "iat":            1776203053,
  "exp":            1776206653,
  "jti":            "57f3888e-9a9e-42eb-a68e-8296bb347995",
  "scope":          ["service-b.read"],
  "client_id":      "service-a",
  "grant_type":     "urn:ietf:params:oauth:grant-type:jwt-bearer",
  "caller_context": "someTest=2026-04-15T05:01:49.062088934"
}
```

---

## 7. Шаг 4 — Вызов service-b с обменянным токеном

### HTTP запрос

```http
GET http://service-b:8081/api/data
Authorization: Bearer eyJhbGciOiJSUzI1NiIsImtpZCI6ImZhMTA3OTI3In0...(token2)
```

### Верификация token2 в service-b

Полностью идентична верификации в service-a (Шаг 2), но проверяется token2:

```
1. Разбираем JWT → kid = "fa107927-..."
2. Берём публичный ключ из кэша (скачан при старте)
3. RSA.verify(SHA256(header.payload), signature, pubKey) → true ✓
4. iss == "http://identity-service:9000" ✓
5. exp > now ✓

Результат JwtAuthenticationToken:
  principal.getClaim("sub")            = "service-a"
  principal.getClaim("client_id")      = "service-a"
  principal.getClaim("grant_type")     = "urn:ietf:params:oauth:grant-type:jwt-bearer"
  principal.getClaim("scope")          = ["service-b.read"]
  principal.getClaim("caller_context") = "someTest=2026-04-15T05:01:49.062088934"
  authorities = [SCOPE_service-b.read]
```

Service-b видит в логах:
```
║ SERVICE-B  ▶  ПОЛУЧЕН ОБМЕНЯННЫЙ ТОКЕН (от service-a)
║  sub            : service-a
║  client_id      : service-a  ← service-a выполнил обмен
║  grant_type     : urn:ietf:params:oauth:grant-type:jwt-bearer ← Token Exchange
║  scope          : [service-b.read] ← доступ только к service-b
║  caller_context : someTest=2026-04-15T05:01:49.062088934 ← КТО сделал запрос
```

---

## 8. caller_context — прокидывание контекста вызывающей стороны

### Зачем это нужно

В реальных системах через service-a могут работать десятки менеджеров или пользователей.
Service-b получает token2, в котором видит только `sub: "service-a"` — то есть знает кто
сделал технический вызов, но не знает **кто именно инициировал бизнес-запрос**.

`caller_context` решает эту задачу: service-a вкладывает произвольный идентификатор
в параметр запроса Token Exchange. Identity-service переносит его в JWT claim token2.
Service-b читает claim и точно знает контекст исходного запроса.

### Путь данных caller_context через всю систему

```
┌─────────────────────────────────────────────────────────────────────┐
│  ServiceAController.java                                             │
│                                                                      │
│  String callerContext = "someTest=" + LocalDateTime.now();           │
│  body.add("caller_context", callerContext);                          │
│                                                                      │
│  → POST /oauth2/token                                                │
│    &caller_context=someTest%3D2026-04-15T05%3A01%3A49               │
└──────────────────────────────┬──────────────────────────────────────┘
                               │ HTTP POST
                               ▼
┌─────────────────────────────────────────────────────────────────────┐
│  JwtBearerGrantAuthenticationConverter.java                          │
│                                                                      │
│  String callerContext = request.getParameter("caller_context");      │
│  return new JwtBearerGrantAuthenticationToken(                       │
│      assertion, clientPrincipal, scopes, callerContext);             │
└──────────────────────────────┬──────────────────────────────────────┘
                               │ Authentication token object
                               ▼
┌─────────────────────────────────────────────────────────────────────┐
│  JwtBearerGrantAuthenticationToken.java                              │
│                                                                      │
│  private final String callerContext;   ← хранится в токене           │
│  public String getCallerContext() { return callerContext; }          │
│                                                                      │
│  Токен передаётся в JwtBearerGrantAuthenticationProvider,            │
│  затем устанавливается как authorizationGrant в TokenContext          │
└──────────────────────────────┬──────────────────────────────────────┘
                               │ authorizationGrant в TokenContext
                               ▼
┌─────────────────────────────────────────────────────────────────────┐
│  AuthorizationServerConfig.jwtCustomizer                             │
│                                                                      │
│  // JwtGenerator передаёт authorizationGrant в JwtEncodingContext   │
│  if (context.getAuthorizationGrant()                                 │
│      instanceof JwtBearerGrantAuthenticationToken t) {               │
│      String cc = t.getCallerContext();                               │
│      if (cc != null) context.getClaims().claim("caller_context", cc);│
│  }                                                                   │
└──────────────────────────────┬──────────────────────────────────────┘
                               │ JWT claim в token2
                               ▼
┌─────────────────────────────────────────────────────────────────────┐
│  ServiceBController.java                                             │
│                                                                      │
│  jwt.getClaimAsString("caller_context")                              │
│  → "someTest=2026-04-15T05:01:49.062088934"                         │
│                                                                      │
│  Логируется и возвращается в HTTP ответе                             │
└─────────────────────────────────────────────────────────────────────┘
```

### Почему context.get("callerContext") не работает

Spring Authorization Server's `JwtGenerator` строит `JwtEncodingContext` из `DefaultOAuth2TokenContext`,
но **не копирует кастомные атрибуты**, добавленные через `.put(key, value)`.

Правильный подход — читать из `authorizationGrant`, который является полным объектом
`JwtBearerGrantAuthenticationToken` и доступен через `context.getAuthorizationGrant()`.

### Примеры использования в production

```
"caller_context": "manager_id=42"
"caller_context": "user=john.doe@company.com"
"caller_context": "correlation_id=550e8400-e29b-41d4-a716"
"caller_context": "session_id=abc123|user=jane|tenant=acme"
```

В реальной системе service-b может:
- Логировать кто именно сделал запрос для аудита
- Фильтровать данные по `manager_id` — возвращать только записи этого менеджера
- Передавать `correlation_id` дальше по цепочке микросервисов для трассировки

---

## 9. Сравнение токенов

```
                        TOKEN 1                    TOKEN 2
                        (client_credentials)       (jwt-bearer exchange)
                    ┌──────────────────────────────────────────────────────────────────┐
sub                 │ "client-app"            │ "service-a"                            │
client_id           │ "client-app"            │ "service-a"                            │
grant_type          │ "client_credentials"    │ "urn:ietf:...jwt-bearer"               │
scope               │ ["service-a.read"]      │ ["service-b.read"]                     │
caller_context      │ (отсутствует)           │ "someTest=2026-04-15T05:01:49..."      │
aud                 │ ["client-app"]          │ ["service-a"]                          │
iss                 │ "http://identity-..."   │ "http://identity-..."                  │
jti                 │ "661d4cd3-..."          │ "57f3888e-..." (новый!)                │
kid (в header)      │ "fa107927-..."          │ "fa107927-..." (тот же!)               │
Подпись             │ RSA private key         │ тот же RSA private key                 │
                    └──────────────────────────────────────────────────────────────────┘
```

**Ключевой момент**: оба токена подписаны одним private key и верифицируются одним public key.
Разница — только в claims (кто владелец, какой scope, какой grant type, есть ли caller_context).

---

## 10. Что происходит при ошибках

### Ошибка 1 — неверный client_secret при получении token1

```http
POST /oauth2/token
Authorization: Basic Y2xpZW50LWFwcDp3cm9uZ3Bhc3M=  ← client-app:wrongpass
```
```json
HTTP 401
{
  "error": "invalid_client"
}
```
BCrypt.matches("wrongpass", hash) → false → OAuth2AuthenticationException

### Ошибка 2 — token1 истёк, пытаемся им вызвать service-a

```
BearerTokenAuthenticationFilter → JwtAuthenticationProvider
jwtDecoder.decode(expired_token)
  → exp (прошлое время) < now
  → JwtValidationException: "JWT expired at ..."
  → JwtAuthenticationException
  → OAuth2AuthenticationEntryPoint
  → HTTP 401 Unauthorized
     WWW-Authenticate: Bearer error="invalid_token"
```

### Ошибка 3 — пытаемся использовать token1 в service-b (неверный scope)

```
service-b принимает token1 (подпись верна, не истёк)
НО: anyRequest().authenticated() — просто проверяет аутентификацию

Если бы было hasAuthority("SCOPE_service-b.read"):
  authorities = [SCOPE_service-a.read]
  SCOPE_service-b.read отсутствует → HTTP 403 Forbidden
```

Сейчас в нашем коде service-b просто проверяет аутентификацию (`authenticated()`).
В production нужно добавить:
```java
.requestMatchers("/api/data").hasAuthority("SCOPE_service-b.read")
```

### Ошибка 4 — assertion JWT подделан (изменён payload)

```http
assertion = header.MODIFIED_payload.original_signature
```
```
jwtDecoder.decode(assertion)
  → SHA256(header.MODIFIED_payload) ≠ decrypt(signature, pubKey)
  → JwtException: "Signed JWT rejected: signature verification failed"
  → OAuth2AuthenticationException: invalid_grant
HTTP 400
{
  "error": "invalid_grant",
  "error_description": "Invalid JWT assertion: ..."
}
```

### Ошибка 5 — service-a пытается получить scope которого у него нет

```http
scope=admin.access  ← не входит в scopes service-a
```
```
authorizedScopes = requestedScopes ∩ allowedScopes
                 = {"admin.access"} ∩ {"service-b.read"}
                 = {} ← пустое множество

Токен будет выдан с пустым scope (или с ошибкой invalid_scope
в зависимости от конфигурации)
```

### Ошибка 6 — caller_context не передан

```
caller_context = null (параметр отсутствует в запросе)

JwtBearerGrantAuthenticationConverter:
  callerContext = request.getParameter("caller_context") → null

AuthorizationServerConfig.jwtCustomizer:
  callerContext != null && !callerContext.isBlank() → false
  → claim "caller_context" НЕ добавляется в token2

ServiceBController:
  jwt.getClaimAsString("caller_context") → null → "null" в ответе
```

Это не ошибка — caller_context опциональный параметр.
В production можно сделать его обязательным добавив проверку в конвертере.

---

## 11. Почему это безопасно

### 11.1 Криптографическая защита
```
Private key НИКОГДА не покидает identity-service.
Подделать токен без private key = решить задачу факторизации RSA-2048
(вычислительно неосуществимо при современных технологиях).
```

### 11.2 Изоляция scope
```
token1 (service-a.read) → принимается только service-a
token2 (service-b.read) → принимается только service-b

Даже если злоумышленник перехватит token1 — он не попадёт в service-b.
Даже если перехватит token2 — он не попадёт в service-a.
```

### 11.3 Аутентификация клиента при обмене
```
Для Token Exchange service-a ДОЛЖЕН предъявить свой client_secret.
Любой, кто перехватил token1, не сможет сделать обмен от имени service-a
без знания "service-a-secret".
```

### 11.4 Короткий TTL
```
Оба токена живут 1 час (настраивается в TokenSettings).
В production обычно 5-15 минут для access token.
Утёкший токен сам устаревает.
```

### 11.5 jti — защита от replay-атак
```
Каждый токен имеет уникальный jti (UUID).
В production: при использовании токена jti помечается как "использованный"
в Redis/базе → повторное использование того же токена отклоняется.
(В нашей демо-реализации этого нет, но архитектура это позволяет.)
```

### 11.6 Трассируемость через caller_context
```
token2 содержит:
  sub:            "service-a"   ← кто технически вызвал
  caller_context: "manager_id=42"  ← кто бизнес-инициировал

В аудит-логах всегда видно полную цепочку:
  "client-app получил token1 → service-a сделал обмен →
   менеджер #42 через service-a запросил данные из service-b"
```

---

## 12. Полная схема компонентов Spring

```
IDENTITY-SERVICE
─────────────────────────────────────────────────────────────────
SecurityFilterChain (@Order(1)) — Authorization Server endpoints
  │
  ├─ ClientSecretBasicAuthenticationFilter
  │    └─ BCryptPasswordEncoder
  │
  ├─ OAuth2TokenEndpointFilter
  │    └─ DelegatingAuthenticationConverter
  │         ├─ ClientCredentialsAuthenticationConverter (стандартный)
  │         └─ JwtBearerGrantAuthenticationConverter    (наш кастомный)
  │              └─ читает: assertion, scope, caller_context
  │
  └─ ProviderManager (AuthenticationManager)
       ├─ ClientCredentialsAuthenticationProvider (стандартный)
       └─ JwtBearerGrantAuthenticationProvider    (наш кастомный)
            ├─ JwtDecoder (NimbusJwtDecoder) — валидирует assertion
            ├─ OAuth2TokenGenerator
            │    └─ JwtGenerator
            │         └─ NimbusJwtEncoder (RSA private key)
            │              └─ OAuth2TokenCustomizer
            │                   добавляет: client_id, grant_type,
            │                   caller_context (из authorizationGrant)
            └─ OAuth2AuthorizationService (InMemory)

JWKSource (ImmutableJWKSet)
  └─ RSAKey { publicKey, privateKey, kid }

AuthorizationServerSettings
  └─ issuer: "http://identity-service:9000"

RegisteredClientRepository (InMemory)
  ├─ client-app  { client_credentials, service-a.read }
  └─ service-a   { jwt-bearer,         service-b.read  }

─────────────────────────────────────────────────────────────────
SERVICE-A
─────────────────────────────────────────────────────────────────
SecurityFilterChain
  ├─ BearerTokenAuthenticationFilter
  └─ JwtAuthenticationProvider
       └─ NimbusJwtDecoder
            └─ JWKSource (скачан с /oauth2/jwks при старте)
                 └─ RSAPublicKey (для верификации)

ServiceAController
  ├─ @Value("${token-exchange.client-id}")     = "service-a"
  ├─ @Value("${token-exchange.client-secret}") = "service-a-secret"
  ├─ @Value("${token-exchange.scope}")         = "service-b.read"
  ├─ @Value("${identity-service.token-uri}")   = "http://identity-service:9000/oauth2/token"
  ├─ Генерирует: caller_context = "someTest=" + LocalDateTime.now()
  └─ RestTemplate → POST /oauth2/token (Token Exchange + caller_context)

─────────────────────────────────────────────────────────────────
SERVICE-B
─────────────────────────────────────────────────────────────────
SecurityFilterChain
  ├─ BearerTokenAuthenticationFilter
  └─ JwtAuthenticationProvider
       └─ NimbusJwtDecoder
            └─ JWKSource (скачан с /oauth2/jwks при старте)
                 └─ RSAPublicKey (для верификации)

ServiceBController
  ├─ Логирует все claims из token2 включая caller_context
  └─ Возвращает caller_context в HTTP ответе
```

---

## Итоговая последовательность всех HTTP запросов

```
client-app           identity-service           service-a              service-b
    │                       │                       │                      │
    │  POST /oauth2/token    │                       │                      │
    │  grant_type=client_cred│                       │                      │
    │  Basic client-app:...  │                       │                      │
    │ ──────────────────────►│                       │                      │
    │                        │  BCrypt verify ✓      │                      │
    │                        │  Sign JWT (token1)    │                      │
    │  200 OK { token1 }     │  (без caller_context) │                      │
    │ ◄──────────────────────│                       │                      │
    │                        │                       │                      │
    │  GET /api/hello         │                       │                      │
    │  Bearer token1         │                       │                      │
    │ ───────────────────────────────────────────────►│                      │
    │                        │                       │ Verify token1        │
    │                        │                       │ (RSA + claims) ✓    │
    │                        │                       │                      │
    │                        │  POST /oauth2/token   │                      │
    │                        │  grant_type=jwt-bearer│                      │
    │                        │  assertion=token1     │                      │
    │                        │  caller_context=      │                      │
    │                        │    "someTest=now()"   │                      │
    │                        │  Basic service-a:...  │                      │
    │                        │◄──────────────────────│                      │
    │                        │  BCrypt verify ✓      │                      │
    │                        │  Validate assertion ✓ │                      │
    │                        │  Add caller_context   │                      │
    │                        │    claim to token2    │                      │
    │                        │  Sign JWT (token2)    │                      │
    │                        │  200 OK { token2 }    │                      │
    │                        │───────────────────────►                      │
    │                        │                       │                      │
    │                        │                       │  GET /api/data       │
    │                        │                       │  Bearer token2       │
    │                        │                       │ ─────────────────────►
    │                        │                       │                      │ Verify token2
    │                        │                       │                      │ Read caller_context
    │                        │                       │                      │ "someTest=now()" ✓
    │                        │                       │  200 OK { data +     │
    │                        │                       │    caller_context }  │
    │                        │                       │ ◄─────────────────────
    │  200 OK { combined }   │                       │                      │
    │ ◄───────────────────────────────────────────────│                      │
```
