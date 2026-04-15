package dev.delphington.servicea.controller;

import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.*;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestTemplate;

import java.time.LocalDateTime;
import java.util.*;

/**
 * Service-A: принимает запрос с Bearer JWT, выполняет Token Exchange
 * (jwt-bearer grant) и вызывает Service-B с полученным токеном.
 *
 * Полный flow:
 *   client-app → [token1] → service-a → [токен обмен в identity-service] → [token2] → service-b
 */
@Slf4j
@RestController
@RequestMapping("/api")
public class ServiceAController {

    private static final String JWT_BEARER_GRANT = "urn:ietf:params:oauth:grant-type:jwt-bearer";

    @Value("${identity-service.token-uri}")
    private String tokenUri;

    @Value("${service-b.url}")
    private String serviceBUrl;

    @Value("${token-exchange.client-id}")
    private String exchangeClientId;

    @Value("${token-exchange.client-secret}")
    private String exchangeClientSecret;

    @Value("${token-exchange.scope}")
    private String exchangeScope;

    private final RestTemplate restTemplate = new RestTemplate();

    @GetMapping("/hello")
    public ResponseEntity<Map<String, Object>> hello(JwtAuthenticationToken authentication) {
        Jwt incomingJwt = (Jwt) authentication.getToken();

        // ШАГ 1: логируем входящий токен от client-app
        logIncomingToken(incomingJwt);

        // ШАГ 2: выполняем Token Exchange — получаем новый токен для service-b
        String exchangedToken = performTokenExchange(incomingJwt.getTokenValue());

        // ШАГ 3: логируем полученный обменянный токен
        logExchangedToken(exchangedToken);

        // ШАГ 4: вызываем service-b с обменянным токеном
        Map<String, Object> serviceBResponse = callServiceB(exchangedToken);

        Map<String, Object> response = new LinkedHashMap<>();
        response.put("service", "service-a");
        response.put("message", "Token Exchange выполнен успешно!");
        response.put("original_token", Map.of(
                "sub", str(incomingJwt.getSubject()),
                "client_id", str(incomingJwt.getClaim("client_id")),
                "scope", str(incomingJwt.getClaimAsString("scope")),
                "grant_type", str(incomingJwt.getClaimAsString("grant_type")),
                "iss", str(incomingJwt.getIssuer())
        ));
        response.put("service_b_response", serviceBResponse);

        return ResponseEntity.ok(response);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // ШАГ 1: Логируем входящий JWT (выдан client-app через client_credentials)
    // ─────────────────────────────────────────────────────────────────────────
    private void logIncomingToken(Jwt jwt) {
        log.info("╔══════════════════════════════════════════════════════════════");
        log.info("║ SERVICE-A  ▶  ВХОДЯЩИЙ ТОКЕН (от client-app)");
        log.info("╠══════════════════════════════════════════════════════════════");
        log.info("║  sub         : {}", jwt.getSubject());
        log.info("║  iss         : {}", jwt.getIssuer());
        log.info("║  aud         : {}", jwt.getAudience());
        log.info("║  jti         : {}", jwt.getId());
        log.info("║  iat         : {}", jwt.getIssuedAt());
        log.info("║  exp         : {}", jwt.getExpiresAt());
        log.info("║  client_id   : {}", jwt.getClaimAsString("client_id"));
        log.info("║  grant_type  : {}", jwt.getClaimAsString("grant_type"));
        log.info("║  scope       : {}", jwt.getClaimAsString("scope"));
        log.info("║  token(60)   : {}...", jwt.getTokenValue().substring(0, Math.min(60, jwt.getTokenValue().length())));
        log.info("╠══════════════════════════════════════════════════════════════");
        log.info("║  Этот токен мы отправим как 'assertion' в запросе на обмен");
        log.info("╚══════════════════════════════════════════════════════════════");
    }

    // ─────────────────────────────────────────────────────────────────────────
    // ШАГ 2: Выполняем Token Exchange
    //
    //  POST http://identity-service:9000/oauth2/token
    //  Authorization: Basic c2VydmljZS1hOnNlcnZpY2UtYS1zZWNyZXQ=  (service-a:service-a-secret)
    //  Content-Type: application/x-www-form-urlencoded
    //
    //  grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer
    //  &assertion=<входящий JWT>
    //  &scope=service-b.read
    // ─────────────────────────────────────────────────────────────────────────
    @SuppressWarnings("unchecked")
    private String performTokenExchange(String assertion) {
        String callerContext = "someTest=" + LocalDateTime.now();

        log.info("╔══════════════════════════════════════════════════════════════");
        log.info("║ SERVICE-A  ▶  ЗАПРОС НА TOKEN EXCHANGE");
        log.info("╠══════════════════════════════════════════════════════════════");
        log.info("║  URL            : {}", tokenUri);
        log.info("║  grant_type     : {}", JWT_BEARER_GRANT);
        log.info("║  assertion      : {}...", assertion.substring(0, Math.min(60, assertion.length())));
        log.info("║  scope          : {}", exchangeScope);
        log.info("║  caller_context : {}", callerContext);
        log.info("║  client auth    : {} / *** (Basic Auth)", exchangeClientId);
        log.info("╚══════════════════════════════════════════════════════════════");

        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_FORM_URLENCODED);
        headers.setBasicAuth(exchangeClientId, exchangeClientSecret);

        MultiValueMap<String, String> body = new LinkedMultiValueMap<>();
        body.add("grant_type", JWT_BEARER_GRANT);
        body.add("assertion", assertion);
        body.add("scope", exchangeScope);
        body.add("caller_context", callerContext);

        HttpEntity<MultiValueMap<String, String>> request = new HttpEntity<>(body, headers);
        Map<String, Object> tokenResponse = restTemplate.postForObject(tokenUri, request, Map.class);

        if (tokenResponse == null || !tokenResponse.containsKey("access_token")) {
            throw new RuntimeException("Token exchange failed — response: " + tokenResponse);
        }

        log.info("╔══════════════════════════════════════════════════════════════");
        log.info("║ SERVICE-A  ▶  ОТВЕТ ОТ IDENTITY-SERVICE");
        log.info("╠══════════════════════════════════════════════════════════════");
        log.info("║  token_type  : {}", tokenResponse.get("token_type"));
        log.info("║  expires_in  : {}", tokenResponse.get("expires_in"));
        log.info("║  scope       : {}", tokenResponse.get("scope"));
        log.info("╚══════════════════════════════════════════════════════════════");

        return tokenResponse.get("access_token").toString();
    }

    // ─────────────────────────────────────────────────────────────────────────
    // ШАГ 3: Декодируем обменянный токен и логируем его claims
    // ─────────────────────────────────────────────────────────────────────────
    private void logExchangedToken(String tokenValue) {
        String[] parts = tokenValue.split("\\.");
        if (parts.length == 3) {
            try {
                String payload = new String(Base64.getUrlDecoder().decode(parts[1]));
                log.info("╔══════════════════════════════════════════════════════════════");
                log.info("║ SERVICE-A  ▶  ОБМЕНЯННЫЙ ТОКЕН (для service-b)");
                log.info("╠══════════════════════════════════════════════════════════════");
                log.info("║  token(60)       : {}...", tokenValue.substring(0, Math.min(60, tokenValue.length())));
                log.info("║  decoded payload : {}", payload);
                log.info("╚══════════════════════════════════════════════════════════════");
            } catch (Exception e) {
                log.info("║  [не удалось декодировать JWT payload: {}]", e.getMessage());
            }
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // ШАГ 4: Вызываем service-b с обменянным токеном
    // ─────────────────────────────────────────────────────────────────────────
    @SuppressWarnings("unchecked")
    private Map<String, Object> callServiceB(String exchangedToken) {
        log.info("╔══════════════════════════════════════════════════════════════");
        log.info("║ SERVICE-A  ▶  ВЫЗОВ SERVICE-B");
        log.info("╠══════════════════════════════════════════════════════════════");
        log.info("║  URL         : {}/api/data", serviceBUrl);
        log.info("║  token(60)   : {}...", exchangedToken.substring(0, Math.min(60, exchangedToken.length())));
        log.info("╚══════════════════════════════════════════════════════════════");

        HttpHeaders headers = new HttpHeaders();
        headers.setBearerAuth(exchangedToken);
        HttpEntity<Void> request = new HttpEntity<>(headers);

        ResponseEntity<Map> response = restTemplate.exchange(
                serviceBUrl + "/api/data",
                HttpMethod.GET,
                request,
                Map.class);

        return response.getBody();
    }

    private String str(Object value) {
        return value != null ? value.toString() : "null";
    }
}
