package dev.delphington.serviceb.controller;

import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Service-B: получает обменянный токен от service-a и логирует его содержимое.
 *
 * Этот токен был выдан identity-service по запросу service-a через:
 *   grant_type = urn:ietf:params:oauth:grant-type:jwt-bearer
 *   assertion  = <оригинальный токен client-app>
 *
 * Поэтому в нём будет:
 *   client_id   = service-a  (кто сделал обмен)
 *   grant_type  = urn:ietf:params:oauth:grant-type:jwt-bearer
 *   scope       = service-b.read
 */
@Slf4j
@RestController
@RequestMapping("/api")
public class ServiceBController {

    @GetMapping("/data")
    public ResponseEntity<Map<String, Object>> data(JwtAuthenticationToken authentication) {
        Jwt jwt = (Jwt) authentication.getToken();

        log.info("╔══════════════════════════════════════════════════════════════");
        log.info("║ SERVICE-B  ▶  ПОЛУЧЕН ОБМЕНЯННЫЙ ТОКЕН (от service-a)");
        log.info("╠══════════════════════════════════════════════════════════════");
        log.info("║  sub         : {}", jwt.getSubject());
        log.info("║  iss         : {}", jwt.getIssuer());
        log.info("║  aud         : {}", jwt.getAudience());
        log.info("║  jti         : {}", jwt.getId());
        log.info("║  iat         : {}", jwt.getIssuedAt());
        log.info("║  exp         : {}", jwt.getExpiresAt());
        log.info("║  client_id      : {} ← service-a выполнил обмен", jwt.getClaimAsString("client_id"));
        log.info("║  grant_type     : {} ← это и есть Token Exchange", jwt.getClaimAsString("grant_type"));
        log.info("║  scope          : {} ← доступ только к service-b", jwt.getClaimAsString("scope"));
        log.info("║  caller_context : {} ← КТО сделал запрос через service-a", jwt.getClaimAsString("caller_context"));
        log.info("║  token(60)      : {}...", jwt.getTokenValue().substring(0, Math.min(60, jwt.getTokenValue().length())));
        log.info("╚══════════════════════════════════════════════════════════════");

        Map<String, Object> response = new LinkedHashMap<>();
        response.put("service", "service-b");
        response.put("message", "Секретные данные из Service-B! Token Exchange сработал.");
        Map<String, Object> tokenInfo = new LinkedHashMap<>();
        tokenInfo.put("sub", str(jwt.getSubject()));
        tokenInfo.put("client_id", str(jwt.getClaimAsString("client_id")));
        tokenInfo.put("grant_type", str(jwt.getClaimAsString("grant_type")));
        tokenInfo.put("scope", str(jwt.getClaimAsString("scope")));
        tokenInfo.put("caller_context", str(jwt.getClaimAsString("caller_context")));
        tokenInfo.put("iss", str(jwt.getIssuer()));
        tokenInfo.put("exp", str(jwt.getExpiresAt()));
        response.put("received_token_info", tokenInfo);

        return ResponseEntity.ok(response);
    }

    private String str(Object value) {
        return value != null ? value.toString() : "null";
    }
}
