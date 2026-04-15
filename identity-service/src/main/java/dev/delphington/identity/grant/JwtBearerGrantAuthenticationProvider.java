package dev.delphington.identity.grant;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.core.*;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AccessTokenAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.context.AuthorizationServerContextHolder;
import org.springframework.security.oauth2.server.authorization.token.*;

import java.util.Set;
import java.util.stream.Collectors;

/**
 * Провайдер аутентификации для JWT Bearer grant type.
 *
 * Логика:
 *  1. Проверяем, что клиент (service-a) аутентифицирован и поддерживает этот grant type
 *  2. Декодируем и валидируем assertion JWT (исходный токен от client-app)
 *  3. Логируем все claims из assertion токена
 *  4. Генерируем новый JWT токен для service-b
 *  5. Логируем выданный токен
 */
@Slf4j
@RequiredArgsConstructor
public class JwtBearerGrantAuthenticationProvider implements AuthenticationProvider {

    private final OAuth2AuthorizationService authorizationService;
    private final OAuth2TokenGenerator<? extends OAuth2Token> tokenGenerator;
    private final JwtDecoder jwtDecoder;

    @Override
    public Authentication authenticate(Authentication authentication) throws AuthenticationException {
        JwtBearerGrantAuthenticationToken jwtBearerAuth = (JwtBearerGrantAuthenticationToken) authentication;

        // 1. Проверяем клиента
        OAuth2ClientAuthenticationToken clientPrincipal = getAuthenticatedClient(jwtBearerAuth);
        RegisteredClient registeredClient = clientPrincipal.getRegisteredClient();

        AuthorizationGrantType grantType = new AuthorizationGrantType(
                JwtBearerGrantAuthenticationToken.JWT_BEARER_GRANT_TYPE);

        if (!registeredClient.getAuthorizationGrantTypes().contains(grantType)) {
            throw new OAuth2AuthenticationException(OAuth2ErrorCodes.UNAUTHORIZED_CLIENT);
        }

        // 2. Декодируем и валидируем assertion JWT
        Jwt assertionJwt;
        try {
            assertionJwt = jwtDecoder.decode(jwtBearerAuth.getAssertion());
        } catch (JwtException ex) {
            log.error("[identity-service] Assertion JWT validation failed: {}", ex.getMessage());
            throw new OAuth2AuthenticationException(new OAuth2Error(
                    OAuth2ErrorCodes.INVALID_GRANT,
                    "Invalid JWT assertion: " + ex.getMessage(),
                    null));
        }

        // 3. Логируем все claims из входящего assertion JWT
        log.info("╔══════════════════════════════════════════════════════════════");
        log.info("║ IDENTITY-SERVICE  ▶  JWT BEARER GRANT — ASSERTION RECEIVED");
        log.info("╠══════════════════════════════════════════════════════════════");
        log.info("║  [ASSERTION JWT CLAIMS]");
        log.info("║  sub         : {}", assertionJwt.getSubject());
        log.info("║  iss         : {}", assertionJwt.getIssuer());
        log.info("║  aud         : {}", assertionJwt.getAudience());
        log.info("║  jti         : {}", assertionJwt.getId());
        log.info("║  iat         : {}", assertionJwt.getIssuedAt());
        log.info("║  exp         : {}", assertionJwt.getExpiresAt());
        log.info("║  client_id   : {}", assertionJwt.getClaimAsString("client_id"));
        log.info("║  grant_type  : {}", assertionJwt.getClaimAsString("grant_type"));
        log.info("║  scope       : {}", assertionJwt.getClaimAsString("scope"));
        log.info("╠══════════════════════════════════════════════════════════════");
        log.info("║  [EXCHANGE REQUEST]");
        log.info("║  Requesting client : {}", registeredClient.getClientId());
        log.info("║  Requested scopes  : {}", jwtBearerAuth.getScopes());
        log.info("╚══════════════════════════════════════════════════════════════");

        // 4. Определяем authorized scopes
        Set<String> requestedScopes = jwtBearerAuth.getScopes();
        Set<String> allowedScopes = registeredClient.getScopes();
        Set<String> authorizedScopes = requestedScopes.isEmpty()
                ? allowedScopes
                : requestedScopes.stream().filter(allowedScopes::contains).collect(Collectors.toSet());

        // 5. Генерируем новый токен
        String callerContext = jwtBearerAuth.getCallerContext();

        log.info("║  caller_context    : {}", callerContext != null ? callerContext : "(not provided)");

        DefaultOAuth2TokenContext.Builder tokenContextBuilder = DefaultOAuth2TokenContext.builder()
                .registeredClient(registeredClient)
                .principal(clientPrincipal)
                .authorizationServerContext(AuthorizationServerContextHolder.getContext())
                .authorizedScopes(authorizedScopes)
                .tokenType(OAuth2TokenType.ACCESS_TOKEN)
                .authorizationGrantType(grantType)
                .authorizationGrant(jwtBearerAuth);

        if (callerContext != null && !callerContext.isBlank()) {
            tokenContextBuilder.put("callerContext", callerContext);
        }

        DefaultOAuth2TokenContext tokenContext = tokenContextBuilder.build();

        OAuth2Token generatedToken = tokenGenerator.generate(tokenContext);
        if (generatedToken == null) {
            throw new OAuth2AuthenticationException(new OAuth2Error(OAuth2ErrorCodes.SERVER_ERROR,
                    "Token generator returned null", null));
        }

        OAuth2AccessToken accessToken = new OAuth2AccessToken(
                OAuth2AccessToken.TokenType.BEARER,
                generatedToken.getTokenValue(),
                generatedToken.getIssuedAt(),
                generatedToken.getExpiresAt(),
                authorizedScopes);

        // 6. Сохраняем авторизацию
        OAuth2Authorization.Builder authBuilder = OAuth2Authorization
                .withRegisteredClient(registeredClient)
                .principalName(assertionJwt.getSubject() != null
                        ? assertionJwt.getSubject()
                        : registeredClient.getClientId())
                .authorizationGrantType(grantType)
                .authorizedScopes(authorizedScopes)
                .token(accessToken);

        if (generatedToken instanceof ClaimAccessor claimAccessor) {
            authBuilder.token(accessToken, meta ->
                    meta.put(OAuth2Authorization.Token.CLAIMS_METADATA_NAME, claimAccessor.getClaims()));
        }

        authorizationService.save(authBuilder.build());

        log.info("╔══════════════════════════════════════════════════════════════");
        log.info("║ IDENTITY-SERVICE  ▶  NEW TOKEN ISSUED");
        log.info("╠══════════════════════════════════════════════════════════════");
        log.info("║  For client  : {}", registeredClient.getClientId());
        log.info("║  Scopes      : {}", authorizedScopes);
        log.info("║  Expires at  : {}", accessToken.getExpiresAt());
        log.info("║  Token (60)  : {}...", accessToken.getTokenValue().substring(0, Math.min(60, accessToken.getTokenValue().length())));
        log.info("╚══════════════════════════════════════════════════════════════");

        return new OAuth2AccessTokenAuthenticationToken(registeredClient, clientPrincipal, accessToken);
    }

    @Override
    public boolean supports(Class<?> authentication) {
        return JwtBearerGrantAuthenticationToken.class.isAssignableFrom(authentication);
    }

    private OAuth2ClientAuthenticationToken getAuthenticatedClient(Authentication authentication) {
        if (authentication.getPrincipal() instanceof OAuth2ClientAuthenticationToken client
                && client.isAuthenticated()) {
            return client;
        }
        throw new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_CLIENT);
    }
}
