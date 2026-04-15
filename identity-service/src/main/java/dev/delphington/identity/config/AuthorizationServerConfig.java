package dev.delphington.identity.config;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import dev.delphington.identity.grant.JwtBearerGrantAuthenticationConverter;
import dev.delphington.identity.grant.JwtBearerGrantAuthenticationToken;
import dev.delphington.identity.grant.JwtBearerGrantAuthenticationProvider;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2Token;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;
import org.springframework.security.oauth2.server.authorization.InMemoryOAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.InMemoryRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.config.annotation.web.configuration.OAuth2AuthorizationServerConfiguration;
import org.springframework.security.oauth2.server.authorization.config.annotation.web.configurers.OAuth2AuthorizationServerConfigurer;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;
import org.springframework.security.oauth2.server.authorization.token.*;
import org.springframework.security.web.SecurityFilterChain;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Duration;
import java.util.UUID;

@Slf4j
@Configuration
public class AuthorizationServerConfig {

    @Value("${clients.client-app.id}")
    private String clientAppId;

    @Value("${clients.client-app.secret}")
    private String clientAppSecret;

    @Value("${clients.client-app.scope}")
    private String clientAppScope;

    @Value("${clients.service-a.id}")
    private String serviceAId;

    @Value("${clients.service-a.secret}")
    private String serviceASecret;

    @Value("${clients.service-a.scope}")
    private String serviceAScope;

    /**
     * Цепочка фильтров для Authorization Server эндпоинтов:
     *   POST /oauth2/token
     *   GET  /oauth2/jwks
     *   GET  /.well-known/openid-configuration
     *   и т.д.
     */
    @Bean
    @Order(1)
    public SecurityFilterChain authorizationServerSecurityFilterChain(
            HttpSecurity http,
            OAuth2AuthorizationService authorizationService,
            OAuth2TokenGenerator<? extends OAuth2Token> tokenGenerator,
            JwtDecoder jwtDecoder) throws Exception {

        // Применяем дефолтную конфигурацию Spring Authorization Server
        OAuth2AuthorizationServerConfiguration.applyDefaultSecurity(http);

        // Регистрируем кастомный grant type: jwt-bearer
        JwtBearerGrantAuthenticationConverter jwtBearerConverter = new JwtBearerGrantAuthenticationConverter();
        JwtBearerGrantAuthenticationProvider jwtBearerProvider =
                new JwtBearerGrantAuthenticationProvider(authorizationService, tokenGenerator, jwtDecoder);

        http.getConfigurer(OAuth2AuthorizationServerConfigurer.class)
                .oidc(oidc -> {}) // включаем /.well-known/openid-configuration
                .tokenEndpoint(tokenEndpoint -> tokenEndpoint
                        .accessTokenRequestConverter(jwtBearerConverter)   // парсит запрос
                        .authenticationProvider(jwtBearerProvider));       // обрабатывает grant

        return http.build();
    }

    /**
     * Два клиента:
     *
     *  client-app  — обычный клиент (client_credentials).
     *                Получает первичный токен для вызова service-a.
     *
     *  service-a   — микросервис, который использует jwt-bearer grant
     *                для обмена входящего токена на новый токен для service-b.
     */
    @Bean
    public RegisteredClientRepository registeredClientRepository() {
        BCryptPasswordEncoder encoder = new BCryptPasswordEncoder();

        RegisteredClient clientApp = RegisteredClient.withId(UUID.randomUUID().toString())
                .clientId(clientAppId)
                .clientSecret("{bcrypt}" + encoder.encode(clientAppSecret))
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
                .scope(clientAppScope)
                .tokenSettings(TokenSettings.builder()
                        .accessTokenTimeToLive(Duration.ofHours(1))
                        .build())
                .build();

        RegisteredClient serviceA = RegisteredClient.withId(UUID.randomUUID().toString())
                .clientId(serviceAId)
                .clientSecret("{bcrypt}" + encoder.encode(serviceASecret))
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(new AuthorizationGrantType(
                        "urn:ietf:params:oauth:grant-type:jwt-bearer"))
                .scope(serviceAScope)
                .tokenSettings(TokenSettings.builder()
                        .accessTokenTimeToLive(Duration.ofHours(1))
                        .build())
                .build();

        log.info("=== Registered clients: {} (client_credentials), {} (jwt-bearer) ===",
                clientAppId, serviceAId);
        return new InMemoryRegisteredClientRepository(clientApp, serviceA);
    }

    /** RSA ключевая пара для подписи/верификации JWT */
    @Bean
    public JWKSource<SecurityContext> jwkSource() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            KeyPair keyPair = generator.generateKeyPair();
            RSAKey rsaKey = new RSAKey.Builder((RSAPublicKey) keyPair.getPublic())
                    .privateKey((RSAPrivateKey) keyPair.getPrivate())
                    .keyID(UUID.randomUUID().toString())
                    .build();
            log.info("=== RSA key pair generated (keyId: {}) ===", rsaKey.getKeyID());
            return new ImmutableJWKSet<>(new JWKSet(rsaKey));
        } catch (Exception e) {
            throw new IllegalStateException("Failed to generate RSA key pair", e);
        }
    }

    /** JwtDecoder используется:
     *  1) resource server фильтром Authorization Server (защита userinfo и т.п.)
     *  2) JwtBearerGrantAuthenticationProvider для валидации assertion JWT */
    @Bean
    public JwtDecoder jwtDecoder(JWKSource<SecurityContext> jwkSource) {
        return OAuth2AuthorizationServerConfiguration.jwtDecoder(jwkSource);
    }

    @Bean
    public AuthorizationServerSettings authorizationServerSettings() {
        return AuthorizationServerSettings.builder()
                .issuer("http://identity-service:9000")
                .build();
    }

    @Bean
    public OAuth2AuthorizationService authorizationService() {
        return new InMemoryOAuth2AuthorizationService();
    }

    /**
     * Генератор токенов: JwtGenerator подписывает JWT через NimbusJwtEncoder.
     * OAuth2TokenCustomizer добавляет кастомные клеймы client_id и grant_type.
     */
    @Bean
    public OAuth2TokenGenerator<? extends OAuth2Token> tokenGenerator(JWKSource<SecurityContext> jwkSource) {
        JwtGenerator jwtGenerator = new JwtGenerator(new NimbusJwtEncoder(jwkSource));
        jwtGenerator.setJwtCustomizer(jwtCustomizer());
        return new DelegatingOAuth2TokenGenerator(jwtGenerator, new OAuth2AccessTokenGenerator());
    }

    @Bean
    public OAuth2TokenCustomizer<JwtEncodingContext> jwtCustomizer() {
        return context -> {
            if (context.getTokenType().equals(OAuth2TokenType.ACCESS_TOKEN)) {
                String clientId = context.getRegisteredClient().getClientId();
                String grantType = context.getAuthorizationGrantType().getValue();
                context.getClaims().claim("client_id", clientId);
                context.getClaims().claim("grant_type", grantType);

                // Прокидываем caller_context в JWT claim, если он был передан при Token Exchange
                // Читаем напрямую из authorizationGrant (JwtGenerator не копирует custom put() атрибуты)
                String callerContext = null;
                if (context.getAuthorizationGrant() instanceof JwtBearerGrantAuthenticationToken jwtBearerToken) {
                    callerContext = jwtBearerToken.getCallerContext();
                }
                if (callerContext != null && !callerContext.isBlank()) {
                    context.getClaims().claim("caller_context", callerContext);
                }

                log.info("╔══════════════════════════════════════════════════════════════");
                log.info("║ IDENTITY-SERVICE  ▶  SIGNING JWT");
                log.info("╠══════════════════════════════════════════════════════════════");
                log.info("║  client_id      : {}", clientId);
                log.info("║  grant_type     : {}", grantType);
                log.info("║  scopes         : {}", context.getAuthorizedScopes());
                log.info("║  caller_context : {}", callerContext != null ? callerContext : "(none)");
                log.info("║  issuer         : http://identity-service:9000");
                log.info("╚══════════════════════════════════════════════════════════════");
            }
        };
    }
}
