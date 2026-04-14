package dev.delphington.identity.grant;

import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationGrantAuthenticationToken;

import java.util.Collections;
import java.util.Map;
import java.util.Set;

/**
 * Токен аутентификации для grant type: urn:ietf:params:oauth:grant-type:jwt-bearer
 *
 * Хранит:
 *  - assertion  — входящий JWT, который клиент хочет "обменять"
 *  - scopes     — запрошенные области доступа для нового токена
 *  - clientPrincipal — уже аутентифицированный клиент (service-a)
 */
public class JwtBearerGrantAuthenticationToken extends OAuth2AuthorizationGrantAuthenticationToken {

    public static final String JWT_BEARER_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:jwt-bearer";

    private final String assertion;
    private final Set<String> scopes;

    public JwtBearerGrantAuthenticationToken(String assertion,
                                              Authentication clientPrincipal,
                                              Set<String> scopes) {
        super(new AuthorizationGrantType(JWT_BEARER_GRANT_TYPE), clientPrincipal, Map.of());
        this.assertion = assertion;
        this.scopes = Collections.unmodifiableSet(scopes);
    }

    public String getAssertion() {
        return assertion;
    }

    public Set<String> getScopes() {
        return scopes;
    }
}
