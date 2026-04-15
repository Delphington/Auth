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
 *  - assertion     — входящий JWT, который клиент хочет "обменять"
 *  - scopes        — запрошенные области доступа для нового токена
 *  - callerContext — произвольный контекст вызывающей стороны (manager_id, user, request_id и т.п.)
 *                    Этот параметр прокидывается service-a и попадает в JWT клеймы token2,
 *                    чтобы service-b знал КТО именно сделал запрос через service-a.
 */
public class JwtBearerGrantAuthenticationToken extends OAuth2AuthorizationGrantAuthenticationToken {

    public static final String JWT_BEARER_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:jwt-bearer";

    /** Имя параметра в HTTP запросе и имя JWT claim */
    public static final String CALLER_CONTEXT_PARAM = "caller_context";

    private final String assertion;
    private final Set<String> scopes;
    private final String callerContext;

    public JwtBearerGrantAuthenticationToken(String assertion,
                                              Authentication clientPrincipal,
                                              Set<String> scopes,
                                              String callerContext) {
        super(new AuthorizationGrantType(JWT_BEARER_GRANT_TYPE), clientPrincipal, Map.of());
        this.assertion = assertion;
        this.scopes = Collections.unmodifiableSet(scopes);
        this.callerContext = callerContext;
    }

    public String getAssertion() {
        return assertion;
    }

    public Set<String> getScopes() {
        return scopes;
    }

    /**
     * Контекст вызывающей стороны — произвольная строка, которую service-a
     * передаёт при Token Exchange. Попадает в JWT claim "caller_context" итогового токена.
     *
     * Примеры использования в реальных системах:
     *   "manager_id=42"
     *   "user=john.doe@company.com"
     *   "correlation_id=550e8400-e29b-41d4-a716"
     */
    public String getCallerContext() {
        return callerContext;
    }
}
