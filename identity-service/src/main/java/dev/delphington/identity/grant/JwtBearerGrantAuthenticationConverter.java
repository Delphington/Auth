package dev.delphington.identity.grant;

import jakarta.servlet.http.HttpServletRequest;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.web.authentication.AuthenticationConverter;
import org.springframework.util.StringUtils;

import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

/**
 * Конвертер: разбирает HTTP-запрос к /oauth2/token и создаёт JwtBearerGrantAuthenticationToken.
 *
 * Ожидаемые параметры запроса:
 *   grant_type     = urn:ietf:params:oauth:grant-type:jwt-bearer
 *   assertion      = <JWT токен для обмена>
 *   scope          = <запрошенные scopes>
 *   caller_context = <опционально: контекст вызывающей стороны — попадёт в JWT claim>
 */
@Slf4j
public class JwtBearerGrantAuthenticationConverter implements AuthenticationConverter {

    @Override
    public Authentication convert(HttpServletRequest request) {
        String grantType = request.getParameter(OAuth2ParameterNames.GRANT_TYPE);
        if (!JwtBearerGrantAuthenticationToken.JWT_BEARER_GRANT_TYPE.equals(grantType)) {
            return null;
        }

        Authentication clientPrincipal = SecurityContextHolder.getContext().getAuthentication();

        String assertion = request.getParameter("assertion");
        if (!StringUtils.hasText(assertion)) {
            log.warn("[identity-service] jwt-bearer request missing 'assertion' parameter");
            throw new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_REQUEST);
        }

        Set<String> scopes = new HashSet<>();
        String scopeParam = request.getParameter(OAuth2ParameterNames.SCOPE);
        if (StringUtils.hasText(scopeParam)) {
            scopes = new HashSet<>(Arrays.asList(scopeParam.split(" ")));
        }

        // Читаем опциональный caller_context — произвольный контекст от service-a
        String callerContext = request.getParameter(JwtBearerGrantAuthenticationToken.CALLER_CONTEXT_PARAM);

        log.info("[identity-service] JWT Bearer grant request | client={} | scopes={} | caller_context={}",
                clientPrincipal != null ? clientPrincipal.getName() : "unknown", scopes, callerContext);

        return new JwtBearerGrantAuthenticationToken(assertion, clientPrincipal, scopes, callerContext);
    }
}
