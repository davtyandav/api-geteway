package org.davdavtyan.apigateway.filter;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import org.davdavtyan.apigateway.access.UserAccessClient;
import org.davdavtyan.apigateway.utils.JwtUtils;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import reactor.core.publisher.Mono;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class AuthenticationFilterTest {

    private static final String SECRET = "test-secret-key-that-is-long-enough-for-hs256";

    private final UserAccessClient userAccessClient = mock(UserAccessClient.class);
    private final AuthenticationFilter filter =
            new AuthenticationFilter(new JwtUtils(SECRET), userAccessClient);

    @BeforeEach
    void userIsActive() {
        when(userAccessClient.isActive("student@example.com")).thenReturn(Mono.just(true));
    }

    @Test
    void userIdFromToken_replacesClientHeader() {
        HttpHeaders forwarded = forward(Map.of("userId", "5", "roles", List.of("STUDENT")));

        assertThat(forwarded.get("X-User-Id")).containsExactly("5");
        assertThat(forwarded.get("X-User-Email")).containsExactly("student@example.com");
        assertThat(forwarded.get("X-User-Roles")).containsExactly("STUDENT");
        assertThat(forwarded.getFirst(HttpHeaders.AUTHORIZATION)).startsWith("Bearer ");
    }

    @Test
    void tokenWithoutUserId_dropsClientHeader() {
        HttpHeaders forwarded = forward(Map.of("roles", List.of("STUDENT")));

        assertThat(forwarded.containsKey("X-User-Id")).isFalse();
    }

    @Test
    void inactiveUser_isRejectedWithCode() {
        when(userAccessClient.isActive("student@example.com")).thenReturn(Mono.just(false));
        MockServerWebExchange exchange = exchange(Map.of("userId", "5"));

        assertThat(run(exchange)).isNull();
        assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(exchange.getResponse().getBodyAsString().block()).contains("ACCOUNT_NOT_ACTIVE");
    }

    @Test
    void statusCheckFailure_doesNotLetRequestThrough() {
        when(userAccessClient.isActive("student@example.com"))
                .thenReturn(Mono.error(new IllegalStateException("universityCenter is down")));
        MockServerWebExchange exchange = exchange(Map.of("userId", "5"));

        assertThat(run(exchange)).isNull();
        assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.SERVICE_UNAVAILABLE);
    }

    /** Отправляет запрос с поддельными заголовками и возвращает то, что уйдёт в сервис. */
    private HttpHeaders forward(Map<String, Object> claims) {
        return run(exchange(claims));
    }

    private MockServerWebExchange exchange(Map<String, Object> claims) {
        String token = Jwts.builder()
                .claims(claims)
                .subject("student@example.com")
                .signWith(Keys.hmacShaKeyFor(SECRET.getBytes(StandardCharsets.UTF_8)))
                .compact();

        return MockServerWebExchange.from(MockServerHttpRequest
                .get("/api/v1/payments/user/7")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                .header("X-User-Id", "7")
                .header("X-User-Email", "fake@example.com")
                .header("X-User-Roles", "ADMIN"));
    }

    /** Заголовки пропущенного запроса или null, если фильтр его не пропустил. */
    private HttpHeaders run(MockServerWebExchange exchange) {
        AtomicReference<HttpHeaders> forwarded = new AtomicReference<>();
        filter.apply(new AuthenticationFilter.Config())
                .filter(exchange, next -> {
                    forwarded.set(next.getRequest().getHeaders());
                    return Mono.empty();
                })
                .block();

        return forwarded.get();
    }
}
