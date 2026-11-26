package org.davdavtyan.apigateway.filter;

import io.jsonwebtoken.Claims;
import org.davdavtyan.apigateway.access.UserAccessClient;
import org.davdavtyan.apigateway.utils.JwtUtils;
import org.springframework.cloud.gateway.filter.GatewayFilter;
import org.springframework.cloud.gateway.filter.factory.AbstractGatewayFilterFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.http.server.reactive.ServerHttpResponse;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.nio.charset.StandardCharsets;
import java.util.List;

@Component
public class AuthenticationFilter extends AbstractGatewayFilterFactory<AuthenticationFilter.Config> {

    private final JwtUtils jwtUtils;
    private final UserAccessClient userAccessClient;

    private static final String NOT_ACTIVE_BODY = """
            {"message":"Your account is not active. Please contact the administrator",\
            "details":[{"code":"ACCOUNT_NOT_ACTIVE"}]}""";

    private enum Access { ALLOWED, NOT_ACTIVE, UNKNOWN }

    private static final List<String> OPEN_ENDPOINTS = List.of(
            "/api/v1/auth/login",
            "/api/v1/auth/register"
    );

    public AuthenticationFilter(JwtUtils jwtUtils, UserAccessClient userAccessClient) {
        super(Config.class);
        this.jwtUtils = jwtUtils;
        this.userAccessClient = userAccessClient;
    }

    @Override
    public GatewayFilter apply(Config config) {
        return (exchange, chain) -> {
            ServerHttpRequest request = exchange.getRequest();
            String path = request.getURI().getPath();

            System.out.println("Incoming Request: " + request.getMethod() + " " + path);

            if (OPEN_ENDPOINTS.stream().anyMatch(path::contains)) {
                return chain.filter(exchange);
            }

            if (!request.getHeaders().containsKey(HttpHeaders.AUTHORIZATION)) {
                System.out.println("Missing Authorization Header");
                exchange.getResponse().setStatusCode(HttpStatus.UNAUTHORIZED);
                return exchange.getResponse().setComplete();
            }

            String authHeader = request.getHeaders().getFirst(HttpHeaders.AUTHORIZATION);
            if (authHeader == null || !authHeader.startsWith("Bearer ")) {
                System.out.println("Invalid Authorization Header Format");
                exchange.getResponse().setStatusCode(HttpStatus.UNAUTHORIZED);
                return exchange.getResponse().setComplete();
            }

            String token = authHeader.substring(7);

            if (!jwtUtils.isTokenValid(token)) {
                System.out.println("Token is invalid or expired");
                exchange.getResponse().setStatusCode(HttpStatus.UNAUTHORIZED);
                return exchange.getResponse().setComplete();
            }

            Claims claims = jwtUtils.extractAllClaims(token);
            String email = claims.getSubject();

            List<?> rolesList = claims.get("roles", List.class);
            String roles = rolesList == null
                    ? ""
                    : String.join(",", rolesList.stream().map(Object::toString).toList());

            String userId = claims.get("userId", String.class);

            ServerHttpRequest mutatedRequest = request.mutate()
                    .headers(headers -> {
                        headers.set("X-User-Email", email);
                        headers.set("X-User-Roles", roles);
                        headers.remove("X-User-Id");
                        if (userId != null) {
                            headers.set("X-User-Id", userId);
                        }
                    })
                    .build();

            ServerWebExchange mutatedExchange = exchange.mutate().request(mutatedRequest).build();

            // Токен живёт сутки, поэтому статус проверяется на каждом запросе.
            // Если проверить не удалось, запрос не пропускается.
            return userAccessClient.isActive(email)
                    .map(active -> active ? Access.ALLOWED : Access.NOT_ACTIVE)
                    .onErrorResume(error -> {
                        System.out.println("Could not check user status: " + error.getMessage());
                        return Mono.just(Access.UNKNOWN);
                    })
                    .defaultIfEmpty(Access.UNKNOWN)
                    .flatMap(access -> switch (access) {
                        case ALLOWED -> chain.filter(mutatedExchange);
                        case NOT_ACTIVE -> rejectNotActive(exchange);
                        case UNKNOWN -> {
                            exchange.getResponse().setStatusCode(HttpStatus.SERVICE_UNAVAILABLE);
                            yield exchange.getResponse().setComplete();
                        }
                    });
        };
    }

    // 401: текущая сессия больше недействительна, фронтенд по коду выполняет выход
    private Mono<Void> rejectNotActive(ServerWebExchange exchange) {
        ServerHttpResponse response = exchange.getResponse();
        response.setStatusCode(HttpStatus.UNAUTHORIZED);
        response.getHeaders().setContentType(MediaType.APPLICATION_JSON);
        DataBuffer body = response.bufferFactory().wrap(NOT_ACTIVE_BODY.getBytes(StandardCharsets.UTF_8));
        return response.writeWith(Mono.just(body));
    }

    public static class Config {
    }
}