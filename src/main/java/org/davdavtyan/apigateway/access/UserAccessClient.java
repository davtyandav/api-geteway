package org.davdavtyan.apigateway.access;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;

import java.time.Duration;

/** Спрашивает universityCenter, разрешён ли пользователю доступ (статус ACTIVE). */
@Component
public class UserAccessClient {

    private static final Duration TIMEOUT = Duration.ofSeconds(3);

    private final WebClient webClient;

    public UserAccessClient(WebClient.Builder builder, @Value("${user-access.url}") String url) {
        this.webClient = builder.baseUrl(url).build();
    }

    public Mono<Boolean> isActive(String email) {
        return webClient.get()
                .uri("/internal/users/access?email={email}", email)
                .retrieve()
                .bodyToMono(AccessResponse.class)
                .map(AccessResponse::active)
                .timeout(TIMEOUT);
    }

    record AccessResponse(boolean active) {
    }
}
