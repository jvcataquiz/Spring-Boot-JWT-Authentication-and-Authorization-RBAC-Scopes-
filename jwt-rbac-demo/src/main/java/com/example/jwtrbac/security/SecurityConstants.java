package com.example.jwtrbac.security;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;
import lombok.Getter;
import lombok.Setter;

/**
 * Binds to the "app.jwt.*" section of application.yml. Keeping these as
 * externalized configuration (rather than hard-coded constants) means the
 * secret and expirations can be overridden per-environment via environment
 * variables, e.g. APP_JWT_SECRET, without touching code.
 */
@Component
@ConfigurationProperties(prefix = "app.jwt")
@Getter
@Setter
public class SecurityConstants {
    private String secret;
    private long accessTokenExpirationMs;
    private long refreshTokenExpirationMs;
    private String header;
    private String prefix;
    private String loginUrl;
}
