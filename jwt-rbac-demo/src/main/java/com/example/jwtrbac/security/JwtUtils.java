package com.example.jwtrbac.security;

import io.jsonwebtoken.*;
import io.jsonwebtoken.security.Keys;
import io.jsonwebtoken.security.SignatureException;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.stereotype.Component;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.util.Collection;
import java.util.Date;
import java.util.List;
import java.util.stream.Collectors;

/**
 * Central place for everything JWT: building the signing key, issuing access
 * tokens with role/scope claims, and parsing + validating incoming tokens.
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class JwtUtils {

    private final SecurityConstants securityConstants;

    private SecretKey signingKey() {
        byte[] keyBytes = securityConstants.getSecret().getBytes(StandardCharsets.UTF_8);
        return Keys.hmacShaKeyFor(keyBytes);
    }

    /**
     * Builds a signed JWT for the given username, embedding roles (RBAC) and
     * scopes (fine-grained permissions) as separate claims so the resource
     * server (this same app, or another microservice) can authorize on either
     * axis without hitting the database again.
     */
    public String generateAccessToken(String username, Collection<? extends GrantedAuthority> authorities) {
        List<String> roles = authorities.stream()
                .map(GrantedAuthority::getAuthority)
                .filter(a -> a.startsWith("ROLE_"))
                .collect(Collectors.toList());

        List<String> scopes = authorities.stream()
                .map(GrantedAuthority::getAuthority)
                .filter(a -> a.startsWith("SCOPE_"))
                .map(a -> a.substring("SCOPE_".length()))
                .collect(Collectors.toList());

        Date now = new Date();
        Date expiry = new Date(now.getTime() + securityConstants.getAccessTokenExpirationMs());

        return Jwts.builder()
                .setSubject(username)
                .claim("roles", roles)
                .claim("scope", String.join(" ", scopes)) // OAuth2-style space-delimited scope string
                .setIssuedAt(now)
                .setExpiration(expiry)
                .signWith(signingKey(), SignatureAlgorithm.HS256)
                .compact();
    }

    public String generateRefreshToken(String username) {
        Date now = new Date();
        Date expiry = new Date(now.getTime() + securityConstants.getRefreshTokenExpirationMs());
        return Jwts.builder()
                .setSubject(username)
                .claim("type", "refresh")
                .setIssuedAt(now)
                .setExpiration(expiry)
                .signWith(signingKey(), SignatureAlgorithm.HS256)
                .compact();
    }

    public Claims parseClaims(String token) {
        return Jwts.parserBuilder()
                .setSigningKey(signingKey())
                .build()
                .parseClaimsJws(token)
                .getBody();
    }

    public String getUsername(String token) {
        return parseClaims(token).getSubject();
    }

    @SuppressWarnings("unchecked")
    public List<String> getRoles(String token) {
        Claims claims = parseClaims(token);
        Object roles = claims.get("roles");
        return roles == null ? List.of() : (List<String>) roles;
    }

    public List<String> getScopes(String token) {
        Claims claims = parseClaims(token);
        String scope = claims.get("scope", String.class);
        if (scope == null || scope.isBlank()) {
            return List.of();
        }
        return List.of(scope.split(" "));
    }

    /**
     * Validates signature + expiration. Any parsing exception means the token
     * is rejected; we log the reason at debug level without leaking it to the
     * client response (which just gets a generic 401/403).
     */
    public boolean validateToken(String token) {
        try {
            Jwts.parserBuilder().setSigningKey(signingKey()).build().parseClaimsJws(token);
            return true;
        } catch (ExpiredJwtException e) {
            log.debug("JWT expired: {}", e.getMessage());
        } catch (UnsupportedJwtException e) {
            log.debug("Unsupported JWT: {}", e.getMessage());
        } catch (MalformedJwtException e) {
            log.debug("Malformed JWT: {}", e.getMessage());
        } catch (SignatureException e) {
            log.debug("Invalid JWT signature: {}", e.getMessage());
        } catch (IllegalArgumentException e) {
            log.debug("JWT claims string empty: {}", e.getMessage());
        }
        return false;
    }
}
