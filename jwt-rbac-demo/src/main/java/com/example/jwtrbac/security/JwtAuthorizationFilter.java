package com.example.jwtrbac.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.lang.NonNull;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

/**
 * Runs once per request. If an "Authorization: Bearer <token>" header is present
 * and the token is valid, it reconstructs an Authentication object (username +
 * ROLE_/SCOPE_ authorities decoded straight from the JWT claims - no DB lookup
 * needed) and places it in the SecurityContext so downstream @PreAuthorize
 * checks and controller methods can rely on it.
 *
 * If the header is missing or malformed, the filter simply passes the request
 * along the chain unauthenticated; it is then up to the SecurityFilterChain's
 * authorizeHttpRequests rules to reject access to protected endpoints.
 */
@Component
@RequiredArgsConstructor
public class JwtAuthorizationFilter extends OncePerRequestFilter {

    private final JwtUtils jwtUtils;
    private final SecurityConstants securityConstants;

    @Override
    protected void doFilterInternal(@NonNull HttpServletRequest request,
                                     @NonNull HttpServletResponse response,
                                     @NonNull FilterChain filterChain) throws ServletException, IOException {

        String header = request.getHeader(securityConstants.getHeader());

        if (header == null || !header.startsWith(securityConstants.getPrefix())) {
            filterChain.doFilter(request, response);
            return;
        }

        String token = header.substring(securityConstants.getPrefix().length());

        if (jwtUtils.validateToken(token)) {
            UsernamePasswordAuthenticationToken authentication = getAuthentication(token);
            SecurityContextHolder.getContext().setAuthentication(authentication);
        }
        // Invalid/expired token: leave SecurityContext empty. The request will be
        // rejected downstream by authorizeHttpRequests for protected endpoints,
        // producing a 401/403 rather than this filter throwing directly.

        filterChain.doFilter(request, response);
    }

    private UsernamePasswordAuthenticationToken getAuthentication(String token) {
        String username = jwtUtils.getUsername(token);

        List<GrantedAuthority> authorities = new ArrayList<>();
        jwtUtils.getRoles(token).forEach(role -> authorities.add(new SimpleGrantedAuthority(role)));
        jwtUtils.getScopes(token).forEach(scope -> authorities.add(new SimpleGrantedAuthority("SCOPE_" + scope)));

        return new UsernamePasswordAuthenticationToken(username, null, authorities);
    }
}
