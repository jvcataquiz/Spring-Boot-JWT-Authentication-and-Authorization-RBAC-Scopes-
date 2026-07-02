package com.example.jwtrbac.security;

import com.example.jwtrbac.dto.LoginRequest;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.FilterChain;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

import java.io.IOException;
import java.util.Collections;
import java.util.Map;

/**
 * Custom login filter, modeled on the classic UsernamePasswordAuthenticationFilter
 * pattern popularized for JWT auth in Spring: it intercepts POST requests to the
 * configured login URL, reads {"username": "...", "password": "..."} from the JSON
 * body, and delegates credential checking to the AuthenticationManager.
 *
 * On success, it issues an access token (with roles + scopes embedded) and a
 * refresh token, and writes them straight into the HTTP response as JSON -
 * there is no separate /login endpoint in a controller because this filter
 * *is* the login endpoint.
 */
public class JwtAuthenticationFilter extends UsernamePasswordAuthenticationFilter {

    private final AuthenticationManager authenticationManager;
    private final JwtUtils jwtUtils;
    private final ObjectMapper objectMapper = new ObjectMapper();

    public JwtAuthenticationFilter(AuthenticationManager authenticationManager,
                                    JwtUtils jwtUtils,
                                    String loginUrl) {
        this.authenticationManager = authenticationManager;
        this.jwtUtils = jwtUtils;
        setFilterProcessesUrl(loginUrl);
    }

    @Override
    public Authentication attemptAuthentication(HttpServletRequest request, HttpServletResponse response)
            throws AuthenticationException {
        try {
            LoginRequest creds = objectMapper.readValue(request.getInputStream(), LoginRequest.class);

            UsernamePasswordAuthenticationToken authToken =
                    new UsernamePasswordAuthenticationToken(
                            creds.getUsername(),
                            creds.getPassword(),
                            Collections.emptyList());

            return authenticationManager.authenticate(authToken);
        } catch (IOException e) {
            throw new RuntimeException("Could not read login request body", e);
        }
    }

    @Override
    protected void successfulAuthentication(HttpServletRequest request,
                                             HttpServletResponse response,
                                             FilterChain chain,
                                             Authentication authResult) throws IOException {
        String username = authResult.getName();
        String accessToken = jwtUtils.generateAccessToken(username, authResult.getAuthorities());
        String refreshToken = jwtUtils.generateRefreshToken(username);

        Map<String, Object> body = Map.of(
                "tokenType", "Bearer",
                "accessToken", accessToken,
                "refreshToken", refreshToken,
                "expiresInMs", jwtUtils.parseClaims(accessToken).getExpiration().getTime() - System.currentTimeMillis()
        );

        response.setStatus(HttpServletResponse.SC_OK);
        response.setContentType("application/json");
        response.getWriter().write(objectMapper.writeValueAsString(body));
    }

    @Override
    protected void unsuccessfulAuthentication(HttpServletRequest request,
                                               HttpServletResponse response,
                                               AuthenticationException failed) throws IOException {
        response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
        response.setContentType("application/json");
        response.getWriter().write(objectMapper.writeValueAsString(
                Map.of("error", "Invalid username or password")));
    }
}
