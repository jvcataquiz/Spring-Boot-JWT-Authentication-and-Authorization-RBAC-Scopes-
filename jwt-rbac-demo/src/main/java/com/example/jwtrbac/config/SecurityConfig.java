package com.example.jwtrbac.config;

import com.example.jwtrbac.security.JwtAuthenticationFilter;
import com.example.jwtrbac.security.JwtAuthorizationFilter;
import com.example.jwtrbac.security.JwtUtils;
import com.example.jwtrbac.security.SecurityConstants;
import lombok.RequiredArgsConstructor;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

import java.util.List;

/**
 * Central security wiring. In Spring Security 6 / Spring Boot 3, the old
 * WebSecurityConfigurerAdapter pattern is gone - configuration happens via a
 * SecurityFilterChain @Bean instead. This class:
 *
 *  1. Declares the BCrypt password encoder used everywhere passwords are hashed/checked.
 *  2. Exposes the AuthenticationManager (needed by our custom login filter).
 *  3. Defines which endpoints are public vs which require authentication,
 *     including a couple of RBAC examples using hasRole/hasAnyRole directly
 *     in the chain (coarse-grained, URL-pattern based authorization).
 *  4. Registers the two custom JWT filters in the right order.
 *
 * Finer-grained, scope-based authorization (e.g. SCOPE_profile:write) is done
 * with @PreAuthorize annotations on individual controller methods - see
 * ResourceController - enabled here via @EnableMethodSecurity.
 */
@Configuration
@EnableWebSecurity
@EnableMethodSecurity(prePostEnabled = true)
@RequiredArgsConstructor
public class SecurityConfig {

    private final UserDetailsService userDetailsService;
    private final JwtUtils jwtUtils;
    private final SecurityConstants securityConstants;
    private final JwtAuthorizationFilter jwtAuthorizationFilter;

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    @Bean
    public DaoAuthenticationProvider authenticationProvider() {
        DaoAuthenticationProvider provider = new DaoAuthenticationProvider();
        provider.setUserDetailsService(userDetailsService);
        provider.setPasswordEncoder(passwordEncoder());
        return provider;
    }

    @Bean
    public AuthenticationManager authenticationManager(AuthenticationConfiguration config) throws Exception {
        return config.getAuthenticationManager();
    }

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http, AuthenticationManager authenticationManager) throws Exception {

        JwtAuthenticationFilter authenticationFilter =
                new JwtAuthenticationFilter(authenticationManager, jwtUtils, securityConstants.getLoginUrl());
        authenticationFilter.setFilterProcessesUrl(securityConstants.getLoginUrl());
        authenticationFilter.setAuthenticationManager(authenticationManager);

        http
                .csrf(csrf -> csrf.disable()) // stateless JWT API - no CSRF tokens needed
                .cors(cors -> cors.configurationSource(corsConfigurationSource()))
                .sessionManagement(sm -> sm.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(auth -> auth
                        // Public endpoints: signup and login (login is handled by JwtAuthenticationFilter itself)
                        .requestMatchers("/api/auth/signup", securityConstants.getLoginUrl()).permitAll()
                        .requestMatchers("/h2-console/**").permitAll()
                        .requestMatchers("/actuator/health").permitAll()

                        // --- RBAC examples: coarse-grained, URL-pattern based role checks ---
                        .requestMatchers("/api/admin/**").hasRole("ADMIN")
                        .requestMatchers("/api/manager/**").hasAnyRole("MANAGER", "ADMIN")

                        // Everything else just needs a valid token; fine-grained scope
                        // checks for these routes are applied with @PreAuthorize in the
                        // controller (see ResourceController).
                        .anyRequest().authenticated()
                )
                .authenticationProvider(authenticationProvider())
                .headers(headers -> headers.frameOptions(frame -> frame.sameOrigin())) // needed for H2 console
                .addFilter(authenticationFilter)
                .addFilterBefore(jwtAuthorizationFilter, UsernamePasswordAuthenticationFilter.class);

        return http.build();
    }

    /**
     * Permissive CORS config for local development. Lock allowedOrigins down to
     * your actual front-end origin(s) before deploying anywhere near production.
     */
    @Bean
    public CorsConfigurationSource corsConfigurationSource() {
        CorsConfiguration configuration = new CorsConfiguration();
        configuration.setAllowedOriginPatterns(List.of("*"));
        configuration.setAllowedMethods(List.of("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"));
        configuration.setAllowedHeaders(List.of("*"));
        configuration.setAllowCredentials(true);

        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/**", configuration);
        return source;
    }
}
