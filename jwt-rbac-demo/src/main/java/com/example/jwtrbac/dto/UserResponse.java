package com.example.jwtrbac.dto;

import com.example.jwtrbac.model.User;
import lombok.Getter;

import java.util.Set;
import java.util.stream.Collectors;

@Getter
public class UserResponse {
    private final Long id;
    private final String username;
    private final String email;
    private final Set<String> roles;
    private final Set<String> scopes;

    public UserResponse(User user) {
        this.id = user.getId();
        this.username = user.getUsername();
        this.email = user.getEmail();
        this.roles = user.getRoles().stream()
                .map(r -> r.getName().name())
                .collect(Collectors.toSet());
        this.scopes = user.getRoles().stream()
                .flatMap(r -> r.getScopes().stream())
                .map(com.example.jwtrbac.model.Scope::getName)
                .collect(Collectors.toSet());
    }
}
