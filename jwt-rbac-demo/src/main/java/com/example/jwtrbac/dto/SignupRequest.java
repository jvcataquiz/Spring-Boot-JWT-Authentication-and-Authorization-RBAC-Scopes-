package com.example.jwtrbac.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.Getter;
import lombok.Setter;

import java.util.Set;

@Getter
@Setter
public class SignupRequest {

    @NotBlank
    @Size(min = 3, max = 50)
    private String username;

    @NotBlank
    @Email
    private String email;

    @NotBlank
    @Size(min = 8, max = 100)
    private String password;

    /**
     * Optional set of role names requested at signup, e.g. ["ROLE_USER"].
     * If omitted, ROLE_USER is assigned by default. In a real system, elevated
     * roles (ROLE_ADMIN, ROLE_MANAGER) should only ever be granted by an
     * existing admin through a protected endpoint, never self-selected here -
     * this field exists only to make the demo easy to exercise.
     */
    private Set<String> roles;
}
