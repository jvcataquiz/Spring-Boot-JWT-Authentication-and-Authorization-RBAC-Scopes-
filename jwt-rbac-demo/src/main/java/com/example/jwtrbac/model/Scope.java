package com.example.jwtrbac.model;

import jakarta.persistence.*;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

/**
 * A Scope is a fine-grained permission string (OAuth2 style), e.g. "profile:read",
 * "profile:write", "admin:manage". Scopes are attached to Roles (many-to-many),
 * so a Role such as ROLE_ADMIN can bundle up several scopes.
 *
 * Scopes end up in the JWT "scope" claim and are exposed to Spring Security as
 * authorities prefixed with "SCOPE_" (e.g. "SCOPE_profile:read"), which lets
 * controllers do fine-grained checks with @PreAuthorize("hasAuthority('SCOPE_profile:read')")
 * independently of the coarser role check.
 */
@Entity
@Table(name = "scopes")
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
public class Scope {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, unique = true, length = 60)
    private String name;

    public Scope(String name) {
        this.name = name;
    }
}
