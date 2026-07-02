package com.example.jwtrbac.model;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.util.HashSet;
import java.util.Set;

/**
 * A Role groups a set of Scopes (permissions). Users are assigned Roles;
 * the effective set of authorities granted to a user is:
 *   ROLE_<name> for every Role, plus SCOPE_<name> for every Scope on those Roles.
 */
@Entity
@Table(name = "roles")
@Getter
@Setter
@NoArgsConstructor
public class Role {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Enumerated(EnumType.STRING)
    @Column(length = 20, unique = true, nullable = false)
    private ERole name;

    @ManyToMany(fetch = FetchType.EAGER)
    @JoinTable(
            name = "role_scopes",
            joinColumns = @JoinColumn(name = "role_id"),
            inverseJoinColumns = @JoinColumn(name = "scope_id")
    )
    private Set<Scope> scopes = new HashSet<>();

    public Role(ERole name) {
        this.name = name;
    }
}
