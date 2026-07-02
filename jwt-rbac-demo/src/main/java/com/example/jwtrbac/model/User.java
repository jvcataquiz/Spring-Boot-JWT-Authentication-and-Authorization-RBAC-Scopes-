package com.example.jwtrbac.model;

import com.example.jwtrbac.dto.SignupRequest;
import jakarta.persistence.*;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;

import java.util.Collection;
import java.util.HashSet;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * The application's user account. Implements Spring Security's UserDetails so
 * it can be used directly by AuthenticationManager / UserDetailsService without
 * an extra adapter class.
 */
@Entity
@Table(name = "users", uniqueConstraints = {
        @UniqueConstraint(columnNames = "username"),
        @UniqueConstraint(columnNames = "email")
})
@Getter
@Setter
@NoArgsConstructor
public class User implements UserDetails {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, length = 50)
    private String username;

    @Column(nullable = false, length = 100)
    private String email;

    /** BCrypt-hashed password. Never store or log plaintext passwords. */
    @Column(nullable = false)
    private String password;

    private boolean enabled = true;
    private boolean accountNonLocked = true;

    @ManyToMany(fetch = FetchType.EAGER)
    @JoinTable(
            name = "user_roles",
            joinColumns = @JoinColumn(name = "user_id"),
            inverseJoinColumns = @JoinColumn(name = "role_id")
    )
    private Set<Role> roles = new HashSet<>();

    public User(SignupRequest req) {
        this.username = req.getUsername();
        this.email = req.getEmail();
        this.password = req.getPassword(); // caller is expected to hash before setting, see UserService
    }

    /**
     * Builds the combined authority set for Spring Security:
     *  - "ROLE_ADMIN" style entries for every Role (used by hasRole()/hasAnyRole())
     *  - "SCOPE_profile:read" style entries for every Scope on those roles
     *    (used by hasAuthority()/hasAnyAuthority() for fine-grained checks)
     */
    @Override
    public Collection<? extends GrantedAuthority> getAuthorities() {
        Stream<SimpleGrantedAuthority> roleAuthorities = roles.stream()
                .map(role -> new SimpleGrantedAuthority(role.getName().name()));

        Stream<SimpleGrantedAuthority> scopeAuthorities = roles.stream()
                .flatMap(role -> role.getScopes().stream())
                .map(scope -> new SimpleGrantedAuthority("SCOPE_" + scope.getName()));

        return Stream.concat(roleAuthorities, scopeAuthorities).collect(Collectors.toSet());
    }

    @Override
    public boolean isAccountNonExpired() {
        return true;
    }

    @Override
    public boolean isAccountNonLocked() {
        return accountNonLocked;
    }

    @Override
    public boolean isCredentialsNonExpired() {
        return true;
    }

    @Override
    public boolean isEnabled() {
        return enabled;
    }
}
