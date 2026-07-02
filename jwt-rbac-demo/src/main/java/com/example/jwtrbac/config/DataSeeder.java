package com.example.jwtrbac.config;

import com.example.jwtrbac.model.ERole;
import com.example.jwtrbac.model.Role;
import com.example.jwtrbac.model.Scope;
import com.example.jwtrbac.model.User;
import com.example.jwtrbac.repository.RoleRepository;
import com.example.jwtrbac.repository.ScopeRepository;
import com.example.jwtrbac.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.CommandLineRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

import java.util.HashSet;
import java.util.Set;

/**
 * Populates the in-memory H2 database on startup with:
 *  - a set of Scopes (fine-grained permissions)
 *  - the three Roles (RBAC), each bundling a subset of scopes
 *  - three demo users, one per role, so the API can be exercised immediately
 *
 * This runs only because H2 is in-memory (data is lost on restart). Swap
 * this for a proper Flyway/Liquibase migration when using a real database.
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class DataSeeder implements CommandLineRunner {

    private final RoleRepository roleRepository;
    private final ScopeRepository scopeRepository;
    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    @Override
    public void run(String... args) {
        Scope profileRead = scope("profile:read");
        Scope profileWrite = scope("profile:write");
        Scope reportsRead = scope("reports:read");
        Scope adminManage = scope("admin:manage");

        Role roleUser = role(ERole.ROLE_USER, Set.of(profileRead, profileWrite));
        Role roleManager = role(ERole.ROLE_MANAGER, Set.of(profileRead, profileWrite, reportsRead));
        Role roleAdmin = role(ERole.ROLE_ADMIN, Set.of(profileRead, profileWrite, reportsRead, adminManage));

        demoUser("alice", "alice@example.com", "Password123!", Set.of(roleUser));
        demoUser("mia_manager", "mia@example.com", "Password123!", Set.of(roleManager));
        demoUser("admin", "admin@example.com", "Password123!", Set.of(roleAdmin));

        log.info("Demo accounts ready -> alice/Password123! (USER), mia_manager/Password123! (MANAGER), admin/Password123! (ADMIN)");
    }

    private Scope scope(String name) {
        return scopeRepository.findByName(name).orElseGet(() -> scopeRepository.save(new Scope(name)));
    }

    private Role role(ERole name, Set<Scope> scopes) {
        return roleRepository.findByName(name).orElseGet(() -> {
            Role r = new Role(name);
            r.setScopes(new HashSet<>(scopes));
            return roleRepository.save(r);
        });
    }

    private void demoUser(String username, String email, String rawPassword, Set<Role> roles) {
        if (userRepository.existsByUsername(username)) {
            return;
        }
        User user = new User();
        user.setUsername(username);
        user.setEmail(email);
        user.setPassword(passwordEncoder.encode(rawPassword));
        user.setRoles(new HashSet<>(roles));
        userRepository.save(user);
    }
}
