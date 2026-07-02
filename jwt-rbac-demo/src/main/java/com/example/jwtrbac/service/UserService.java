package com.example.jwtrbac.service;

import com.example.jwtrbac.dto.SignupRequest;
import com.example.jwtrbac.model.ERole;
import com.example.jwtrbac.model.Role;
import com.example.jwtrbac.model.User;
import com.example.jwtrbac.repository.RoleRepository;
import com.example.jwtrbac.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.HashSet;
import java.util.Set;

@Service
@RequiredArgsConstructor
public class UserService {

    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final PasswordEncoder passwordEncoder;

    /**
     * Registers a new user. Passwords are hashed with BCrypt before persistence -
     * plaintext passwords must never reach the database. Role assignment defaults
     * to ROLE_USER; see the caveat in SignupRequest about not trusting
     * self-selected elevated roles in a real deployment.
     */
    @Transactional
    public User registerUser(SignupRequest request) {
        if (userRepository.existsByUsername(request.getUsername())) {
            throw new IllegalArgumentException("Username is already taken");
        }
        if (userRepository.existsByEmail(request.getEmail())) {
            throw new IllegalArgumentException("Email is already in use");
        }

        User user = new User(request);
        user.setPassword(passwordEncoder.encode(request.getPassword()));
        user.setRoles(resolveRoles(request.getRoles()));

        return userRepository.save(user);
    }

    private Set<Role> resolveRoles(Set<String> requestedRoleNames) {
        Set<Role> roles = new HashSet<>();

        if (requestedRoleNames == null || requestedRoleNames.isEmpty()) {
            roles.add(roleRepository.findByName(ERole.ROLE_USER)
                    .orElseThrow(() -> new IllegalStateException("ROLE_USER not seeded")));
            return roles;
        }

        for (String roleName : requestedRoleNames) {
            ERole eRole;
            try {
                eRole = ERole.valueOf(roleName);
            } catch (IllegalArgumentException ex) {
                throw new IllegalArgumentException("Unknown role: " + roleName);
            }
            roles.add(roleRepository.findByName(eRole)
                    .orElseThrow(() -> new IllegalStateException(eRole + " not seeded")));
        }
        return roles;
    }
}
