package com.example.jwtrbac.controller;

import com.example.jwtrbac.dto.MessageResponse;
import com.example.jwtrbac.dto.UserResponse;
import com.example.jwtrbac.model.User;
import com.example.jwtrbac.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

/**
 * Demonstrates the three layers of authorization available once a request
 * carries a valid JWT:
 *
 *  1. Plain authentication          -> just needs SecurityContext to be populated
 *  2. RBAC (role-based)             -> @PreAuthorize("hasRole('...')") or URL rules in SecurityConfig
 *  3. Scope-based (fine-grained)    -> @PreAuthorize("hasAuthority('SCOPE_...')")
 *
 * Roles answer "what kind of user is this" (coarse); scopes answer "what is
 * this specific token allowed to do" (fine-grained, closer to OAuth2). Real
 * systems typically combine both, e.g. requiring ROLE_MANAGER *and*
 * SCOPE_reports:read for a sensitive report endpoint.
 */
@RestController
@RequestMapping("/api")
@RequiredArgsConstructor
public class ResourceController {

    private final UserRepository userRepository;

    // ---- 1. Authenticated only, no role/scope requirement ----
    @GetMapping("/whoami")
    public UserResponse whoAmI(Authentication authentication) {
        User user = userRepository.findByUsername(authentication.getName())
                .orElseThrow(() -> new IllegalStateException("Authenticated user vanished from DB"));
        return new UserResponse(user);
    }

    // ---- 2. Scope-based (fine-grained) ----
    @GetMapping("/user/profile")
    @PreAuthorize("hasAuthority('SCOPE_profile:read')")
    public UserResponse readProfile(Authentication authentication) {
        return whoAmI(authentication);
    }

    @PutMapping("/user/profile")
    @PreAuthorize("hasAuthority('SCOPE_profile:write')")
    public MessageResponse writeProfile(Authentication authentication) {
        // In a real app: apply the update from @RequestBody here.
        return new MessageResponse("Profile updated for " + authentication.getName());
    }

    // ---- 3. RBAC (role-based), enforced again here at the method level for
    //         defense in depth even though SecurityConfig already restricts
    //         the /api/manager/** and /api/admin/** URL patterns by role ----
    @GetMapping("/manager/reports")
    @PreAuthorize("hasAnyRole('MANAGER', 'ADMIN') and hasAuthority('SCOPE_reports:read')")
    public MessageResponse managerReports(Authentication authentication) {
        return new MessageResponse("Confidential report data for " + authentication.getName());
    }

    @GetMapping("/admin/dashboard")
    @PreAuthorize("hasRole('ADMIN')")
    public MessageResponse adminDashboard(Authentication authentication) {
        return new MessageResponse("Welcome to the admin dashboard, " + authentication.getName());
    }

    @PostMapping("/admin/users/{username}/disable")
    @PreAuthorize("hasRole('ADMIN') and hasAuthority('SCOPE_admin:manage')")
    public MessageResponse disableUser(@PathVariable String username) {
        User user = userRepository.findByUsername(username)
                .orElseThrow(() -> new IllegalArgumentException("No such user: " + username));
        user.setEnabled(false);
        userRepository.save(user);
        return new MessageResponse("User " + username + " disabled");
    }
}
