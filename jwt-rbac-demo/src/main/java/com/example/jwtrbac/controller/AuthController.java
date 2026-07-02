package com.example.jwtrbac.controller;

import com.example.jwtrbac.dto.MessageResponse;
import com.example.jwtrbac.dto.SignupRequest;
import com.example.jwtrbac.dto.UserResponse;
import com.example.jwtrbac.model.User;
import com.example.jwtrbac.service.UserService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

/**
 * Public authentication-adjacent endpoints. Note that /api/auth/login is NOT
 * defined here - it is handled entirely by JwtAuthenticationFilter, which is
 * registered directly against that URL in SecurityConfig. Only signup (which
 * needs request validation and DB writes) lives in a controller.
 */
@RestController
@RequestMapping("/api/auth")
@RequiredArgsConstructor
public class AuthController {

    private final UserService userService;

    @PostMapping("/signup")
    public ResponseEntity<?> signup(@Valid @RequestBody SignupRequest request) {
        try {
            User user = userService.registerUser(request);
            return ResponseEntity.status(HttpStatus.CREATED).body(new UserResponse(user));
        } catch (IllegalArgumentException ex) {
            return ResponseEntity.badRequest().body(new MessageResponse(ex.getMessage()));
        }
    }
}
