package com.example.jwtrbac.model;

/**
 * Defines the fixed set of roles available in the system (RBAC).
 * Spring Security expects role names to be usable as "ROLE_x" authorities;
 * the "ROLE_" prefix is added automatically wherever roles are converted
 * into GrantedAuthority objects (see User#getAuthorities()).
 */
public enum ERole {
    ROLE_USER,
    ROLE_MANAGER,
    ROLE_ADMIN
}
