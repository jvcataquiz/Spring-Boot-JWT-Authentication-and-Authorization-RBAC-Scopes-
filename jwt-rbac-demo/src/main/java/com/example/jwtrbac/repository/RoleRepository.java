package com.example.jwtrbac.repository;

import com.example.jwtrbac.model.ERole;
import com.example.jwtrbac.model.Role;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

public interface RoleRepository extends JpaRepository<Role, Long> {
    Optional<Role> findByName(ERole name);
}
