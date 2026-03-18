package com.example.app.authentication.authorization.repository;

import com.example.app.authentication.authorization.entity.User;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.stereotype.Repository;

import java.util.Optional;
import java.util.UUID;

@Repository
public interface UserRepository extends JpaRepository<User, UUID> , JpaSpecificationExecutor<User> {

    // Used by UserDetailsService for login
    Optional<User> findByEmail(String email);

    // Check if email exists before registration
    boolean existsByEmail(String email);

    // Professional touch: Manually restore a soft-deleted user if needed
    @Modifying
    @Query("UPDATE User u SET u.deleted = false WHERE u.email = :email")
    void restoreByEmail(String email);
}