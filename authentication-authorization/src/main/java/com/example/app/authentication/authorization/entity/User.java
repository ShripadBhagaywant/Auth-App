package com.example.app.authentication.authorization.entity;


import jakarta.persistence.*;
import lombok.*;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.UUID;

@Entity
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
@Table(name = "users", indexes = {
        @Index(name = "idx_user_role", columnList = "role"),
        @Index(name = "idx_user_deleted", columnList = "deleted"),
        @Index(name = "idx_auth_provider", columnList = "provider")
})
public class User extends BaseEntity implements UserDetails {
    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "user_email", unique = true, nullable = false, length = 300)
    private String email;

    @Column(name = "user_name", length = 500)
    private String name;


    @Column(name = "user_password", nullable = false)
    private String password;

    @Builder.Default
    @Enumerated(EnumType.STRING)
    private Role role = Role.USER;

    @Builder.Default
    @Enumerated(EnumType.STRING)
    private Provider provider = Provider.LOCAL;

    @Builder.Default
    private boolean enabled = true;

    @Builder.Default
    @Column(name = "account_locked")
    private boolean accountLocked = false;

    @Builder.Default
    @Column(name = "failed_attempts")
    private int failedAttempts = 0;

    @Builder.Default
    private boolean deleted = false;

    @OneToMany(mappedBy = "user", cascade = CascadeType.ALL, orphanRemoval = true, fetch = FetchType.LAZY)
    private List<RefreshToken> refreshTokens;

    @Column(name = "lock_time")
    private LocalDateTime lockTime;

    // Security Checks :
    @Override
    public Collection<? extends GrantedAuthority> getAuthorities() {

        List<SimpleGrantedAuthority> authorities = new ArrayList<>();

        authorities.add(new SimpleGrantedAuthority("ROLE_" + role.name()));

        authorities.add(new SimpleGrantedAuthority("READ_PRIVILEGE"));

        if (this.role == Role.ADMIN) {
            authorities.add(new SimpleGrantedAuthority("WRITE_PRIVILEGE"));
            authorities.add(new SimpleGrantedAuthority("DELETE_PRIVILEGE"));
        } else if (this.role == Role.USER) {
            authorities.add(new SimpleGrantedAuthority("WRITE_PRIVILEGE"));
        }

        return authorities;
    }

    @Override
    public String getUsername() {
        return email;
    }

    @Override
    public boolean isAccountNonExpired() {
        return true;
    }

    @Override
    public boolean isAccountNonLocked() {
       return !accountLocked;
    }

    @Override
    public boolean isCredentialsNonExpired() {
        return true;
    }

    @Override
    public boolean isEnabled() {
        return enabled && !deleted;
    }

    public boolean isLockExpired() {
        return accountLocked && lockTime != null
                && lockTime.plusMinutes(15).isBefore(LocalDateTime.now());
    }
}
