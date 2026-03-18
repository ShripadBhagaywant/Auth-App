package com.example.app.authentication.authorization.service.impl;

import com.example.app.authentication.authorization.Security.CookieService;
import com.example.app.authentication.authorization.Security.JwtService;
import com.example.app.authentication.authorization.dtos.AuthRequest;
import com.example.app.authentication.authorization.dtos.RegisterRequest;
import com.example.app.authentication.authorization.dtos.UserLoginResponse;
import com.example.app.authentication.authorization.dtos.UserRegisterResponse;
import com.example.app.authentication.authorization.entity.Provider;
import com.example.app.authentication.authorization.entity.RefreshToken;
import com.example.app.authentication.authorization.entity.User;
import com.example.app.authentication.authorization.exception.AccountLockException;
import com.example.app.authentication.authorization.exception.AuthException;
import com.example.app.authentication.authorization.repository.RefreshTokenRepository;
import com.example.app.authentication.authorization.repository.UserRepository;
import com.example.app.authentication.authorization.service.AuthService;
import com.example.app.authentication.authorization.service.UserService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.modelmapper.ModelMapper;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.util.UUID;

@Service
@RequiredArgsConstructor
@Slf4j
public class AuthServiceImpl implements AuthService {

    @Value("${security.jwt.access-ttl-seconds}")
    private long accessTokenExpiration;

    @Value("${security.jwt.refresh-ttl-seconds}")
    private long refreshTokenExpiration;

    private final UserRepository userRepository;
    private final RefreshTokenRepository refreshTokenRepository;
    private final JwtService jwtService;
    private final CookieService cookieService;
    private final RedisTemplate<String, String> redisTemplate;
    private final PasswordEncoder passwordEncoder;
    private final ModelMapper modelMapper;
    private final UserService userService;


    @Override
    public UserRegisterResponse register(RegisterRequest request) {
        return userService.createUser(request);
    }

    @Override
    @Transactional
    public UserLoginResponse login(AuthRequest request, HttpServletResponse response) {
        User user = userRepository.findByEmail(request.email())
                .filter(u -> !u.isDeleted())
                .orElseThrow(() -> new AuthException("Invalid credentials"));

        // Professional Check: Prevent password login for Google accounts
        if (user.getProvider() != Provider.LOCAL) {
            throw new AuthException("Please login using " + user.getProvider());
        }

        unlockIfEligible(user);

        handleAccountLocking(user, request.password());
        return generateAuthResponse(user, response);
    }

    @Override
    @Transactional
    public UserLoginResponse generateAuthResponse(User user, HttpServletResponse response) {
        String jti = UUID.randomUUID().toString();
        String refreshTokenStr = UUID.randomUUID().toString();
        String accessToken = jwtService.generateToken(user, jti);

        // 1. Save Refresh Token to DB
        saveRefreshToken(user, refreshTokenStr, jti);

        // 2. Save JTI to Redis (Critical for JwtAuthenticationFilter)
        try {
            redisTemplate.opsForValue().set(
                    "auth:jti:" + jti,
                    user.getId().toString(),
                    Duration.ofSeconds(accessTokenExpiration)
            );
        } catch (Exception e) {
            log.error("Redis unreachable. Falling back to stateless mode for JTI: {}", jti);
        }

        // 3. Set Secure Cookies
        setAuthCookies(response, accessToken, refreshTokenStr);

        log.info("Session created for user: {} | Provider: {} | JTI: {}",
                user.getEmail(), user.getProvider(), jti);

        return UserLoginResponse.builder()
                .accessToken(accessToken)
                .refreshToken(refreshTokenStr)
                .user(modelMapper.map(user, UserRegisterResponse.class))
                .build();
    }

    @Override
    @Transactional
    public UserLoginResponse refreshToken(HttpServletRequest request, HttpServletResponse response) {
        String oldRefreshTokenStr = cookieService.extractToken(request, "refresh_token");
        if (oldRefreshTokenStr == null) {
            throw new AuthException("Refresh token missing");
        }

        // 1. Validate Token in DB
        RefreshToken refreshToken = refreshTokenRepository.findByToken(oldRefreshTokenStr)
                .orElseThrow(() -> new AuthException("Invalid Refresh Token"));

        // 2. Validate Expiry, Revocation, and User Status
        if (refreshToken.getExpiryDate().isBefore(Instant.now()) || refreshToken.isRevoked()) {
            refreshTokenRepository.delete(refreshToken);
            throw new AuthException("Refresh token expired or revoked");
        }

        User user = refreshToken.getUser();

        if (user.isDeleted()) {
            refreshTokenRepository.delete(refreshToken);
            throw new AuthException("Account deactivated");
        }

        // 3. Rotate JTI and Tokens
        String oldJti = refreshToken.getJti();
        String newJti = UUID.randomUUID().toString();
        String newRefreshTokenStr = UUID.randomUUID().toString();
        String newAccessToken = jwtService.generateToken(user, newJti);

        // 4. Update Persistence
        try{
            redisTemplate.delete("auth:jti:" + oldJti); // Kill the old session
        }catch (Exception e)
        {
            log.warn("Redis DOWN: Could not delete old JTI {}. Token will remain valid until expiry.", oldJti);
        }

        refreshToken.setRevoked(true);
        refreshToken.setReplacedByToken(newRefreshTokenStr);
        refreshTokenRepository.save(refreshToken);

        saveRefreshToken(user,newRefreshTokenStr,newJti);

        try {
            redisTemplate.opsForValue().set(
                    "auth:jti:" + newJti,
                    user.getId().toString(),
                    Duration.ofSeconds(accessTokenExpiration)
            );
        } catch (Exception e) {
            log.error("Redis DOWN: New JTI {} not cached. System running in stateless fallback.", newJti);
        }

        // 5. Update Cookies
        setAuthCookies(response, newAccessToken, newRefreshTokenStr);

        return UserLoginResponse.builder()
                .accessToken(newAccessToken)
                .refreshToken(newRefreshTokenStr)
                .user(modelMapper.map(user, UserRegisterResponse.class))
                .build();
    }

    @Override
    @Transactional
    public void logout(HttpServletRequest request, HttpServletResponse response) {
        String jwt = cookieService.extractToken(request, "access_token");
        if (jwt != null) {
            try {
                String jti = jwtService.extractJti(jwt);
                String email = jwtService.extractUsername(jwt);

                try {
                    redisTemplate.delete("auth:jti:" + jti);
                } catch (Exception e) {
                    log.error("Could not delete JTI from Redis on logout. Error: {}", e.getMessage());
                }

                userRepository.findByEmail(email).ifPresent(user -> {
                    refreshTokenRepository.revokeAllUserTokens(user);
                });

                log.info("Logged out user: {}", email);
            } catch (Exception e) {
                log.error("Logout error: {}", e.getMessage());
            }
        }

        // Clear Cookies
        response.addHeader(HttpHeaders.SET_COOKIE, cookieService.deleteCookie("access_token").toString());
        response.addHeader(HttpHeaders.SET_COOKIE, cookieService.deleteCookie("refresh_token").toString());
    }





    // Helper Methods.


    private void saveRefreshToken(User user, String token, String jti) {
        RefreshToken rt = RefreshToken.builder()
                .user(user)
                .token(token)
                .jti(jti)
                .expiryDate(Instant.now().plus(Duration.ofSeconds(refreshTokenExpiration)))
                .revoked(false)
                .build();

        refreshTokenRepository.saveAndFlush(rt);
    }

    private void handleAccountLocking(User user, String rawPassword) {
        if (!user.isAccountNonLocked()) {
            throw new AccountLockException("Account is currently locked.");
        }

        if (!passwordEncoder.matches(rawPassword, user.getPassword())) {
            int attempts = user.getFailedAttempts() + 1;
            user.setFailedAttempts(attempts);

            if (attempts >= 5) {
                user.setAccountLocked(true);
                user.setLockTime(LocalDateTime.now());
            }
            userRepository.saveAndFlush(user);
            throw new AuthException("Invalid credentials");
        }

        // Reset attempts on successful password match
        user.setFailedAttempts(0);
        user.setLockTime(null);
        userRepository.saveAndFlush(user);
    }

    private void setAuthCookies(HttpServletResponse response, String access, String refresh) {
        ResponseCookie accessCookie = cookieService.createCookie("access_token", access, accessTokenExpiration);
        ResponseCookie refreshCookie = cookieService.createCookie("refresh_token", refresh, refreshTokenExpiration);

        response.addHeader(HttpHeaders.SET_COOKIE, accessCookie.toString());
        response.addHeader(HttpHeaders.SET_COOKIE, refreshCookie.toString());
    }

    private void unlockIfEligible(User user) {
        if (user.isLockExpired()) {
            user.setAccountLocked(false);
            user.setLockTime(null);
            user.setFailedAttempts(0);
            userRepository.saveAndFlush(user);
            log.info("Account auto-unlocked for: {}", user.getEmail());
        }
    }
}