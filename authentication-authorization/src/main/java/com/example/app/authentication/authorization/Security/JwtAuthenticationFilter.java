package com.example.app.authentication.authorization.Security;

import com.example.app.authentication.authorization.exception.AuthException;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.http.HttpHeaders;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Service;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.servlet.HandlerExceptionResolver;

import java.io.IOException;

@Service
@Slf4j
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    private final JwtService jwtService;
    private final CookieService cookieService;
    private final RedisTemplate<String, String> redisTemplate;
    private final CustomUserDetailsService detailsService;
    private final HandlerExceptionResolver resolver;

    public JwtAuthenticationFilter(
            JwtService jwtService,
            CookieService cookieService,
            RedisTemplate<String, String> redisTemplate,
            CustomUserDetailsService detailsService,
            @Qualifier("handlerExceptionResolver") HandlerExceptionResolver resolver) {
        this.jwtService = jwtService;
        this.cookieService = cookieService;
        this.redisTemplate = redisTemplate;
        this.detailsService = detailsService;
        this.resolver = resolver;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {

        try {
            String jwt = cookieService.extractToken(request, "access_token");

            if (jwt == null) {
                filterChain.doFilter(request, response);
                return;
            }

            String username = jwtService.extractUsername(jwt);
            String jti = jwtService.extractJti(jwt);

            if (username != null && SecurityContextHolder.getContext().getAuthentication() == null) {

                // --- REDIS RESILIENCE LOGIC ---
                boolean isJtiActive = true;
                try {
                    String redisKey = "auth:jti:" + jti;
                    isJtiActive = Boolean.TRUE.equals(redisTemplate.hasKey(redisKey));
                } catch (Exception e) {
                    log.error("Redis is DOWN - Falling back to stateless JWT validation for user: {}", username);
                    // If Redis is down, we skip the JTI check and rely on the JWT signature + DB status
                }

                if (isJtiActive && jwtService.isTokenValid(jwt)) {
                    UserDetails userDetails = detailsService.loadUserByUsername(username);

                    if (userDetails.isEnabled() && userDetails.isAccountNonLocked()) {
                        UsernamePasswordAuthenticationToken authToken = new UsernamePasswordAuthenticationToken(
                                userDetails, null, userDetails.getAuthorities());
                        authToken.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));
                        SecurityContextHolder.getContext().setAuthentication(authToken);
                    }
                } else {
                    response.addHeader(HttpHeaders.SET_COOKIE, cookieService.deleteCookie("access_token").toString());
                    throw new AuthException("Session expired or logged out");
                }
            }
            filterChain.doFilter(request, response);

        } catch (Exception e) {
            resolver.resolveException(request, response, null, e);
        }
    }
}