package com.example.app.authentication.authorization.Security;


import com.example.app.authentication.authorization.entity.Provider;
import com.example.app.authentication.authorization.entity.Role;
import com.example.app.authentication.authorization.entity.User;
import com.example.app.authentication.authorization.repository.UserRepository;
import com.example.app.authentication.authorization.service.impl.AuthServiceImpl;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.security.web.authentication.SimpleUrlAuthenticationSuccessHandler;
import org.springframework.stereotype.Component;
import org.springframework.web.util.UriComponentsBuilder;

import java.io.IOException;
import java.util.UUID;

@Component
@RequiredArgsConstructor
public class OAuth2LoginSuccessHandler extends SimpleUrlAuthenticationSuccessHandler {

    private final JwtService jwtService;
    private final CookieService cookieService;
    private final UserRepository userRepository;
    private final RedisTemplate<String, String> redisTemplate;
    private final AuthServiceImpl authService;


    @Override
    public void onAuthenticationSuccess(HttpServletRequest request, HttpServletResponse response,
                                        Authentication authentication) throws IOException, ServletException {

        OAuth2User oAuth2User = (OAuth2User) authentication.getPrincipal();
        String email = oAuth2User.getAttribute("email");
        String name = oAuth2User.getAttribute("name");

        // Sync user logic
        User user = userRepository.findByEmail(email)
                .orElseGet(() -> userRepository.save(User.builder()
                        .email(email)
                        .name(name)
                        .role(Role.USER)
                        .provider(Provider.GOOGLE)
                                .password("OAUTH2_USER_" + UUID.randomUUID())
                        .enabled(true)
                        .accountLocked(false)
                        .failedAttempts(0)
                        .build()));

        // Set JWT Cookies
        authService.generateAuthResponse(user, response);

        String targetUrl = UriComponentsBuilder.fromUriString("/api/v1/auth/me")
                .queryParam("msg", "Login Successful")
                .encode()
                .build().toUriString();

        // Redirect to our internal profile endpoint
        getRedirectStrategy().sendRedirect(request, response,targetUrl);
    }
}
