package com.example.app.authentication.authorization.Security;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.ResponseCookie;
import org.springframework.stereotype.Service;

import java.util.Arrays;

@Service
public class CookieService {

    @Value("${security.jwt.cookie-secure}") private boolean secure;
    @Value("${security.jwt.cookie-domain}") private String domain;
    @Value("${security.jwt.cookie-same-site}") private String sameSite;
    @Value("${security.jwt.cookie-http-only}") private boolean httpOnly;

    public ResponseCookie createCookie(String name, String value, long maxAge) {
        return ResponseCookie.from(name, value)
                .httpOnly(httpOnly)
                .secure(secure)
                .path("/")
                .maxAge(maxAge)
                .sameSite(sameSite)
                .domain(domain)
                .build();
    }

    public String extractToken(HttpServletRequest request, String name) {
        if (request.getCookies() == null) return null;
        return Arrays.stream(request.getCookies())
                .filter(c -> name.equals(c.getName()))
                .map(Cookie::getValue)
                .findFirst()
                .orElse(null);
    }

    public ResponseCookie deleteCookie(String name) {
        return ResponseCookie.from(name, "")
                .httpOnly(httpOnly)
                .secure(secure)
                .path("/")
                .maxAge(0)
                .sameSite(sameSite)
                .domain(domain)
                .build();
    }
}
