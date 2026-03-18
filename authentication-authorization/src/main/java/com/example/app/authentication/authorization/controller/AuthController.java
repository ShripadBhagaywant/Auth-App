package com.example.app.authentication.authorization.controller;

import com.example.app.authentication.authorization.dtos.AuthRequest;
import com.example.app.authentication.authorization.dtos.RegisterRequest;
import com.example.app.authentication.authorization.dtos.UserLoginResponse;
import com.example.app.authentication.authorization.dtos.UserRegisterResponse;
import com.example.app.authentication.authorization.entity.User;
import com.example.app.authentication.authorization.service.AuthService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.modelmapper.ModelMapper;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.servlet.support.ServletUriComponentsBuilder;

import java.net.URI;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/auth")
@RequiredArgsConstructor
public class AuthController {

    private final AuthService authService;
    private final ModelMapper modelMapper;


    @GetMapping("/me")
    public ResponseEntity<UserRegisterResponse> getCurrentUser(@AuthenticationPrincipal User user) {
        return ResponseEntity.ok(modelMapper.map(user, UserRegisterResponse.class));
    }

    @GetMapping("/error")
    public ResponseEntity<Map<String, String>> loginError(@RequestParam(required = false) String message) {
        return ResponseEntity.badRequest().body(Map.of(
                "status", "Authentication Failed",
                "error", message != null ? message : "Unknown OAuth2 Error"
        ));
    }

    @PostMapping("/login")
    public ResponseEntity<UserLoginResponse> login(
            @Valid @RequestBody AuthRequest request,
            HttpServletResponse response) {

        UserLoginResponse authResponse = authService.login(request, response);

        return ResponseEntity.ok()
                .header("X-Status", "Authenticated")
                .body(authResponse);
    }

    @PostMapping("/refresh")
    public ResponseEntity<UserLoginResponse> refresh(
            HttpServletRequest request,
            HttpServletResponse response) {
        UserLoginResponse authResponse = authService.refreshToken(request, response);
        return ResponseEntity.ok()
                .header("X-Status", "Token-Refreshed")
                .body(authResponse);
    }

    @PostMapping("/logout")
    public ResponseEntity<Void> logout(
            HttpServletRequest request,
            HttpServletResponse response) {
        authService.logout(request, response);
        return ResponseEntity.noContent()
                .header("X-Status", "Logged-Out")
                .build();
    }



    @PostMapping("/register")
    public ResponseEntity<UserRegisterResponse> register(@Valid @RequestBody RegisterRequest request) {
        UserRegisterResponse response = authService.register(request);

        // 1. Manually build the Location URI pointing to the User Controller
        URI location = ServletUriComponentsBuilder.fromCurrentContextPath()
                .path("/api/v1/users/{id}") // Point to where the user data lives
                .buildAndExpand(response.getId())
                .toUri();

        // 2. Return with Created status, Location header, and Custom Header
        return ResponseEntity.created(location)
                .header("X-Status", "User-Registered")
                .body(response);
    }
}
