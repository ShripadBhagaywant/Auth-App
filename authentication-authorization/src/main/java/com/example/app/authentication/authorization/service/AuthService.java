package com.example.app.authentication.authorization.service;

import com.example.app.authentication.authorization.dtos.AuthRequest;
import com.example.app.authentication.authorization.dtos.RegisterRequest;
import com.example.app.authentication.authorization.dtos.UserLoginResponse;
import com.example.app.authentication.authorization.dtos.UserRegisterResponse;
import com.example.app.authentication.authorization.entity.User;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

public interface AuthService {

    UserRegisterResponse register(RegisterRequest request);
    UserLoginResponse login(AuthRequest request, HttpServletResponse response);
    void logout(HttpServletRequest request, HttpServletResponse response);
    UserLoginResponse refreshToken(HttpServletRequest request, HttpServletResponse response);
    UserLoginResponse generateAuthResponse(User user, HttpServletResponse response);
}
