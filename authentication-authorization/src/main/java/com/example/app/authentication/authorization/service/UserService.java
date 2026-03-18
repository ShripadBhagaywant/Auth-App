package com.example.app.authentication.authorization.service;

import com.example.app.authentication.authorization.dtos.PageResponse;
import com.example.app.authentication.authorization.dtos.RegisterRequest;
import com.example.app.authentication.authorization.dtos.UserRegisterResponse;
import com.example.app.authentication.authorization.dtos.UserUpdateRequest;
import com.example.app.authentication.authorization.entity.Provider;
import com.example.app.authentication.authorization.entity.Role;

import org.springframework.data.domain.Pageable;

public interface UserService {

    UserRegisterResponse createUser(RegisterRequest request);

    UserRegisterResponse getUserById(String id);

    UserRegisterResponse updateUser(String id , UserUpdateRequest request);

    void deleteUser(String id);

    void restoreUser(String id);

    PageResponse<UserRegisterResponse> getAllUsers (String email , Role role , Provider provider , Boolean deleted , Pageable pageable);
}
