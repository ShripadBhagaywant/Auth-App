package com.example.app.authentication.authorization.dtos;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.Size;

public record UserUpdateRequest(

        @Size(min = 2, max = 100, message = "Name must be between 2 and 100 characters")
        String name,

        @Email(message = "Please provide a valid email address")
        @Size(max = 50, message = "Email must not exceed 50 characters")
        String email,

        Boolean enabled,
        Boolean accountLocked
) {
}
