package com.example.app.authentication.authorization.dtos;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.UUID;

@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class UserRegisterResponse {

    private UUID id;
    private String name;
    private String email;
    private String role;
    private boolean enabled;

}
