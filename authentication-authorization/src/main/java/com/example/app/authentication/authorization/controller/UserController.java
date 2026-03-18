package com.example.app.authentication.authorization.controller;

import com.example.app.authentication.authorization.dtos.PageResponse;
import com.example.app.authentication.authorization.dtos.RegisterRequest;
import com.example.app.authentication.authorization.dtos.UserRegisterResponse;
import com.example.app.authentication.authorization.dtos.UserUpdateRequest;
import com.example.app.authentication.authorization.entity.Provider;
import com.example.app.authentication.authorization.entity.Role;
import com.example.app.authentication.authorization.service.UserService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.data.web.PageableDefault;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.servlet.support.ServletUriComponentsBuilder;

import java.net.URI;

@RestController
@RequestMapping("/api/v1/users")
@RequiredArgsConstructor
public class UserController {

    private final UserService userService;

    /**
     * Search and Filter Users with Pagination
     */
    @GetMapping
    @PreAuthorize("hasAuthority('READ_PRIVILEGE')")
    public ResponseEntity<PageResponse<UserRegisterResponse>> getAllUsers(
            @RequestParam(required = false) String email,
            @RequestParam(required = false) Role role,
            @RequestParam(required = false) Provider provider,
            @RequestParam(required = false) Boolean deleted,
            @PageableDefault(sort = "id", direction = Sort.Direction.DESC , size = 10) Pageable pageable
    ) {
        PageResponse<UserRegisterResponse> response = userService.getAllUsers(email, role, provider, deleted, pageable);

        // Professional touch: Adding metadata to headers
        HttpHeaders headers = new HttpHeaders();
        headers.add("X-Total-Count", String.valueOf(response.totalElements()));
        headers.add("X-Total-Pages", String.valueOf(response.totalPages()));

        return ResponseEntity.ok().headers(headers).body(response);
    }

    /**
     * Get single user details
     */
    @GetMapping("/{id}")
    @PreAuthorize("hasAuthority('READ_PRIVILEGE')")
    public ResponseEntity<UserRegisterResponse> getUserById(@PathVariable String id) {
        return ResponseEntity.ok(userService.getUserById(id));
    }

    /**
     * Register / Create a new user
     */
    @PostMapping
    @PreAuthorize("hasAuthority('WRITE_PRIVILEGE')")
    public ResponseEntity<UserRegisterResponse> createUser(@Valid @RequestBody RegisterRequest request) {
        UserRegisterResponse response = userService.createUser(request);

        // Build the URI for the newly created resource (best practice)
        URI location = ServletUriComponentsBuilder.fromCurrentRequest()
                .path("/{id}")
                .buildAndExpand(response.getId())
                .toUri();

        return ResponseEntity.created(location).header("X-Status", "User-Registered").body(response);
    }

    /**
     * Update user details
     */
    @PutMapping("/{id}")
    @PreAuthorize("hasRole('ADMIN') or #id == authentication.principal.id.toString()")
    public ResponseEntity<UserRegisterResponse> updateUser(
            @PathVariable String id,
            @Valid @RequestBody UserUpdateRequest request) {
        return ResponseEntity.ok(userService.updateUser(id, request));
    }

    /**
     * Soft-delete a user
     */
    @DeleteMapping("/{id}")
    @PreAuthorize("hasAuthority('DELETE_PRIVILEGE')")
    public ResponseEntity<Void> deleteUser(@PathVariable String id) {
        userService.deleteUser(id);
        return ResponseEntity.noContent()
                .header("X-Status", "User-Soft-Deleted")
                .build();
    }

    /**
     * Restore a soft-deleted user
     */
    @PatchMapping("/{id}/restore")
    @PreAuthorize("hasAuthority('DELETE_PRIVILEGE')")
    public ResponseEntity<Void> restoreUser(@PathVariable String id) {
        userService.restoreUser(id);
        return ResponseEntity.noContent()
                .header("X-Status", "User-Restored")
                .build();
    }
}