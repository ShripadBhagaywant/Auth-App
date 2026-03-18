package com.example.app.authentication.authorization.service.impl;

import com.example.app.authentication.authorization.dtos.PageResponse;
import com.example.app.authentication.authorization.dtos.RegisterRequest;
import com.example.app.authentication.authorization.dtos.UserRegisterResponse;
import com.example.app.authentication.authorization.dtos.UserUpdateRequest;
import com.example.app.authentication.authorization.entity.Provider;
import com.example.app.authentication.authorization.entity.Role;
import com.example.app.authentication.authorization.entity.User;
import com.example.app.authentication.authorization.exception.*;
import com.example.app.authentication.authorization.repository.UserRepository;
import com.example.app.authentication.authorization.service.UserService;
import com.example.app.authentication.authorization.util.UUIDHelper;
import com.example.app.authentication.authorization.util.UserSpecifications;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.modelmapper.ModelMapper;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.data.domain.Pageable;
import java.util.UUID;

@Service
@RequiredArgsConstructor
@Slf4j
@Transactional(readOnly = true)
public class UserServiceImpl implements UserService {

    private final UserRepository userRepository;
    private final ModelMapper modelMapper;
    private final PasswordEncoder passwordEncoder;

    @Override
    @Transactional
    public UserRegisterResponse createUser(RegisterRequest request) {
        log.info("Attempting to register user with email: {}", request.email());

        // 1. Password Confirmation Check
        if (!request.password().equals(request.confirmPassword())) {
            log.warn("Registration failed: Passwords do not match for email {}", request.email());
            throw new ConfirmPasswordException("Passwords do not match");
        }

        // 2. Email Existence and Soft-Delete Check
        userRepository.findByEmail(request.email()).ifPresent(user -> {
            if (user.isDeleted()) {
                log.warn("Registration failed: Deactivated account found for email {}", request.email());
                throw new DuplicateResourceException("Account deactivated. Contact support to restore.");
            } if (user.getProvider() != Provider.LOCAL) {
                throw new DuplicateResourceException("This email is registered via " + user.getProvider() + ". Please use Social Login.");
            }
            log.warn("Registration failed: Email {} already exists", request.email());
            throw new DuplicateResourceException("Email is already in use.");
        });

        
        User newUser = User.builder()
                .name(request.name())
                .email(request.email())
                .password(passwordEncoder.encode(request.password()))
                .role(Role.USER)
                // TODO: Handling and add email notify and change enabled false .provider(request.provider() != null ? request.provider() : Provider.LOCAL)
                .provider(Provider.LOCAL)
                .enabled(true)
                .build();

        User savedUser = userRepository.save(newUser);
        log.info("Successfully registered user: ID={}, Provider={}",
                savedUser.getId(), savedUser.getProvider());

        return modelMapper.map(savedUser, UserRegisterResponse.class);
    }

    @Override
    public UserRegisterResponse getUserById(String id) {
        log.debug("Fetching user by ID: {}", id);
        UUID uuid = UUIDHelper.parseUUID(id);

        User user = userRepository.findById(uuid)
                .orElseThrow(() -> new ResourceNotFoundException("User not found with ID: " + id));

        if (user.isDeleted() && !getCurrentUserIsAdmin()) {
            throw new ResourceNotFoundException("User not found or account is deactivated.");
        }

        return modelMapper.map(user, UserRegisterResponse.class);
    }

    @Override
    @Transactional
    public UserRegisterResponse updateUser(String id, UserUpdateRequest request) {
        UUID uuid = UUIDHelper.parseUUID(id);


        User user = userRepository.findById(uuid)
                .orElseThrow(() -> new ResourceNotFoundException("User not found with : " + id));

        String currentUserId = getCurrentUserId();
        boolean isAdmin = getCurrentUserIsAdmin();
        boolean isOwner = user.getId().toString().equals(currentUserId);

        if (!isOwner && !isAdmin) {
            throw new AccessDeniedException("You do not have permission to update this profile.");
        }

        // 2. Prevent updates to deleted users (unless restoring)
        if (user.isDeleted() && !isAdmin) {
            throw new AccessDeniedException("Cannot update a deactivated account.");
        }

        if (request.name() != null) user.setName(request.name());

        if (request.email() != null && !request.email().equalsIgnoreCase(user.getEmail())) {
            if (userRepository.existsByEmail(request.email())) {
                throw new DuplicateResourceException("Email already taken");
            }
            user.setEmail(request.email());
        }

        boolean isAttemptingAdminChange = (request.enabled() != null || request.accountLocked() != null);

        if (isAttemptingAdminChange) {
            if (!isAdmin) {
                throw new AccessDeniedException("Only admins can modify account status/lock fields.");
            }
            applyAdminFields(user, request);
        }

        return modelMapper.map(userRepository.save(user), UserRegisterResponse.class);
    }

    @Override
    @Transactional
    public void deleteUser(String id) {
        log.info("Soft-deleting user ID: {}", id);
        UUID uuid = UUIDHelper.parseUUID(id);
        User user = userRepository.findById(uuid)
                .orElseThrow(() -> new ResourceNotFoundException("User not found with ID: " + id));
        user.setDeleted(true);
        userRepository.save(user);
        log.info("User ID {} marked as deleted", id);
    }

    @Override
    @Transactional
    public void restoreUser(String id) {
        log.info("Restoring user ID: {}", id);
        UUID uuid = UUIDHelper.parseUUID(id);
        User user = userRepository.findById(uuid)
                .orElseThrow(() -> new ResourceNotFoundException("User not found with ID: " + id));
        user.setDeleted(false);
        userRepository.save(user);
        log.info("User ID {} restored", id);
    }


    @Override
    public PageResponse<UserRegisterResponse> getAllUsers(
            String email, Role role, Provider provider,
            Boolean deleted, Pageable pageable) {

        log.debug("Fetching users with filters - Email: {}, Role: {}, Provider: {}, Page: {}",
                email, role, provider, pageable.getPageNumber());

        // 1. Limit max page size to 100 for API stability
        int pageSize = Math.min(pageable.getPageSize(), 100);
        PageRequest finalPageable = PageRequest.of(
                pageable.getPageNumber(),
                pageSize,
                pageable.getSort()
        );

        // 2. Combine Specifications dynamically
        // Note: If 'deleted' is null, we can default to showing only active users
        Specification<User> spec = Specification.where(UserSpecifications.withFilters(email, role, provider, deleted));

        // 3. Fetch page of Entities
        Page<User> userPage = userRepository.findAll(spec, finalPageable);

        log.info("Retrieved {} users from database for page {}",
                userPage.getNumberOfElements(), userPage.getNumber());

        // 4. Map Entities to DTOs using ModelMapper
        Page<UserRegisterResponse> dtoPage = userPage.map(user ->
                modelMapper.map(user, UserRegisterResponse.class));

        // 5. Wrap in your custom PageResponse record
        return PageResponse.of(dtoPage);
    }



    // --- Helper Methods for Security Context ---


    private void applyAdminFields(User user, UserUpdateRequest request) {
        if (request.enabled() != null) user.setEnabled(request.enabled());
        if (request.accountLocked() != null) {
            user.setAccountLocked(request.accountLocked());
            if (Boolean.FALSE.equals(request.accountLocked())) {
                user.setLockTime(null);
                user.setFailedAttempts(0);
            }
        }
    }

    private String getCurrentUserId() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || !auth.isAuthenticated()) return null;

        Object principal = auth.getPrincipal();

        // Check if the principal is an instance of your User entity
        if (principal instanceof User userPrincipal) {
            return userPrincipal.getId().toString();
        }
        return null;
    }

    private boolean getCurrentUserIsAdmin() {

        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || !auth.isAuthenticated()) return false;

        return auth.getAuthorities().stream()
                .anyMatch(a -> a.getAuthority().equals("ROLE_ADMIN"));
    }
}