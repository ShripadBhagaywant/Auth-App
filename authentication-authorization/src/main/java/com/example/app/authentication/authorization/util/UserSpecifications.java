package com.example.app.authentication.authorization.util;


import com.example.app.authentication.authorization.entity.Provider;
import com.example.app.authentication.authorization.entity.Role;
import com.example.app.authentication.authorization.entity.User;
import org.springframework.data.jpa.domain.Specification;

public class UserSpecifications {
    public static Specification<User> withFilters(String email, Role role, Provider provider, Boolean deleted) {
        return (root, query, cb) -> {
            var predicate = cb.conjunction();

            if (email != null && !email.isBlank()) {
                predicate = cb.and(predicate, cb.like(root.get("email"), "%" + email + "%"));
            }
            if (role != null) {
                predicate = cb.and(predicate, cb.equal(root.get("role"), role));
            }
            if (provider != null) {
                predicate = cb.and(predicate, cb.equal(root.get("provider"), provider));
            }
            if (deleted != null) {
                predicate = cb.and(predicate, cb.equal(root.get("deleted"), deleted));
            }

            return predicate;
        };
    }
}