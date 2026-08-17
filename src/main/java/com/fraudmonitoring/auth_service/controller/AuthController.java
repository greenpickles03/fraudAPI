package com.fraudmonitoring.auth_service.controller;

import com.fraudmonitoring.auth_service.dto.AuthResponse;
import com.fraudmonitoring.auth_service.dto.LoginRequest;
import com.fraudmonitoring.auth_service.dto.RegisterRequest;
import com.fraudmonitoring.auth_service.service.AuthService;
import jakarta.validation.Valid;
import org.springframework.web.bind.annotation.*;

import org.springframework.security.core.Authentication;

@RestController
@RequestMapping("/api/v1/auth")
public class AuthController {

    private final AuthService authService;

    public AuthController(AuthService authService) {
        this.authService = authService;
    }

    @PostMapping("/register")
    public AuthResponse register(@Valid @RequestBody RegisterRequest request){
        return authService.register(request);
    }

    @PostMapping("/login")
    public AuthResponse login(@Valid @RequestBody LoginRequest request){
        return authService.login(request);
    }

    @GetMapping("/me")
    public String me(Authentication authentication){
        return authentication.getName();

    }

}
