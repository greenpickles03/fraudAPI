package com.fraudmonitoring.auth_service.service;

import com.fraudmonitoring.auth_service.dto.AuthResponse;
import com.fraudmonitoring.auth_service.dto.LoginRequest;
import com.fraudmonitoring.auth_service.dto.RegisterRequest;
import com.fraudmonitoring.auth_service.entity.Role;
import com.fraudmonitoring.auth_service.entity.User;
import com.fraudmonitoring.auth_service.entity.UserStatus;
import com.fraudmonitoring.auth_service.repository.UserRepository;
import com.fraudmonitoring.auth_service.security.JwtService;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

@Service
public class AuthService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuthenticationManager authenticationManager;
    private final JwtService jwtService;

    public AuthService(UserRepository userRepository, PasswordEncoder passwordEncoder, AuthenticationManager authenticationManager, JwtService jwtService) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.authenticationManager = authenticationManager;
        this.jwtService = jwtService;
    }

    public AuthResponse register(RegisterRequest request){

        if(userRepository.existsByUsername(request.getUsername())){
            throw new IllegalArgumentException("Username is already exists");
        }
        if(userRepository.existsByUsername(request.getEmail())){
            throw new IllegalArgumentException("Email is already exists");
        }

        User user = new User();
        user.setUsername(request.getUsername());
        user.setEmail(request.getEmail());
        user.setPassword(passwordEncoder.encode(request.getPassword()));
        user.setRole(Role.CUSTOMER);
        user.setStatus(UserStatus.ACTIVE);
        User saveUser = userRepository.save(user);

        UserDetails userDetails = org.springframework.security.core.userdetails.User
                .withUsername(saveUser.getUsername())
                .password(saveUser.getPassword())
                .roles(saveUser.getRole().name())
                .build();

        String token = jwtService.generateToken(userDetails);

        AuthResponse response = new AuthResponse();
        response.setAccessToken(token);
        response.setTokenType("Bearer");
        response.setExpiresIn(3600); // 1 hour in seconds
        response.setUsername(saveUser.getUsername());
        response.setRole(saveUser.getRole().name());


        return response;

    }

    public AuthResponse login(LoginRequest request){
        Authentication authentication = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(request.getUsername(), request.getPassword()));

        UserDetails userDetails = (UserDetails) authentication.getPrincipal();

        User user = userRepository
                .findByUsername(userDetails.getUsername())
                .orElse(null);

        String token = jwtService.generateToken(userDetails);

        AuthResponse response = new AuthResponse();
        response.setAccessToken(token);
        response.setTokenType("Bearer");
        response.setExpiresIn(3600);
        response.setUsername(userDetails.getUsername());
        response.setRole(user.getRole().name());

        return response;

    }

}
