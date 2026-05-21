package com.cracckify.security.service;

import com.cracckify.security.config.JwtUtil;
import com.cracckify.security.dto.AuthRequest;
import com.cracckify.security.dto.LoginRequest;
import com.cracckify.security.entity.User;
import com.cracckify.security.repo.UserRepo;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

@Service
public class AuthService {

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private AuthenticationManager authenticationManager;

    @Autowired
    private UserRepo userRepository;

    @Autowired
    private JwtUtil jwtUtil;

    public void register(AuthRequest request){
        userRepository.findByUserName(request.getUserName()).ifPresent(u -> { throw new IllegalArgumentException("Username already exists"); });

        User user=new User();
        user.setUserName(request.getUserName());
        user.setPassword(passwordEncoder.encode(request.getPassword()));
        user.setRole(request.getRole());
        user.setEmail(request.getEmail());
        userRepository.save(user);
    }

    public String authenticate(LoginRequest request){
        userRepository.findByUserName(request.getUserName())
                .orElseThrow(() -> new UsernameNotFoundException("User not found"));

        var authentication = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(request.getUserName(),request.getPassword()));


        UserDetails principal = (UserDetails) authentication.getPrincipal();
        assert principal != null;
        return jwtUtil.generateToken(
                principal.getUsername(),
                principal.getAuthorities()
        );

    }
}


