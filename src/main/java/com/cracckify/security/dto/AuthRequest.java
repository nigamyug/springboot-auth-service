package com.cracckify.security.dto;

import lombok.Data;

@Data
public class AuthRequest {
    private String userName;
    private String password;
    private String role;
    private String email;
}
