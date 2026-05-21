package com.cracckify.security.config;

import com.cracckify.security.entity.User;
import com.cracckify.security.repo.UserRepo;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.core.Authentication;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.security.web.authentication.SimpleUrlAuthenticationSuccessHandler;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.util.Optional;

@Component
public class OAuthSuccessHandler extends SimpleUrlAuthenticationSuccessHandler {

    @Autowired
    public JwtUtil jwtUtil;

    @Autowired
    private UserRepo userRepository;

    @Override
    public void onAuthenticationSuccess(HttpServletRequest request, HttpServletResponse response, Authentication authentication) throws IOException, ServletException {
        OAuth2User user = (OAuth2User) authentication.getPrincipal();
        String email = user.getAttribute("email");

            System.out.println("Checking if user exists: " + email);
            Optional<User> userdb = userRepository.findByEmail(email);
            if (userdb.isEmpty()) {
                System.out.println("User not found in database, creating new user: " + email);
                User newUser = new User();
                newUser.setUserName(email.substring(0, email.indexOf("@")));
                newUser.setRole("ROLE_USER");
                newUser.setEmail(email);
                newUser.setPassword(""); // Set a dummy password or generate one
                userRepository.save(newUser);
            } else {
                System.out.println("User found in database: " + email);
            }

        String jwt = jwtUtil.generateToken(email,user.getAuthorities());


        Cookie cookie = new Cookie("JWT_TOKEN", jwt);
        cookie.setMaxAge(24 * 60 * 60); // expires in 1 days
        cookie.setHttpOnly(true);
        cookie.setSecure(true); // Mark as secure for HTTPS
        cookie.setPath("/"); // Global
        response.addCookie(cookie);

        response.setContentType("application/json");
        response.getWriter().write("""
                {
                "token": "%s",
                "message":"Oauth login successful"
                }
                """.formatted(jwt));

    }
}