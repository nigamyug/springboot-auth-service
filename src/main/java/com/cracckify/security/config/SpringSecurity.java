package com.cracckify.security.config;

import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.client.web.OAuth2LoginAuthenticationFilter;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

@Configuration
@EnableMethodSecurity
public class SpringSecurity {

    @Autowired
    private OAuthSuccessHandler oAuthSuccessHandler;

    @Autowired
    private FormLoginSuccessHandler formLoginSuccessHandler;

    @Autowired
    private JwtAuthenticationFilter jwtAuthenticationFilter;

//
//    @Bean
//    public SecurityFilterChain securityFilterChain(HttpSecurity http){
//
//        http.csrf(AbstractHttpConfigurer::disable)
//                .sessionManagement(session->session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
//                .authorizeHttpRequests( request->request
//                        .requestMatchers(HttpMethod.POST,"/auth/**").permitAll()
//                        //.requestMatchers(HttpMethod.GET,"/api/welcome").permitAll()
//                        .anyRequest().authenticated()
//                )
//                .exceptionHandling(e-> e.authenticationEntryPoint(
//                        (req, res, ex) -> res.sendError(HttpServletResponse.SC_UNAUTHORIZED)
//                ))
//                .addFilterBefore(jwtAuthenticationFilter, UsernamePasswordAuthenticationFilter.class);
//
//        return http.build();
//    }

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http){
        http
                .csrf(AbstractHttpConfigurer::disable)
                .sessionManagement(session->session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(request->request
                        .anyRequest()
                        .authenticated()
                )
                .oauth2Login(oauth->
                        oauth.successHandler(oAuthSuccessHandler))

                .formLogin(formLogin->
                        formLogin.successHandler(formLoginSuccessHandler))
                .addFilterBefore(jwtAuthenticationFilter, OAuth2LoginAuthenticationFilter.class);

        return http.build();

    }

    @Bean
    public AuthenticationManager authenticationManager(AuthenticationConfiguration cofig) {
        return cofig.getAuthenticationManager();
    }

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

}
