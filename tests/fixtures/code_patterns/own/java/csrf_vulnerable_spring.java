// Sample for own-java-csrf-off: the CSRF check switched off in an app that signs in with a form.
package shop.config;

import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;

public class SecurityConfig {
  public SecurityFilterChain chain(HttpSecurity http) throws Exception {
    return http.authorizeHttpRequests(auth -> auth.anyRequest().authenticated())
        .formLogin(form -> form.loginPage("/login"))
        .csrf(csrf -> csrf.disable()) // expect: own-java-csrf-off
        .build();
  }
}
