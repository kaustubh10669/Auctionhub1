
package Auctionhub;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/auth")
@CrossOrigin(origins = "*")
public class AuthController {

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private PasswordEncoder passwordEncoder;

    // =====================================
    // REGISTRATION
    // =====================================

    @PostMapping("/register")
    public ResponseEntity<?> register(
            @RequestBody RegisterRequest request) {

        try {

            if (request == null ||
                request.getName() == null ||
                request.getEmail() == null ||
                request.getPassword() == null ||
                request.getName().trim().isEmpty() ||
                request.getEmail().trim().isEmpty() ||
                request.getPassword().isEmpty()) {

                return ResponseEntity.badRequest().body(
                    Map.of("message", "All fields are required")
                );
            }

            String name = request.getName().trim();
            String email = request.getEmail().trim().toLowerCase();
            String password = request.getPassword();

            // Validate email
            if (!email.matches(
                "^[A-Za-z0-9+_.-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}$")) {

                return ResponseEntity.badRequest().body(
                    Map.of("message", "Invalid email address")
                );
            }

            // Validate password
            if (password.length() < 6) {

                return ResponseEntity.badRequest().body(
                    Map.of("message",
                        "Password must contain at least 6 characters")
                );
            }

            // Check existing email
            Integer count = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM users WHERE email = ?",
                Integer.class,
                email
            );

            if (count != null && count > 0) {

                return ResponseEntity.status(HttpStatus.CONFLICT)
                    .body(Map.of(
                        "message", "Email already registered"
                    ));
            }

            // Encrypt password
            String encryptedPassword =
                passwordEncoder.encode(password);

            // Insert user into database
            jdbcTemplate.update(
                "INSERT INTO users (name, email, password, `role`) " +
                "VALUES (?, ?, ?, ?)",
                name,
                email,
                encryptedPassword,
                "USER"
            );

            Map<String, Object> response = new HashMap<>();

            response.put("message", "Registration successful!");
            response.put("name", name);
            response.put("email", email);

            return ResponseEntity.status(HttpStatus.CREATED)
                .body(response);

        } catch (DuplicateKeyException e) {

            return ResponseEntity.status(HttpStatus.CONFLICT)
                .body(Map.of(
                    "message", "Email already registered"
                ));

        } catch (Exception e) {

            e.printStackTrace();

            return ResponseEntity.status(
                HttpStatus.INTERNAL_SERVER_ERROR
            ).body(Map.of(
                "message", "Registration failed. Please try again."
            ));
        }
    }


    // =====================================
    // LOGIN
    // =====================================

    @PostMapping("/login")
    public ResponseEntity<?> login(
            @RequestBody LoginRequest request) {

        try {

            if (request == null ||
                request.getEmail() == null ||
                request.getPassword() == null ||
                request.getEmail().trim().isEmpty() ||
                request.getPassword().isEmpty()) {

                return ResponseEntity.badRequest().body(
                    Map.of("message",
                        "Email and password are required")
                );
            }

            String email =
                request.getEmail().trim().toLowerCase();

            // Find user
            List<Map<String, Object>> users =
                jdbcTemplate.queryForList(
                    "SELECT id, name, email, password, `role` " +
                    "FROM users WHERE email = ?",
                    email
                );

            if (users.isEmpty()) {

                return ResponseEntity.status(
                    HttpStatus.UNAUTHORIZED
                ).body(Map.of(
                    "message", "Invalid email or password"
                ));
            }

            Map<String, Object> user = users.get(0);

            String storedPassword =
                (String) user.get("password");

            // Verify BCrypt password
            if (storedPassword == null ||
                !passwordEncoder.matches(
                    request.getPassword(), storedPassword)) {

                return ResponseEntity.status(
                    HttpStatus.UNAUTHORIZED
                ).body(Map.of(
                    "message", "Invalid email or password"
                ));
            }

            // Login successful
            Map<String, Object> response = new HashMap<>();

            response.put("message", "Login successful!");
            response.put("id", user.get("id"));
            response.put("name", user.get("name"));
            response.put("email", user.get("email"));
            response.put("role", user.get("role"));

            return ResponseEntity.ok(response);

        } catch (Exception e) {

            e.printStackTrace();

            return ResponseEntity.status(
                HttpStatus.INTERNAL_SERVER_ERROR
            ).body(Map.of(
                "message", "Login failed. Please try again."
            ));
        }
    }


    // =====================================
    // REGISTRATION REQUEST
    // =====================================

    public static class RegisterRequest {

        private String name;
        private String email;
        private String password;

        public RegisterRequest() {
        }

        public String getName() {
            return name;
        }

        public void setName(String name) {
            this.name = name;
        }

        public String getEmail() {
            return email;
        }

        public void setEmail(String email) {
            this.email = email;
        }

        public String getPassword() {
            return password;
        }

        public void setPassword(String password) {
            this.password = password;
        }
    }


    // =====================================
    // LOGIN REQUEST
    // =====================================

    public static class LoginRequest {

        private String email;
        private String password;

        public LoginRequest() {
        }

        public String getEmail() {
            return email;
        }

        public void setEmail(String email) {
            this.email = email;
        }

        public String getPassword() {
            return password;
        }

        public void setPassword(String password) {
            this.password = password;
        }
    }

}
