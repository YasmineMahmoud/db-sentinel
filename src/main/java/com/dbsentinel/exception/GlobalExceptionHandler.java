package com.dbsentinel.exception;

import java.io.IOException;
import java.util.Map;
import net.sf.jsqlparser.JSQLParserException;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MaxUploadSizeExceededException;

@RestControllerAdvice
public class GlobalExceptionHandler {
    @ExceptionHandler(IllegalArgumentException.class)
    ResponseEntity<?> invalid(IllegalArgumentException error) {
        return ResponseEntity.badRequest().body(Map.of("message", error.getMessage()));
    }

    @ExceptionHandler(IOException.class)
    ResponseEntity<?> unreadable() {
        return ResponseEntity.badRequest().body(Map.of("message", "Choose a readable UTF-8 script."));
    }

    @ExceptionHandler(MaxUploadSizeExceededException.class)
    ResponseEntity<?> oversized() {
        return ResponseEntity.status(413).body(Map.of("message", "Choose a file up to 2 MB."));
    }

    @ExceptionHandler(JSQLParserException.class)
    ResponseEntity<?> incomplete() {
        return ResponseEntity.status(422).body(Map.of("message",
            "Scan incomplete. Check for unfinished statements or unsupported syntax."));
    }
}
