package com.dbsentinel.validator;

import com.dbsentinel.model.SqlScript;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import org.springframework.stereotype.Component;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.multipart.MaxUploadSizeExceededException;

@Component
public class FileValidator {
    public SqlScript read(List<MultipartFile> files) throws IOException {
        if (files == null || files.size() != 1 || files.getFirst().isEmpty()) {
            throw new IllegalArgumentException("Choose one non-empty SQL script.");
        }
        var file = files.getFirst();
        if (file.getSize() > 2097152) throw new MaxUploadSizeExceededException(2097152);
        String name = file.getOriginalFilename();
        if (name == null || !name.toLowerCase(Locale.ROOT).endsWith(".sql")) {
            throw new IllegalArgumentException("Choose a .sql file.");
        }
        name = name.substring(1 + Math.max(name.lastIndexOf('/'), name.lastIndexOf('\\')));
        return decode(name, file.getBytes());
    }

    public SqlScript decode(String name, byte[] bytes) throws IOException {
        if (bytes.length > 2097152) throw new MaxUploadSizeExceededException(2097152);
        String sql = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString();
        if (sql.startsWith("\uFEFF")) sql = sql.substring(1);
        if (sql.isBlank() || sql.indexOf(0) >= 0) {
            throw new IllegalArgumentException("Choose a non-empty UTF-8 SQL script.");
        }
        return new SqlScript(name, sql);
    }
}
