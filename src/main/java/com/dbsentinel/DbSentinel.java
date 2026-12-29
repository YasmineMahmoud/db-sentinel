package com.dbsentinel;

import com.dbsentinel.ci.QualityGate;
import org.springframework.boot.*;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

@ConfigurationPropertiesScan
@SpringBootApplication
public class DbSentinel {
    public static void main(String[] args) {
        if (!new DefaultApplicationArguments(args).containsOption("scan-dir")) {
            SpringApplication.run(DbSentinel.class, args);
            return;
        }
        var app = new SpringApplication(DbSentinel.class);
        app.setWebApplicationType(WebApplicationType.NONE);
        int code;
        try (var context = app.run(args)) {
            var env = context.getEnvironment();
            code = context.getBean(QualityGate.class).run(env.getProperty("scan-dir", ""),
                env.getProperty("fail-on", "HIGH"), env.getProperty("strict", Boolean.class, false));
        }
        System.exit(code);
    }
}
