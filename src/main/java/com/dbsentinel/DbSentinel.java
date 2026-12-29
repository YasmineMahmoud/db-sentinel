package com.dbsentinel;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

@ConfigurationPropertiesScan
@SpringBootApplication
public class DbSentinel {
    public static void main(String[] args) {
        SpringApplication.run(DbSentinel.class, args);
    }
}
