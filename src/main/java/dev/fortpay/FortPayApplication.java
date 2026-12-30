package dev.fortpay;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

@SpringBootApplication
@ConfigurationPropertiesScan
public class FortPayApplication {

    public static void main(String[] args) {
        SpringApplication.run(FortPayApplication.class, args);
    }
}
