# ======================================================================================
# Dockerfile: builds FortPay into a small image in two stages ("multi-stage build").
# Stage 1 has Maven + the full JDK to compile; stage 2 has only a JRE and the jar, so the
# final image is smaller and carries no build tools an attacker could use.
# ======================================================================================
FROM maven:3.10.2-eclipse-temurin-27 AS build
WORKDIR /src
COPY pom.xml .
RUN mvn -B -q dependency:go-offline          # cached layer: re-runs only when pom.xml changes
COPY src ./src
RUN mvn -B -q package -DskipTests              # tests run in CI / on your machine, not inside the image build

FROM eclipse-temurin:21-jre-alpine
# Part 2 (found by Trivy's image scan): the base image lags behind Alpine's security fixes (19 HIGH CVEs in
# busybox, sqlite, ... on 28 Dec 2026, all already fixed upstream). Upgrading installed packages at build time
# picks up those fixes; the release workflow's Trivy gate fails the build if a fixable HIGH/CRITICAL remains.
RUN apk upgrade --no-cache
RUN addgroup -S -g 10001 fortpay && adduser -S -u 10001 fortpay -G fortpay   # never run as root; fixed id (part 6: ECS runs it as 10001)
WORKDIR /app
# part 4: the JSON audit log (logs/audit.json) is written here; a Docker volume mounted on /app/logs keeps this owner
RUN mkdir -p /app/logs && chown fortpay:fortpay /app/logs
COPY --from=build /src/target/fortpay-*.jar app.jar
USER fortpay
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=3s --retries=10 CMD wget -qO- http://localhost:8080/actuator/health || exit 1
ENTRYPOINT ["java", "-jar", "/app/app.jar"]
