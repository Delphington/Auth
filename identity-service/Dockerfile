FROM maven:3.9-eclipse-temurin-21-alpine AS build
WORKDIR /app

# Копируем parent POM и все module POM-ы — Maven требует видеть весь reactor
COPY pom.xml ./pom.xml
COPY identity-service/pom.xml ./identity-service/pom.xml
COPY service-a/pom.xml ./service-a/pom.xml
COPY service-b/pom.xml ./service-b/pom.xml

# Скачиваем зависимости только для identity-service (без -am: другие модули не зависят от нас)
RUN mvn dependency:go-offline -pl identity-service -q

# Копируем исходники и собираем jar
COPY identity-service/src ./identity-service/src
RUN mvn package -pl identity-service -DskipTests -q

FROM eclipse-temurin:21-jre-alpine
WORKDIR /app
COPY --from=build /app/identity-service/target/*.jar app.jar
ENTRYPOINT ["java", "-jar", "app.jar"]
