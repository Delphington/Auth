FROM maven:3.9-eclipse-temurin-21-alpine AS build
WORKDIR /app

COPY pom.xml ./pom.xml
COPY identity-service/pom.xml ./identity-service/pom.xml
COPY service-a/pom.xml ./service-a/pom.xml
COPY service-b/pom.xml ./service-b/pom.xml

RUN mvn dependency:go-offline -pl service-a -q

COPY service-a/src ./service-a/src
RUN mvn package -pl service-a -DskipTests -q

FROM eclipse-temurin:21-jre-alpine
WORKDIR /app
COPY --from=build /app/service-a/target/*.jar app.jar
ENTRYPOINT ["java", "-jar", "app.jar"]
