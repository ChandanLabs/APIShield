FROM maven:3.9.9-eclipse-temurin-21 AS build
WORKDIR /app
COPY pom.xml .
COPY src ./src
RUN mvn -B -DskipTests package

FROM eclipse-temurin:21-jre
WORKDIR /app
COPY --from=build /app/target/apishield-api-1.0.0.jar app.jar
EXPOSE 8080
ENTRYPOINT ["sh","-c","if [ -n \"$DATABASE_URL\" ]; then export JDBC_DATABASE_URL=\"jdbc:$DATABASE_URL\"; fi; exec java -XX:MaxRAMPercentage=75.0 -jar /app/app.jar"]
