FROM maven:3.9.9-eclipse-temurin-21 AS build
WORKDIR /app
COPY pom.xml .
COPY src ./src
RUN mkdir -p /root/.m2 && printf '%s\n' '<settings><mirrors><mirror><id>google-maven-central</id><mirrorOf>*</mirrorOf><url>https://maven-central.storage-download.googleapis.com/maven2/</url></mirror></mirrors></settings>' > /root/.m2/settings.xml
RUN for attempt in 1 2 3 4 5; do mvn -B -DskipTests package && exit 0; echo "Maven build attempt $attempt failed; retrying..."; sleep $((attempt * 15)); done; exit 1

FROM eclipse-temurin:21-jre
WORKDIR /app
COPY --from=build /app/target/apishield-api-1.0.0.jar app.jar
EXPOSE 8080
ENTRYPOINT ["sh","-c","case \"$DATABASE_URL\" in postgres://*) export JDBC_DATABASE_URL=\"jdbc:postgresql://${DATABASE_URL#postgres://}\" ;; postgresql://*) export JDBC_DATABASE_URL=\"jdbc:$DATABASE_URL\" ;; esac; exec java -XX:MaxRAMPercentage=75.0 -jar /app/app.jar"]
