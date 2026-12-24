FROM maven:3.9.9-eclipse-temurin-21 AS build
WORKDIR /app
COPY pom.xml .
COPY src ./src
RUN mkdir -p /root/.m2 && printf '%s\n' '<settings><mirrors><mirror><id>google-maven-central</id><mirrorOf>*</mirrorOf><url>https://maven-central.storage-download.googleapis.com/maven2/</url></mirror></mirrors></settings>' > /root/.m2/settings.xml
RUN mvn -B -DskipTests package

FROM eclipse-temurin:21-jre
WORKDIR /app
COPY --from=build /app/target/apishield-api-1.0.0.jar app.jar
EXPOSE 8080
ENTRYPOINT ["sh","-c","case \"$DATABASE_URL\" in postgres://*|postgresql://*) DB_URL=\"${DATABASE_URL#*://}\"; DB_AUTH=\"${DB_URL%%@*}\"; DB_LOCATION=\"${DB_URL#*@}\"; DB_USER=\"${DB_AUTH%%:*}\"; DB_PASSWORD=\"${DB_AUTH#*:}\"; case \"$DB_LOCATION\" in *\\?*) DB_SEPARATOR=\"&\" ;; *) DB_SEPARATOR=\"?\" ;; esac; export JDBC_DATABASE_URL=\"jdbc:postgresql://${DB_LOCATION}${DB_SEPARATOR}user=${DB_USER}&password=${DB_PASSWORD}&sslmode=require\" ;; esac; exec java -XX:MaxRAMPercentage=75.0 -jar /app/app.jar"]
