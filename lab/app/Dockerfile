# IVMP lab target. VERSION=v1 builds the deliberately outdated image, VERSION=v2 the remediated one.
ARG BASE=python:3.12-slim
FROM ${BASE}
ARG VERSION=v1
ARG LOG4J=2.14.1
WORKDIR /app
COPY ${VERSION}/requirements.txt requirements.txt
RUN pip install --no-cache-dir -r requirements.txt
# A Java library file is included (not executed) so Trivy's JAR analyser can detect Log4j versions.
ADD https://repo1.maven.org/maven2/org/apache/logging/log4j/log4j-core/${LOG4J}/log4j-core-${LOG4J}.jar /app/lib/log4j-core-${LOG4J}.jar
COPY app.py .
USER nobody
EXPOSE 5000
CMD ["python", "app.py"]
