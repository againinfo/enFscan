# PostgreSQL
FROM postgres:latest

# 
ENV POSTGRES_USER=postgres
ENV POSTGRES_PASSWORD=123456
ENV POSTGRES_DB=mydb

# 5432
EXPOSE 5432

# 
HEALTHCHECK --interval=30s --timeout=3s \
  CMD pg_isready -U postgres || exit 1