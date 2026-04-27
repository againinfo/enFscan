# MongoDB
FROM mongo:latest

# 
ENV MONGO_INITDB_ROOT_USERNAME=admin
ENV MONGO_INITDB_ROOT_PASSWORD=123456

# 27017
EXPOSE 27017

# 
HEALTHCHECK --interval=30s --timeout=3s \
  CMD mongosh --eval 'db.runCommand("ping").ok' localhost:27017/test --quiet