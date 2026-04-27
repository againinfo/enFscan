# fscan-lab

Dockerfscan

## 

```bash
# 
docker-compose up -d

# 
docker exec -it lab-attacker /bin/bash

# DMZ
fscan -h 10.10.1.0/24
```

## 

```
(172.16.0.0/24) → DMZ(10.10.1.0/24) → (10.10.2.0/24) → (10.10.3.0/24) → (10.10.4.0/24)
```

## 

- `docker-compose.yml` - 23
- `test-services/` - 28
- `docker/` - 
- `backend/` - APIGo
- `frontend/` - Web UIReact

## Web

- ****: http://localhost:3000
- **API**: http://localhost:8888

## 

```bash
# 
docker-compose ps

# 
docker-compose down

# 
docker-compose down -v
```
