# Build Stage
FROM node:20-alpine AS build

WORKDIR /app

COPY package*.json ./
RUN npm install --legacy-peer-deps

COPY . .
RUN npm run build

# Production Stage (Nginx Alpine)
FROM nginx:alpine

COPY --from=build /app/dist /usr/share/nginx/html

# Custom Nginx configuration for SPA routing and API proxying
RUN echo 'server {' \
    '  listen 80;' \
    '  location / {' \
    '    root /usr/share/nginx/html;' \
    '    index index.html index.htm;' \
    '    try_files $uri $uri/ /index.html;' \
    '  }' \
    '  location /api/ {' \
    '    proxy_pass http://decoyx-backend:8000/api/;' \
    '    proxy_set_header Host $host;' \
    '    proxy_set_header X-Real-IP $remote_addr;' \
    '  }' \
    '  location /ws {' \
    '    proxy_pass http://decoyx-backend:8000/ws;' \
    '    proxy_http_version 1.1;' \
    '    proxy_set_header Upgrade $http_upgrade;' \
    '    proxy_set_header Connection "Upgrade";' \
    '  }' \
    '  location /health {' \
    '    proxy_pass http://decoyx-backend:8000/health;' \
    '  }' \
    '}' > /etc/nginx/conf.d/default.conf

EXPOSE 80

CMD ["nginx", "-g", "daemon off;"]
