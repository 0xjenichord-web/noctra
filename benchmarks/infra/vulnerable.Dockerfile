FROM node:18-alpine
WORKDIR /app
COPY package*.json ./
RUN npm install
COPY . .
# ❌ VULNERABLE: Explicitly running as root, or no USER instruction at all
USER root
CMD ["node", "server.js"]
