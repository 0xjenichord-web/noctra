# ❌ BUG 1: Menggunakan image 'latest' yang tidak spesifik (dapat berubah dan berisi vulnerability)
FROM node:latest

WORKDIR /usr/src/app

# ❌ BUG 2: Menjalankan npm install sebagai root (tidak perlu, dan berbahaya)
COPY package*.json ./
RUN npm install

COPY . .

# ❌ BUG 3: Secara eksplisit menjalankan container sebagai root
USER root

# ❌ BUG 4: Membuka port database ke publik (seharusnya hanya internal)
EXPOSE 3000 5432

CMD ["node", "server.js"]
