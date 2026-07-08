FROM node:22-alpine

ENV NODE_ENV=production
ENV PORT=6000

WORKDIR /app

COPY package.json ./
COPY src ./src

USER node

EXPOSE 6000

CMD ["node", "src/server.js"]
