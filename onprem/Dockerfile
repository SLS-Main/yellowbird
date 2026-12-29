FROM node:24-bookworm-slim
WORKDIR /app
COPY server.mjs ./
COPY dashboard ./dashboard
COPY migrations ./migrations
USER node
EXPOSE 8443
CMD ["node", "server.mjs"]
