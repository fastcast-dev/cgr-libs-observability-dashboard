# Free Chainguard Node.js image (latest tag, distroless, runs as nonroot 65532).
FROM cgr.dev/chainguard/node:latest

WORKDIR /app
COPY package.json server.js index.html ./

EXPOSE 3000
# Image entrypoint is /usr/bin/node
CMD ["server.js"]
