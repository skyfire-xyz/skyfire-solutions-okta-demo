# Pin base image to same version as MCP servers
FROM node:24.22.1-alpine3.24 AS base

# Stage 1: Install dependencies
FROM base AS deps
WORKDIR /app
COPY package.json yarn.lock ./
RUN yarn install --frozen-lockfile

# Stage 2: Build the application
FROM base AS builder
WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
COPY . .
RUN yarn build

# Pinned Doppler CLI, copied in rather than installed from a package repo
FROM dopplerhq/cli:3.76.5 AS doppler

# Stage 3: Production server
FROM base AS runner
WORKDIR /app
ENV NODE_ENV=production
# Lets the Render command become `doppler run -- node server.js`
COPY --from=doppler /bin/doppler /usr/local/bin/doppler
COPY --from=builder /app/.next/standalone ./
COPY --from=builder /app/.next/static ./.next/static

EXPOSE 3000
CMD ["node", "server.js"]