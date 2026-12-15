# Next.js standalone build for Cloud Run. Node 20 matches @types/node.
FROM node:20-slim AS deps
WORKDIR /app
COPY package.json package-lock.json* ./
RUN npm ci

FROM node:20-slim AS builder
WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
COPY . .
# NEXT_PUBLIC_* are inlined at build time. These Firebase values are NOT secrets (a browser
# key restricted to firestore.googleapis.com; NEXT_PUBLIC_* ship to the client regardless),
# so they are safe as build-arg defaults. Override via --build-arg for another project.
ARG NEXT_PUBLIC_FIREBASE_API_KEY
ARG NEXT_PUBLIC_FIREBASE_PROJECT_ID=breach-range-1031
ARG NEXT_PUBLIC_FIREBASE_AUTH_DOMAIN=breach-range-1031.firebaseapp.com
ENV NEXT_PUBLIC_FIREBASE_API_KEY=$NEXT_PUBLIC_FIREBASE_API_KEY \
    NEXT_PUBLIC_FIREBASE_PROJECT_ID=$NEXT_PUBLIC_FIREBASE_PROJECT_ID \
    NEXT_PUBLIC_FIREBASE_AUTH_DOMAIN=$NEXT_PUBLIC_FIREBASE_AUTH_DOMAIN
RUN npm run build

FROM node:20-slim AS runner
WORKDIR /app
ENV NODE_ENV=production
# NEXT_PUBLIC_* are inlined at build; pass them as build args in CI. Server-side vars
# (GOOGLE_CLOUD_PROJECT, AGENT_URL) are set on the Cloud Run service.
COPY --from=builder /app/public ./public
COPY --from=builder /app/.next/standalone ./
COPY --from=builder /app/.next/static ./.next/static
EXPOSE 3000
ENV PORT=3000
CMD ["node", "server.js"]
