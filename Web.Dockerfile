FROM node@sha256:49f7adaf9f1574bc45c20ea317139b39a59d7e758d0e93745e112fd85cb42623 AS build
WORKDIR /src/components/mail
COPY components/mail/package*.json ./
RUN npm ci && ln -s mail/node_modules ../node_modules
COPY components/design-system ../design-system
COPY components/mail/tsconfig.json ./
COPY components/mail/web web
RUN npm run check && npm run build

FROM scratch
COPY --from=build /src/components/mail/dist /dist
