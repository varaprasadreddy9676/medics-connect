FROM node:24.24.0-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f AS build
WORKDIR /workspace
COPY apps/web/package.json apps/web/package-lock.json apps/web/
RUN npm ci --prefix apps/web
COPY apps/web/index.html apps/web/tsconfig.json apps/web/vite.config.ts apps/web/
COPY apps/web/src apps/web/src
COPY design/tokens.json design/
RUN npm --prefix apps/web run build

FROM nginx:1.30.9-alpine@sha256:83cc137be6094da4a311e2882a048eb15d463ff06250f4c05dd611d27468bdce
COPY ops/web/nginx.conf /etc/nginx/nginx.conf
COPY --from=build /workspace/apps/web/dist /var/www/device-connect
ENTRYPOINT ["nginx", "-g", "daemon off;"]
