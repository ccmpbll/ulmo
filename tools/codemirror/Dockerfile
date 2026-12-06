# Builds app/static/vendor/codemirror.js; used by build.sh and the CI "codemirror-bundle" check.
# Dependabot keeps the Node image current (dependabot.yml, docker, /tools/codemirror).
FROM node:26.13.1-alpine
WORKDIR /b
COPY package.json package-lock.json entry.js ./
RUN npm ci --silent && npx esbuild entry.js --bundle --minify --format=iife --legal-comments=eof --outfile=codemirror.js
